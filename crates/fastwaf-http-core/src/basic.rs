//! Basic authentication (RFC 7617) against a list of users in the format of `htpasswd`.
//!
//! Hashes are slow on purpose, so checks run outside the event loop, few at a time, and the
//! last good password of a user is remembered under a key that only this process has. More
//! checks than the queue takes are answered 503 instead of piling up.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::StatusCode;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use md5::{Digest as _, Md5};
use tokio::sync::Semaphore;

use crate::headers::is_reserved;
use crate::inspect::DenyResponse;

/// Most users of one list.
pub const MAX_BASIC_USERS: usize = 1000;
/// The most expensive bcrypt hash that is accepted: about a second per check.
const MAX_BCRYPT_COST: u32 = 14;
/// Checks at a time, for each list.
const CHECKS: usize = 2;
/// Checks that may wait.
const WAITING: usize = 32;
const PATIENCE: Duration = Duration::from_secs(10);

#[derive(Clone)]
enum Hash {
    Bcrypt(String),
    /// `$apr1$` of Apache, and `$1$`, which differ in the prefix only.
    Md5 {
        magic: &'static str,
        salt: String,
        digest: String,
    },
}

impl Hash {
    fn parse(text: &str) -> Result<Hash, &'static str> {
        if ["$2a$", "$2b$", "$2y$"].iter().any(|p| text.starts_with(p)) {
            let parts: bcrypt::HashParts = text.parse().map_err(|_| "is not a bcrypt hash")?;
            if parts.get_cost() > MAX_BCRYPT_COST {
                return Err("has a bcrypt cost above 14");
            }
            return Ok(Hash::Bcrypt(text.to_owned()));
        }
        for magic in ["$apr1$", "$1$"] {
            let Some((salt, digest)) = text.strip_prefix(magic).and_then(|r| r.split_once('$'))
            else {
                continue;
            };
            let plain = |b: u8| b.is_ascii_alphanumeric() || b"./".contains(&b);
            if salt.len() > 8 || digest.len() != 22 || !digest.bytes().all(plain) {
                return Err("is not an MD5 hash of htpasswd");
            }
            return Ok(Hash::Md5 {
                magic,
                salt: salt.to_owned(),
                digest: digest.to_owned(),
            });
        }
        Err("has a hash that is not supported; make it with htpasswd -B")
    }

    /// Orders hashes by the time they take.
    fn cost(&self) -> u32 {
        match self {
            Hash::Bcrypt(hash) => hash
                .parse::<bcrypt::HashParts>()
                .map_or(0, |p| p.get_cost()),
            Hash::Md5 { .. } => 0,
        }
    }

    fn matches(&self, password: &[u8]) -> bool {
        match self {
            Hash::Bcrypt(hash) => bcrypt::verify(password, hash).unwrap_or(false),
            Hash::Md5 {
                magic,
                salt,
                digest,
            } => {
                let own = md5_crypt(magic, salt.as_bytes(), password);
                verify_slices_are_equal(own.as_bytes(), digest.as_bytes()).is_ok()
            }
        }
    }
}

/// The digest of `htpasswd -m`: 1000 rounds of MD5 and an alphabet of its own.
fn md5_crypt(magic: &str, salt: &[u8], password: &[u8]) -> String {
    let inner = Md5::new()
        .chain_update(password)
        .chain_update(salt)
        .chain_update(password)
        .finalize();
    let mut start = Md5::new()
        .chain_update(password)
        .chain_update(magic)
        .chain_update(salt);
    for i in (0..password.len()).step_by(16) {
        start.update(&inner[..16.min(password.len() - i)]);
    }
    let mut n = password.len();
    while n > 0 {
        if n & 1 == 1 {
            start.update([0]);
        } else {
            start.update(&password[..1]);
        }
        n >>= 1;
    }
    let mut sum = start.finalize();
    for round in 0..1000 {
        let mut h = Md5::new();
        if round & 1 == 1 {
            h.update(password);
        } else {
            h.update(sum);
        }
        if round % 3 != 0 {
            h.update(salt);
        }
        if round % 7 != 0 {
            h.update(password);
        }
        if round & 1 == 1 {
            h.update(sum);
        } else {
            h.update(password);
        }
        sum = h.finalize();
    }
    const ALPHABET: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut out = String::with_capacity(22);
    let mut put = |mut v: u32, chars: usize| {
        for _ in 0..chars {
            out.push(char::from(ALPHABET[(v & 63) as usize]));
            v >>= 6;
        }
    };
    let byte = |i: usize| u32::from(sum[i]);
    for (a, b, c) in [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)] {
        put(byte(a) << 16 | byte(b) << 8 | byte(c), 4);
    }
    put(byte(11), 2);
    out
}

struct User {
    hash: Hash,
    /// The last password that was right, as a MAC.
    known: Mutex<Option<[u8; 32]>>,
}

/// The users of a file as `htpasswd` writes it. `Debug` shows none of them.
pub struct BasicUsers {
    users: HashMap<String, User>,
    /// The slowest hash. Checked for a name that does not exist and after a wrong password of a
    /// faster hash, so that the time says nothing.
    decoy: Hash,
    key: hmac::Key,
    checks: Arc<Semaphore>,
    waiting: AtomicUsize,
}

impl fmt::Debug for BasicUsers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicUsers").finish_non_exhaustive()
    }
}

/// Why a request is not let through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    Credentials,
    Busy,
}

struct Waiting<'a>(&'a AtomicUsize);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl BasicUsers {
    /// Reads `user:hash` lines with bcrypt or MD5 (`apr1`) hashes. Empty lines and lines that
    /// start with `#` are skipped. Errors name the line, never what is in it.
    pub fn parse(file: &str) -> Result<Arc<Self>, String> {
        let mut users = HashMap::new();
        let mut decoy = None;
        for (i, line) in file.lines().enumerate() {
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let at = |why: &str| format!("line {} {why}", i + 1);
            let (name, hash) = line.split_once(':').ok_or_else(|| at("has no colon"))?;
            if name.is_empty() || HeaderValue::from_str(name).is_err() || name.trim() != name {
                return Err(at("has a user name that cannot be used"));
            }
            let hash = Hash::parse(hash).map_err(at)?;
            if decoy.as_ref().is_none_or(|d: &Hash| d.cost() < hash.cost()) {
                decoy = Some(hash.clone());
            }
            let user = User {
                hash,
                known: Mutex::new(None),
            };
            if users.insert(name.to_owned(), user).is_some() {
                return Err(at("names a user again"));
            }
        }
        if users.len() > MAX_BASIC_USERS {
            return Err(format!("more than {MAX_BASIC_USERS} users"));
        }
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|_| "no random numbers")?;
        Ok(Arc::new(BasicUsers {
            users,
            decoy: decoy.ok_or("no users")?,
            key: hmac::Key::new(hmac::HMAC_SHA256, &key),
            checks: Arc::new(Semaphore::new(CHECKS)),
            waiting: AtomicUsize::new(0),
        }))
    }

    /// The name of the user whose credentials are in `headers`.
    async fn check(&self, headers: &HeaderMap) -> Result<String, Refusal> {
        let (name, password) = credentials(headers).ok_or(Refusal::Credentials)?;
        let mut user = self.users.get(&name);
        if password.contains(&0) {
            // bcrypt ends a password there.
            return Err(Refusal::Credentials);
        }
        let tag = hmac::sign(&self.key, &password);
        let tag: [u8; 32] = tag.as_ref().try_into().map_err(|_| Refusal::Busy)?;
        let known = user.and_then(|u| *u.known.lock().unwrap_or_else(PoisonError::into_inner));
        if known.is_some_and(|k| verify_slices_are_equal(&k, &tag).is_ok()) {
            return Ok(name);
        }
        if self.waiting.fetch_add(1, Ordering::AcqRel) >= WAITING {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
            return Err(Refusal::Busy);
        }
        let waiting = Waiting(&self.waiting);
        let permit = Arc::clone(&self.checks).acquire_owned();
        let permit = tokio::time::timeout(PATIENCE, permit).await;
        let permit = permit.ok().and_then(Result::ok).ok_or(Refusal::Busy)?;
        drop(waiting);
        let hash = user.map_or(&self.decoy, |u| &u.hash).clone();
        let decoy = (hash.cost() < self.decoy.cost()).then(|| self.decoy.clone());
        let right = tokio::task::spawn_blocking(move || {
            // Held until the work is done, even when the request is gone.
            let _permit = permit;
            let right = hash.matches(&password);
            if let Some(decoy) = decoy.filter(|_| !right) {
                std::hint::black_box(decoy.matches(&password));
            }
            right
        });
        let right = right.await.map_err(|_| Refusal::Busy)?;
        let user = user.take().filter(|_| right).ok_or(Refusal::Credentials)?;
        *user.known.lock().unwrap_or_else(PoisonError::into_inner) = Some(tag);
        Ok(name)
    }
}

fn credentials(headers: &HeaderMap) -> Option<(String, Vec<u8>)> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (value, None) = (values.next()?.as_bytes(), values.next()) else {
        return None;
    };
    let (scheme, rest) = value.split_at_checked(6)?;
    if !scheme.eq_ignore_ascii_case(b"basic ") {
        return None;
    }
    let mut name = STANDARD.decode(rest.trim_ascii()).ok()?;
    let colon = name.iter().position(|b| *b == b':')?;
    let password = name.split_off(colon + 1);
    name.pop();
    Some((String::from_utf8(name).ok()?, password))
}

/// Demands a user name and a password.
#[derive(Clone, Debug)]
pub struct BasicAuth {
    /// Who may come in.
    pub users: Arc<BasicUsers>,
    /// Shown by browsers.
    pub realm: String,
    /// The header that gives the backend the name of the user; the client cannot set it.
    pub user_header: Option<HeaderName>,
    /// Whether the backend gets the password.
    pub forward_credentials: bool,
}

impl BasicAuth {
    pub(crate) fn compile(&self) -> Result<(), String> {
        if self.user_header.as_ref().is_some_and(is_reserved) {
            return Err("the header for the user belongs to the proxy".into());
        }
        self.challenge().map(|_| ())
    }

    fn challenge(&self) -> Result<HeaderValue, String> {
        let quoted = |c: char| c == '"' || c == '\\' || c.is_control();
        if self.realm.contains(quoted) {
            return Err("the realm has a character that cannot be used".into());
        }
        let text = format!("Basic realm=\"{}\", charset=\"UTF-8\"", self.realm);
        HeaderValue::from_str(&text).map_err(|_| "the realm cannot be sent".into())
    }

    /// The name of the user, or the answer.
    pub(crate) async fn check(&self, headers: &HeaderMap) -> Result<String, Box<DenyResponse>> {
        match self.users.check(headers).await {
            Ok(name) => Ok(name),
            Err(Refusal::Busy) => {
                let mut out = DenyResponse::new(StatusCode::SERVICE_UNAVAILABLE);
                let soon = HeaderValue::from_static("1");
                out.headers.insert(header::RETRY_AFTER, soon);
                Err(Box::new(out))
            }
            Err(Refusal::Credentials) => {
                let mut out = DenyResponse::new(StatusCode::UNAUTHORIZED);
                let challenge = self.challenge().ok();
                out.headers
                    .extend(challenge.map(|c| (header::WWW_AUTHENTICATE, c)));
                Err(Box::new(out))
            }
        }
    }

    /// Prepares the headers of the request for the backend.
    pub(crate) fn admit(&self, user: &str, headers: &mut HeaderMap) {
        if !self.forward_credentials {
            headers.remove(header::AUTHORIZATION);
        }
        if let Some(name) = &self.user_header {
            crate::framing::remove_alike(headers, [name]);
            if let Ok(value) = HeaderValue::from_str(user) {
                headers.insert(name.clone(), value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(user: &str, password: &str) -> HeaderMap {
        let value = format!("Basic {}", STANDARD.encode(format!("{user}:{password}")));
        HeaderMap::from_iter([(header::AUTHORIZATION, value.parse().unwrap())])
    }

    #[test]
    fn md5_hashes_are_those_of_openssl() {
        // openssl passwd -apr1 -salt qHDFfhPC myPassword
        let password = b"myPassword";
        assert_eq!(
            md5_crypt("$apr1$", b"qHDFfhPC", password),
            "nITSVHgYbDAK1Y0acGRnY0"
        );
        assert_eq!(md5_crypt("$1$", b"abcdefgh", b""), OPENSSL_EMPTY);
        assert_eq!(
            md5_crypt("$1$", b"abcdefgh", b"a password of more than sixteen"),
            OPENSSL_LONG
        );
    }
    const OPENSSL_EMPTY: &str = "M55TzYaaccxVGbptZWaxX/";
    const OPENSSL_LONG: &str = "l3ic0qAdcK2V2KRf5rvma0";

    #[test]
    fn files_that_cannot_be_used_are_refused_without_their_content() {
        for (file, why) in [
            ("", "no users"),
            ("# nobody\n\n", "no users"),
            ("alice", "line 1 has no colon"),
            (
                "\nalice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=",
                "line 2 has a hash",
            ),
            ("alice:plain", "htpasswd -B"),
            ("alice:$2y$99$abc", "not a bcrypt hash"),
            ("alice:$apr1$123456789$x", "not an MD5 hash"),
            (":$apr1$qHDFfhPC$nITSVHgYbDAK1Y0acGRnY0", "user name"),
            (
                "a:$apr1$qHDFfhPC$nITSVHgYbDAK1Y0acGRnY0\na:$apr1$qHDFfhPC$nITSVHgYbDAK1Y0acGRnY0",
                "line 2 names a user again",
            ),
        ] {
            let e = BasicUsers::parse(file).unwrap_err();
            assert!(e.contains(why), "{file}: {e}");
            assert!(!e.contains("alice") && !e.contains("W6ph"), "{e}");
        }
        let cost = bcrypt::hash_with_salt("x", 4, [1; 16]).unwrap().to_string();
        let high = cost.replace("$04$", "$15$");
        let e = BasicUsers::parse(&format!("a:{high}")).unwrap_err();
        assert!(e.contains("cost"), "{e}");
    }

    #[tokio::test]
    async fn users_come_in_with_their_password_only() {
        let hash = bcrypt::hash_with_salt("wonder:land", 4, [1; 16]).unwrap();
        let file = format!("alice:{hash}\r\nbob:$apr1$qHDFfhPC$nITSVHgYbDAK1Y0acGRnY0\n");
        let users = BasicUsers::parse(&file).unwrap();
        for _ in 0..2 {
            // The second time from memory.
            for (user, password) in [("alice", "wonder:land"), ("bob", "myPassword")] {
                assert_eq!(users.check(&headers(user, password)).await.unwrap(), user);
            }
            for (user, password) in [
                ("alice", "myPassword"),
                ("bob", "wonder:land"),
                ("carol", "myPassword"),
                ("alice", ""),
                ("alice", "wonder:land\0x"),
                ("", ""),
            ] {
                let r = users.check(&headers(user, password)).await;
                assert_eq!(r, Err(Refusal::Credentials), "{user}");
            }
        }
        let mut twice = headers("bob", "myPassword");
        twice.append(header::AUTHORIZATION, "Bearer x".parse().unwrap());
        for bad in [
            HeaderMap::new(),
            twice,
            HeaderMap::from_iter([(header::AUTHORIZATION, "Basic ???".parse().unwrap())]),
            HeaderMap::from_iter([(header::AUTHORIZATION, "Bas".parse().unwrap())]),
        ] {
            assert_eq!(users.check(&bad).await, Err(Refusal::Credentials));
        }
    }

    #[test]
    fn the_slowest_hash_stands_for_unknown_names() {
        let line = |name: &str, cost| {
            let hash = bcrypt::hash_with_salt("x", cost, [1; 16]).unwrap();
            format!("{name}:{hash}\n")
        };
        let md5 = "bob:$apr1$qHDFfhPC$nITSVHgYbDAK1Y0acGRnY0\n";
        let file = format!("{md5}{}{}{}", line("a", 4), line("b", 5), line("c", 4));
        assert_eq!(BasicUsers::parse(&file).unwrap().decoy.cost(), 5);
        assert_eq!(BasicUsers::parse(md5).unwrap().decoy.cost(), 0);
    }

    #[test]
    fn a_client_cannot_name_the_user() {
        let auth = BasicAuth {
            users: BasicUsers::parse("bob:$apr1$qHDFfhPC$nITSVHgYbDAK1Y0acGRnY0").unwrap(),
            realm: "x".into(),
            user_header: Some(HeaderName::from_static("x-user-name")),
            forward_credentials: false,
        };
        let mut h = headers("bob", "myPassword");
        for name in ["x-user-name", "x_user_name", "x-user_name", "x-user"] {
            h.append(HeaderName::from_static(name), "root".parse().unwrap());
        }
        auth.admit("bob", &mut h);
        let mut left: Vec<_> = h.iter().map(|(n, v)| (n.as_str(), v.as_bytes())).collect();
        left.sort_unstable();
        assert_eq!(left, [("x-user", &b"root"[..]), ("x-user-name", b"bob")]);
    }

    #[tokio::test]
    async fn a_full_queue_answers_at_once() {
        let users = BasicUsers::parse("bob:$apr1$qHDFfhPC$nITSVHgYbDAK1Y0acGRnY0").unwrap();
        users.check(&headers("bob", "myPassword")).await.unwrap();
        users.waiting.store(WAITING, Ordering::Release);
        let wrong = users.check(&headers("bob", "guess")).await;
        assert_eq!(wrong, Err(Refusal::Busy));
        // Who was let in before does not have to wait.
        users.check(&headers("bob", "myPassword")).await.unwrap();
    }
}
