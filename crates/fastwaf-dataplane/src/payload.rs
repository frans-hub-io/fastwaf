//! Encrypted payload capture (Enterprise feature `events.payloadCapture`, contract §15.12.5).
//!
//! For an emitted non-allow event, the engine keeps a plaintext snippet of at most
//! `maxBytes` around a finding's match; here it is sealed for the operator's P-256 public key
//! with HPKE (RFC 9180) base mode, suite DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 /
//! AES-256-GCM, exactly as the console's browser code opens it (`web/console/src/lib/hpke.ts`,
//! `payload.ts`): `info` = `fastwaf.payload.v1 <kid>`, associated data = `fastwaf.payload.v1`,
//! request id, event time in Unix milliseconds, finding index, rule id (or OpenAPI class) and
//! `kid` joined by `\n`, plaintext v1 = version, flags, match start, match length, snippet
//! offset, snippet bytes. A fresh ephemeral key per snippet; the plaintext is zeroed after
//! sealing and never enters the event.
//!
//! Off by default, and on only for the requests of policies that opt in
//! (`payloadCapture.enabled` in the policy, which the controller accepts only with the
//! Enterprise feature): the engine keeps snippets only for such a policy, and the data plane
//! seals only when its own configuration holds the key the policy names (else the event says
//! `no_key`). Caps: a per-pod token bucket, one capture per client /24 (IPv4) or /48
//! (IPv6) per interval (bounded table of 4096 prefixes), and never for `authorization`,
//! `cookie`, `proxy-authorization`, `x-api-key`, cookie values (the engine) or fields whose
//! name matches the never-capture list.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, ECDH_P256, PrivateKey, UnparsedPublicKey};
use aws_lc_rs::digest;
use aws_lc_rs::hmac;
use base64::Engine as _;
use fastwaf_core::{Finding, PayloadCapture, PayloadEnvelope, RequestId, Snippet};
use serde::{Deserialize, Serialize};

/// Suite name carried in every envelope.
pub const SUITE: &str = "HPKE-Base-P256-SHA256-AES256GCM";
/// Envelope and plaintext format version.
pub const VERSION: u8 = 1;
/// Plaintext header bytes before the snippet.
const HEADER: usize = 10;
/// Most recipient keys.
pub const MAX_KEYS: usize = 8;
/// Most client prefixes tracked for the per-prefix cap.
pub const PREFIX_TABLE: usize = 4096;
/// The default never-capture field-name pattern (case-insensitive).
pub const DEFAULT_NEVER_FIELDS: &str = "pass(word)?|passwd|pwd|secret|token|api[-_]?key|authorization|card|cc[-_]?num|cvv|cvc|pan|iban|ssn";

const KEM_ID: u16 = 0x0010;
const KDF_ID: u16 = 0x0001;
const AEAD_AES_128_GCM: u16 = 0x0001;
const AEAD_AES_256_GCM: u16 = 0x0002;

/// `payloadCapture` of the data-plane configuration. Off by default.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct PayloadCaptureConfig {
    /// Capture on (opt-in).
    pub enabled: bool,
    /// Recipient public keys.
    pub keys: Vec<RecipientKeyConfig>,
    /// The key to seal for (`kid`); the first key when empty.
    pub active_key: String,
    /// Most snippet bytes (32..=256).
    pub max_bytes: usize,
    /// Most snippets per event (1..=4).
    pub max_snippets: usize,
    /// Per-pod token bucket rate (≤ 50).
    pub per_pod_per_second: u32,
    /// Per-pod token bucket burst.
    pub per_pod_burst: u32,
    /// One capture per client prefix per this many seconds (≥ 1).
    pub per_prefix_interval_seconds: u64,
    /// Extra never-capture field-name patterns (linear regex, ≤ 32, ≤ 128 bytes each).
    pub never_fields: Vec<String>,
}

impl Default for PayloadCaptureConfig {
    fn default() -> Self {
        PayloadCaptureConfig {
            enabled: false,
            keys: Vec::new(),
            active_key: String::new(),
            max_bytes: 128,
            max_snippets: 2,
            per_pod_per_second: 5,
            per_pod_burst: 10,
            per_prefix_interval_seconds: 10,
            never_fields: Vec::new(),
        }
    }
}

/// One recipient key: the uncompressed P-256 point, base64 or base64url (65 bytes).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecipientKeyConfig {
    /// Uncompressed public point (`04 || X || Y`), base64 or base64url.
    pub public_key: String,
    /// Label shown in the console.
    #[serde(default)]
    pub label: String,
}

/// A validated recipient key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientKey {
    /// Key id: the first 16 hex digits of SHA-256 over the point.
    pub kid: String,
    /// Uncompressed point.
    pub point: Vec<u8>,
}

/// The key id of an uncompressed P-256 point.
pub fn key_id(point: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, point);
    d.as_ref()[..8].iter().map(|b| format!("{b:02x}")).collect()
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let t = t.trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(t)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t))
        .ok()
}

fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

impl PayloadCaptureConfig {
    /// Checks bounds and keys; returns the validated keys (the active one first).
    pub fn validate(&self) -> Result<Vec<RecipientKey>, String> {
        if !(32..=256).contains(&self.max_bytes) {
            return Err("payloadCapture.maxBytes must be 32..256".into());
        }
        if !(1..=4).contains(&self.max_snippets) {
            return Err("payloadCapture.maxSnippets must be 1..4".into());
        }
        if self.per_pod_per_second == 0 || self.per_pod_per_second > 50 {
            return Err("payloadCapture.perPodPerSecond must be 1..50".into());
        }
        if self.per_prefix_interval_seconds == 0 {
            return Err("payloadCapture.perPrefixIntervalSeconds must be at least 1".into());
        }
        if self.never_fields.len() > 32 || self.never_fields.iter().any(|p| p.len() > 128) {
            return Err("payloadCapture.neverFields: at most 32 patterns of 128 bytes".into());
        }
        if self.keys.len() > MAX_KEYS {
            return Err(format!("payloadCapture.keys: at most {MAX_KEYS} keys"));
        }
        let mut keys: Vec<RecipientKey> = Vec::new();
        for (i, k) in self.keys.iter().enumerate() {
            let point = b64_decode(&k.public_key)
                .filter(|p| p.len() == 65 && p[0] == 4)
                .ok_or_else(|| {
                    format!("payloadCapture.keys[{i}]: not an uncompressed P-256 point")
                })?;
            if PrivateKey::generate(&ECDH_P256)
                .ok()
                .and_then(|sk| {
                    agreement::agree(
                        &sk,
                        UnparsedPublicKey::new(&ECDH_P256, &point[..]),
                        (),
                        |_| Ok(()),
                    )
                    .ok()
                })
                .is_none()
            {
                return Err(format!("payloadCapture.keys[{i}]: not a point on P-256"));
            }
            let kid = key_id(&point);
            if keys.iter().any(|x| x.kid == kid) {
                return Err(format!("payloadCapture.keys[{i}]: duplicate key {kid}"));
            }
            keys.push(RecipientKey { kid, point });
        }
        if self.enabled && keys.is_empty() {
            return Err("payloadCapture.enabled needs at least one key".into());
        }
        if !self.active_key.is_empty() {
            let at = keys
                .iter()
                .position(|k| k.kid == self.active_key)
                .ok_or_else(|| {
                    format!(
                        "payloadCapture.activeKey {} is not a listed key",
                        self.active_key
                    )
                })?;
            keys.swap(0, at);
        }
        Ok(keys)
    }
}

/// Seal output with the key schedule values (shared secret, key, base nonce) for the vectors.
type SealedWith = (Sealed, Vec<u8>, Vec<u8>, Vec<u8>);

/// One sealed snippet: the encapsulated key and the ciphertext with its tag.
struct Sealed {
    enc: Vec<u8>,
    ct: Vec<u8>,
}

fn i2osp2(n: usize) -> [u8; 2] {
    u16::try_from(n).unwrap_or(u16::MAX).to_be_bytes()
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    let tag = hmac::sign(&key, ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn hkdf_expand(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, prk);
    let mut out = Vec::with_capacity(len);
    let mut prev: Vec<u8> = Vec::new();
    let mut i = 1u8;
    while out.len() < len {
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(&prev);
        ctx.update(info);
        ctx.update(&[i]);
        prev = ctx.sign().as_ref().to_vec();
        out.extend_from_slice(&prev);
        i = i.wrapping_add(1);
    }
    out.truncate(len);
    out
}

fn labeled_extract(suite: &[u8], salt: &[u8], label: &str, ikm: &[u8]) -> [u8; 32] {
    let mut m = Vec::with_capacity(7 + suite.len() + label.len() + ikm.len());
    m.extend_from_slice(b"HPKE-v1");
    m.extend_from_slice(suite);
    m.extend_from_slice(label.as_bytes());
    m.extend_from_slice(ikm);
    hkdf_extract(salt, &m)
}

fn labeled_expand(suite: &[u8], prk: &[u8], label: &str, info: &[u8], len: usize) -> Vec<u8> {
    let mut m = Vec::with_capacity(9 + suite.len() + label.len() + info.len());
    m.extend_from_slice(&i2osp2(len));
    m.extend_from_slice(b"HPKE-v1");
    m.extend_from_slice(suite);
    m.extend_from_slice(label.as_bytes());
    m.extend_from_slice(info);
    hkdf_expand(prk, &m, len)
}

/// Shared secret, AEAD key and base nonce of HPKE base mode for `dh` and `enc || pkRm`.
fn key_schedule(
    dh: &[u8],
    kem_context: &[u8],
    info: &[u8],
    aead: u16,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut kem_suite = b"KEM".to_vec();
    kem_suite.extend_from_slice(&KEM_ID.to_be_bytes());
    let eae_prk = labeled_extract(&kem_suite, b"", "eae_prk", dh);
    let shared = labeled_expand(&kem_suite, &eae_prk, "shared_secret", kem_context, 32);
    let mut suite = b"HPKE".to_vec();
    suite.extend_from_slice(&KEM_ID.to_be_bytes());
    suite.extend_from_slice(&KDF_ID.to_be_bytes());
    suite.extend_from_slice(&aead.to_be_bytes());
    let psk_id_hash = labeled_extract(&suite, b"", "psk_id_hash", b"");
    let info_hash = labeled_extract(&suite, b"", "info_hash", info);
    let mut ks = vec![0u8];
    ks.extend_from_slice(&psk_id_hash);
    ks.extend_from_slice(&info_hash);
    let secret = labeled_extract(&suite, &shared, "secret", b"");
    let nk = if aead == AEAD_AES_128_GCM { 16 } else { 32 };
    let key = labeled_expand(&suite, &secret, "key", &ks, nk);
    let nonce = labeled_expand(&suite, &secret, "base_nonce", &ks, 12);
    (shared, key, nonce)
}

/// HPKE base-mode single-shot seal (sequence 0) with ephemeral key `sk_e`.
fn seal_with(
    sk_e: &PrivateKey,
    pk_r: &[u8],
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
    aead: u16,
) -> Option<SealedWith> {
    let enc = sk_e.compute_public_key().ok()?.as_ref().to_vec();
    let dh = agreement::agree(sk_e, UnparsedPublicKey::new(&ECDH_P256, pk_r), (), |s| {
        Ok(s.to_vec())
    })
    .ok()?;
    let mut kem_context = enc.clone();
    kem_context.extend_from_slice(pk_r);
    let (shared, key, nonce) = key_schedule(&dh, &kem_context, info, aead);
    let alg = if aead == AEAD_AES_128_GCM {
        &AES_128_GCM
    } else {
        &AES_256_GCM
    };
    let k = LessSafeKey::new(UnboundKey::new(alg, &key).ok()?);
    let n = Nonce::try_assume_unique_for_key(&nonce).ok()?;
    let mut ct = pt.to_vec();
    k.seal_in_place_append_tag(n, Aad::from(aad), &mut ct)
        .ok()?;
    Some((Sealed { enc, ct }, shared, key, nonce))
}

/// Associated data of an envelope (contract §15.12.5).
pub fn associated_data(
    request_id: &str,
    at_unix_ms: i64,
    finding: usize,
    rule: &str,
    kid: &str,
) -> Vec<u8> {
    format!("fastwaf.payload.v1\n{request_id}\n{at_unix_ms}\n{finding}\n{rule}\n{kid}").into_bytes()
}

/// Plaintext v1 of a snippet.
fn plaintext(s: &Snippet) -> Vec<u8> {
    let mut pt = Vec::with_capacity(HEADER + s.bytes.len());
    pt.push(VERSION);
    pt.push(u8::from(s.cut_before) | (u8::from(s.cut_after) << 1) | (u8::from(s.transformed) << 2));
    pt.extend_from_slice(&s.match_start.to_be_bytes());
    pt.extend_from_slice(&s.match_len.to_be_bytes());
    pt.extend_from_slice(&s.offset.to_be_bytes());
    pt.extend_from_slice(&s.bytes[..s.bytes.len().min(256)]);
    pt
}

fn zero(v: &mut [u8]) {
    for b in v.iter_mut() {
        *std::hint::black_box(b) = 0;
    }
}

/// Seals one snippet for `key`.
pub fn seal_snippet(
    key: &RecipientKey,
    snippet: &Snippet,
    aad: &[u8],
    finding: u32,
) -> Option<PayloadEnvelope> {
    let sk = PrivateKey::generate(&ECDH_P256).ok()?;
    let mut pt = plaintext(snippet);
    let info = format!("fastwaf.payload.v1 {}", key.kid);
    let r = seal_with(&sk, &key.point, info.as_bytes(), aad, &pt, AEAD_AES_256_GCM);
    zero(&mut pt);
    let (sealed, mut shared, mut k, _) = r?;
    zero(&mut shared);
    zero(&mut k);
    Some(PayloadEnvelope {
        v: VERSION,
        suite: SUITE,
        kid: key.kid.clone(),
        enc: b64url(&sealed.enc),
        ct: b64url(&sealed.ct),
        finding,
    })
}

/// Outcome counted in `fastwaf_payload_capture_total{result}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureResult {
    /// Sealed.
    Sealed,
    /// A rate cap refused it.
    RateCapped,
    /// The field is on the never-capture list.
    NeverField,
    /// No finding had a match position.
    NoLocation,
    /// The policy names a key this data plane does not hold.
    NoKey,
}

impl CaptureResult {
    /// Metric label.
    pub fn as_str(self) -> &'static str {
        match self {
            CaptureResult::Sealed => "sealed",
            CaptureResult::RateCapped => "rate_capped",
            CaptureResult::NeverField => "never_field",
            CaptureResult::NoLocation => "no_location",
            CaptureResult::NoKey => "no_key",
        }
    }
}

/// Process-wide payload capture: keys, caps and the never-capture list.
pub struct PayloadCapturer {
    keys: Vec<RecipientKey>,
    max_bytes: usize,
    max_snippets: usize,
    never: regex::Regex,
    rate: f64,
    burst: f64,
    prefix_interval: Duration,
    bucket: Mutex<(f64, Instant)>,
    prefixes: Mutex<HashMap<(IpAddr, u8), Instant>>,
    /// Compiled `neverFields` of policies, by policy digest (bounded).
    policy_never: Mutex<HashMap<String, Arc<PolicyNever>>>,
}

/// Compiled size limit of one policy `neverFields` pattern. The controller accepts a pattern
/// only when `(?i:<pattern>)` compiles under this limit (`fastwaf-controller` `lower.rs`), so
/// every accepted pattern compiles here.
pub const NEVER_FIELD_SIZE_LIMIT: usize = 1 << 16;

/// The compiled `neverFields` of one policy.
#[derive(Debug)]
enum PolicyNever {
    /// One case-insensitive regex per pattern (compiled one by one, so the list can never be
    /// too large as a whole).
    Patterns(Vec<regex::Regex>),
    /// A pattern did not compile: the policy captures nothing (fail closed).
    Invalid,
}

impl PolicyNever {
    fn compile(digest: &str, patterns: &[String]) -> Self {
        let mut out = Vec::with_capacity(patterns.len());
        for (i, p) in patterns.iter().enumerate() {
            match regex::RegexBuilder::new(&format!("(?i:{p})"))
                .size_limit(NEVER_FIELD_SIZE_LIMIT)
                .build()
            {
                Ok(r) => out.push(r),
                Err(e) => {
                    tracing::warn!(
                        policy_digest = digest,
                        index = i,
                        error = %e,
                        "payloadCapture.neverFields pattern does not compile: nothing is captured for this policy"
                    );
                    return PolicyNever::Invalid;
                }
            }
        }
        PolicyNever::Patterns(out)
    }

    /// Whether `field` (`None` = no field name) must not be captured.
    fn excludes(&self, field: Option<&str>) -> bool {
        match self {
            PolicyNever::Invalid => true,
            PolicyNever::Patterns(rs) => field.is_some_and(|n| rs.iter().any(|r| r.is_match(n))),
        }
    }
}

/// Most policies whose compiled `neverFields` are kept.
const POLICY_NEVER_CACHE: usize = 256;

/// What an effective policy opted into (`PolicyIr.payloadCapture`).
#[derive(Clone, Copy, Debug)]
pub struct PolicyCapture<'a> {
    /// The policy digest (cache key of its `neverFields`).
    pub digest: &'a str,
    /// The key to seal for; `None` = the active key.
    pub key_id: Option<&'a str>,
    /// Most snippets per event.
    pub max_snippets: usize,
    /// Extra never-capture field-name patterns.
    pub never_fields: &'a [String],
}

impl<'a> PolicyCapture<'a> {
    /// The opt-in of a compiled policy; `None` when the policy does not capture.
    pub fn of(p: &'a fastwaf_engine::CompiledPolicy, digest: &'a str) -> Option<Self> {
        let pc = p.ir.payload_capture.as_ref()?;
        Some(PolicyCapture {
            digest,
            key_id: pc.key_id.as_deref(),
            max_snippets: usize::from(pc.max_snippets),
            never_fields: &pc.never_fields,
        })
    }
}

impl std::fmt::Debug for PayloadCapturer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PayloadCapturer")
            .field(
                "kids",
                &self.keys.iter().map(|k| &k.kid).collect::<Vec<_>>(),
            )
            .finish()
    }
}

fn prefix_of(ip: IpAddr) -> (IpAddr, u8) {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            (IpAddr::from([o[0], o[1], o[2], 0]), 24)
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => prefix_of(IpAddr::V4(v4)),
            None => {
                let s = v6.segments();
                (IpAddr::from([s[0], s[1], s[2], 0, 0, 0, 0, 0]), 48)
            }
        },
    }
}

impl PayloadCapturer {
    /// The capturer of a configuration; `Ok(None)` when capture is off.
    pub fn new(cfg: &PayloadCaptureConfig) -> Result<Option<Self>, String> {
        let keys = cfg.validate()?;
        if !cfg.enabled {
            return Ok(None);
        }
        let mut pattern = format!("(?i)(?:{DEFAULT_NEVER_FIELDS})");
        for p in &cfg.never_fields {
            pattern.push_str(&format!("|(?i:{p})"));
        }
        let never = regex::RegexBuilder::new(&pattern)
            .size_limit(1 << 20)
            .build()
            .map_err(|e| format!("payloadCapture.neverFields: {e}"))?;
        let burst = f64::from(cfg.per_pod_burst.max(1));
        Ok(Some(PayloadCapturer {
            keys,
            max_bytes: cfg.max_bytes,
            max_snippets: cfg.max_snippets,
            never,
            rate: f64::from(cfg.per_pod_per_second),
            burst,
            prefix_interval: Duration::from_secs(cfg.per_prefix_interval_seconds),
            bucket: Mutex::new((burst, Instant::now())),
            prefixes: Mutex::new(HashMap::new()),
            policy_never: Mutex::new(HashMap::new()),
        }))
    }

    /// Most snippet bytes the engine keeps.
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    fn take_token(&self, now: Instant) -> bool {
        let Ok(mut b) = self.bucket.lock() else {
            return false;
        };
        let elapsed = now.saturating_duration_since(b.1).as_secs_f64();
        b.0 = (b.0 + elapsed * self.rate).min(self.burst);
        b.1 = now;
        if b.0 >= 1.0 {
            b.0 -= 1.0;
            true
        } else {
            false
        }
    }

    fn prefix_allows(&self, ip: Option<IpAddr>, now: Instant) -> bool {
        let Some(ip) = ip else {
            return true;
        };
        let key = prefix_of(ip);
        let Ok(mut t) = self.prefixes.lock() else {
            return false;
        };
        if let Some(last) = t.get(&key)
            && now.saturating_duration_since(*last) < self.prefix_interval
        {
            return false;
        }
        if t.len() >= PREFIX_TABLE {
            let interval = self.prefix_interval;
            t.retain(|_, at| now.saturating_duration_since(*at) < interval);
            if t.len() >= PREFIX_TABLE {
                return false;
            }
        }
        t.insert(key, now);
        true
    }

    /// Whether this data plane holds the key a policy names (the active key when it names none).
    pub fn has_key(&self, key_id: Option<&str>) -> bool {
        match key_id {
            Some(k) => self.keys.iter().any(|x| x.kid == k),
            None => !self.keys.is_empty(),
        }
    }

    fn policy_never(&self, p: &PolicyCapture<'_>) -> Option<Arc<PolicyNever>> {
        if p.never_fields.is_empty() {
            return None;
        }
        let mut cache = self
            .policy_never
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(r) = cache.get(p.digest) {
            return Some(Arc::clone(r));
        }
        if cache.len() >= POLICY_NEVER_CACHE {
            cache.clear();
        }
        let r = Arc::new(PolicyNever::compile(p.digest, p.never_fields));
        cache.insert(p.digest.to_owned(), Arc::clone(&r));
        Some(r)
    }

    /// Takes the snippets out of `findings` (always, so plaintext never leaves the request)
    /// and, for a non-allow event of a policy that opted in, seals the highest-scoring counted
    /// ones under the caps for the key the policy names. Returns the payload part of the event
    /// and the per-snippet results for the metric.
    pub fn capture(
        &self,
        findings: &mut [Finding],
        allowed: bool,
        request_id: &RequestId,
        at_unix_ms: i64,
        client: Option<IpAddr>,
        policy: &PolicyCapture<'_>,
    ) -> (PayloadCapture, Vec<CaptureResult>) {
        let mut snippets: Vec<(usize, Box<Snippet>)> = Vec::new();
        for (i, f) in findings.iter_mut().enumerate() {
            if let Some(s) = f.match_meta.as_mut().and_then(|m| m.snippet.take()) {
                snippets.push((i, s));
            }
        }
        let none = |reason| PayloadCapture {
            state: PayloadCapture::NOT_CAPTURED,
            reason: Some(reason),
            count: 0,
            envelopes: Vec::new(),
        };
        if allowed {
            return (none("allow_decision"), Vec::new());
        }
        let mut results = Vec::new();
        let key = match policy.key_id {
            Some(k) => self.keys.iter().find(|x| x.kid == k),
            None => self.keys.first(),
        };
        let Some(key) = key else {
            results.push(CaptureResult::NoKey);
            return (none("no_key"), results);
        };
        let mut candidates: Vec<(usize, Box<Snippet>)> = Vec::new();
        let mut never = false;
        let extra = self.policy_never(policy);
        for (i, s) in snippets {
            let f = &findings[i];
            if !f.counted || f.excluded_by.is_some() {
                continue;
            }
            if f.field.as_deref().is_some_and(|n| self.never.is_match(n))
                || extra
                    .as_ref()
                    .is_some_and(|r| r.excludes(f.field.as_deref()))
            {
                never = true;
                continue;
            }
            candidates.push((i, s));
        }
        if candidates.is_empty() {
            let r = if never {
                CaptureResult::NeverField
            } else {
                CaptureResult::NoLocation
            };
            results.push(r);
            return (none(r.as_str()), results);
        }
        candidates.sort_by_key(|(i, _)| (std::cmp::Reverse(findings[*i].score), *i));
        candidates.truncate(self.max_snippets.min(policy.max_snippets.max(1)));
        let now = Instant::now();
        if !self.prefix_allows(client, now) || !self.take_token(now) {
            results.push(CaptureResult::RateCapped);
            return (none("rate_capped"), results);
        }
        let mut envelopes = Vec::new();
        for (i, s) in candidates {
            let f = &findings[i];
            let rule = f
                .rule
                .clone()
                .or_else(|| f.class.map(|c| c.as_str().to_owned()))
                .unwrap_or_default();
            let aad = associated_data(request_id.as_str(), at_unix_ms, i, &rule, &key.kid);
            if let Some(e) = seal_snippet(key, &s, &aad, u32::try_from(i).unwrap_or(u32::MAX)) {
                envelopes.push(e);
                results.push(CaptureResult::Sealed);
            }
        }
        let count = u32::try_from(envelopes.len()).unwrap_or(0);
        (
            PayloadCapture {
                state: if count > 0 {
                    PayloadCapture::CAPTURED
                } else {
                    PayloadCapture::NOT_CAPTURED
                },
                reason: (count == 0).then_some("no_location"),
                count,
                envelopes,
            },
            results,
        )
    }
}

#[cfg(test)]
mod tests;
