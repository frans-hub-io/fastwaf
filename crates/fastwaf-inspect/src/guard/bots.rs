//! Rules for automated clients (`bot-protection`). The first rule that matches a request acts.
//!
//! The `challenge` action answers a page whose script searches a number, so that the SHA-256 of
//! a signed token and the number starts with zero bits, and keeps both in a cookie. The token is
//! bound to the client address, the `User-Agent` and the host, and has an end. Nothing is
//! stored: every pod with the same key can check the cookie.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::{constant_time, digest, hmac};
use fastwaf_core::path_pattern::PathPattern;
use fastwaf_core::{
    ChallengeKeys, CompileError, CompiledGuard, Feature, GuardDecision, GuardHit, HeadFacts,
    LimitKey, PluginContext, Reason, RequestGuard,
};
use fastwaf_ir::plugins::{BotActionIr, BotProtectionIr, BotRuleIr, BotSign, ids};

use crate::guard::{invalid_rule, patterns, valid_tag};

/// The `bot-protection` plugin.
pub struct BotProtection;

/// Cookie with a solved challenge.
pub const COOKIE: &str = "fw_ch";
const PAGE: &str = include_str!("challenge.html");
/// Most cookies of our name that are checked.
const MAX_COOKIES: usize = 4;

/// Programs and libraries that name themselves.
const TOOLS: &[&str] = &[
    "aiohttp",
    "apache-httpclient",
    "axios/",
    "curl/",
    "go-http-client",
    "guzzlehttp",
    "headlesschrome",
    "httpie/",
    "java/",
    "libwww-perl",
    "node-fetch",
    "okhttp/",
    "phantomjs",
    "playwright",
    "postmanruntime",
    "puppeteer",
    "python-httpx",
    "python-requests",
    "python-urllib",
    "ruby",
    "scrapy",
    "selenium",
    "undici",
    "wget/",
];
/// Parts of the names of crawlers.
const CRAWLERS: &[&str] = &["bot", "crawl", "spider", "slurp", "facebookexternalhit"];

struct Rule {
    ir: BotRuleIr,
    paths: Vec<PathPattern>,
    id: String,
}

struct Compiled {
    rules: Vec<Rule>,
    bits: u32,
    valid: Duration,
}

impl RequestGuard for BotProtection {
    fn id(&self) -> &'static str {
        ids::BOT_PROTECTION
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledGuard>, CompileError> {
        let bad = |m: String| invalid_rule(ids::BOT_PROTECTION, m);
        let ir: BotProtectionIr =
            serde_json::from_value(cx.config().clone()).map_err(|e| bad(e.to_string()))?;
        if !(8..=22).contains(&ir.difficulty) || !(60..=604_800).contains(&ir.valid_seconds) {
            return Err(bad("difficulty or validity out of range".into()));
        }
        let mut rules = Vec::with_capacity(ir.rules.len());
        for mut r in ir.rules {
            if matches!(&r.action, BotActionIr::Tag(t) if !valid_tag(t)) {
                return Err(bad(format!("{}: not a valid tag", r.name)));
            }
            for ua in &mut r.user_agents {
                *ua = ua.to_ascii_lowercase();
            }
            rules.push(Rule {
                id: format!("{}.{}", ids::BOT_PROTECTION, r.name),
                paths: patterns(&r.paths)
                    .map_err(|m| invalid_rule(ids::BOT_PROTECTION, format!("{}: {m}", r.name)))?,
                ir: r,
            });
        }
        Ok(Box::new(Compiled {
            rules,
            bits: ir.difficulty,
            valid: Duration::from_secs(ir.valid_seconds),
        }))
    }
}

/// What a request shows about its client.
struct Client<'a> {
    agent: String,
    head: &'a HeadFacts<'a>,
}

fn has_any(text: &str, parts: &[&str]) -> bool {
    parts.iter().any(|p| text.contains(p))
}

impl Client<'_> {
    fn shows(&self, sign: BotSign) -> bool {
        let sent = |name: &[u8]| {
            self.head
                .tx
                .headers
                .first(name)
                .is_some_and(|v| !v.is_empty())
        };
        match sign {
            BotSign::NoUserAgent => self.agent.is_empty(),
            BotSign::Tool => has_any(&self.agent, TOOLS),
            BotSign::Crawler => has_any(&self.agent, CRAWLERS),
            BotSign::FakeBrowser => {
                self.agent.starts_with("mozilla/5.0")
                    && has_any(&self.agent, &["chrome/", "firefox/", "safari/"])
                    && !has_any(&self.agent, CRAWLERS)
                    && (!sent(b"accept-language")
                        || !sent(b"accept-encoding")
                        // Sent over HTTPS only, which a fingerprint proves.
                        || self.head.tx.client_ja4.is_some() && !sent(b"sec-fetch-mode"))
            }
        }
    }
}

impl Rule {
    fn matches(&self, c: &Client<'_>) -> bool {
        let (r, tx) = (&self.ir, &c.head.tx);
        // An exemption needs the path to be certain; the other actions take every reading of it.
        let exempts = r.action == BotActionIr::Allow;
        let path = |p: &PathPattern| {
            if exempts {
                tx.path_resolved && p.covers(tx.path)
            } else {
                p.restricts(tx)
            }
        };
        (self.paths.is_empty() || self.paths.iter().any(path))
            && (r.methods.is_empty() || r.methods.iter().any(|m| m.as_bytes() == tx.method))
            && (r.user_agents.is_empty() || r.user_agents.iter().any(|u| c.agent.contains(u)))
            && (r.asns.is_empty() || tx.client_geo.asn.is_some_and(|n| r.asns.contains(&n)))
            && (r.signs.is_empty() || r.signs.iter().any(|s| c.shows(*s)))
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The signature of a token for the client of `head`.
fn sign(key: &[u8], token: &str, head: &HeadFacts<'_>) -> String {
    let mut cx = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    let client = head.tx.client_ip.map(LimitKey::client_ip);
    let host = head.tx.authority.to_ascii_lowercase();
    for part in [
        &b"fastwaf challenge 1"[..],
        token.as_bytes(),
        &host,
        client.as_ref().map_or(b"", |k| &k.0),
        head.tx.headers.first(b"user-agent").unwrap_or(b""),
    ] {
        cx.update(&(part.len() as u64).to_be_bytes());
        cx.update(part);
    }
    cx.sign().as_ref()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// True when the SHA-256 of `text` starts with `bits` zero bits.
fn solved(text: &str, bits: u32) -> bool {
    let d = digest::digest(&digest::SHA256, text.as_bytes());
    let start = d.as_ref()[..4]
        .iter()
        .fold(0_u32, |n, b| n << 8 | u32::from(*b));
    start.leading_zeros() >= bits
}

impl Compiled {
    fn token(&self, keys: &ChallengeKeys, head: &HeadFacts<'_>, now: u64) -> Option<String> {
        let token = format!("{}.{}", now + self.valid.as_secs(), self.bits);
        let signature = sign(keys.iter().next()?, &token, head);
        Some(format!("{token}.{signature}"))
    }

    /// `<end>.<bits>.<signature>.<number>`.
    fn accepts(&self, cookie: &str, keys: &ChallengeKeys, head: &HeadFacts<'_>, now: u64) -> bool {
        let Some((signed, number)) = cookie.rsplit_once('.') else {
            return false;
        };
        let Some((token, signature)) = signed.rsplit_once('.') else {
            return false;
        };
        let Some((end, bits)) = token.split_once('.') else {
            return false;
        };
        let (Ok(end), Ok(bits)) = (end.parse::<u64>(), bits.parse::<u32>()) else {
            return false;
        };
        end > now
            // A shorter validity in the policy also holds for tokens handed out before.
            && end <= now + self.valid.as_secs()
            && bits >= self.bits
            && number.len() <= 12
            && solved(&format!("{signed}.{number}"), bits)
            && keys.iter().any(|k| {
                let ours = sign(k, token, head);
                constant_time::verify_slices_are_equal(ours.as_bytes(), signature.as_bytes()).is_ok()
            })
    }

    fn passed(&self, keys: &ChallengeKeys, head: &HeadFacts<'_>, now: u64) -> bool {
        head.tx
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(b"cookie"))
            .flat_map(|h| h.value.split(|b| *b == b';'))
            .filter_map(|c| std::str::from_utf8(c.trim_ascii()).ok())
            .filter_map(|c| c.strip_prefix(COOKIE)?.strip_prefix('='))
            .take(MAX_COOKIES)
            .any(|c| self.accepts(c, keys, head, now))
    }

    fn page(&self, token: &str) -> String {
        PAGE.replace("{token}", token)
            .replace("{bits}", &self.bits.to_string())
            .replace("{seconds}", &self.valid.as_secs().to_string())
    }
}

/// A page helps only a browser that loads a document.
fn shows_pages(head: &HeadFacts<'_>) -> bool {
    head.tx.method == b"GET"
        && head
            .tx
            .headers
            .first(b"accept")
            .is_some_and(|a| a.windows(9).any(|w| w.eq_ignore_ascii_case(b"text/html")))
}

impl CompiledGuard for Compiled {
    fn check(&self, head: &HeadFacts<'_>) -> GuardDecision {
        let agent = head.tx.headers.first(b"user-agent").unwrap_or(b"");
        let client = Client {
            agent: String::from_utf8_lossy(agent).to_ascii_lowercase(),
            head,
        };
        let Some(rule) = self.rules.iter().find(|r| r.matches(&client)) else {
            return GuardDecision::Pass;
        };
        let mut hit = GuardHit {
            rule: rule.id.clone(),
            family: ids::BOT_PROTECTION,
            score: 0,
            tag: None,
        };
        let reason = Reason::BotProtection;
        match &rule.ir.action {
            BotActionIr::Allow => return GuardDecision::Pass,
            BotActionIr::Log => {}
            BotActionIr::Tag(t) => hit.tag = Some(t.clone()),
            BotActionIr::Score(n) => hit.score = *n,
            BotActionIr::Block => {
                return GuardDecision::Deny {
                    hit,
                    reason,
                    code: "bot-protection.block",
                    retry_after: None,
                };
            }
            BotActionIr::Challenge => {
                let now = unix_now();
                let keys = head.tx.challenge_keys;
                if keys.is_some_and(|k| self.passed(k, head, now)) {
                    return GuardDecision::Pass;
                }
                let token = keys
                    .filter(|_| shows_pages(head))
                    .and_then(|k| self.token(k, head, now));
                return match token {
                    Some(t) => GuardDecision::Challenge {
                        hit,
                        reason,
                        code: "bot-protection.challenge",
                        page: self.page(&t),
                    },
                    None => GuardDecision::Deny {
                        hit,
                        reason,
                        code: "bot-protection.challenge",
                        retry_after: None,
                    },
                };
            }
        }
        GuardDecision::Note(vec![hit])
    }
}
