//! Signed webhooks (`webhooks`): only what the sender signed with the shared secret passes, in
//! time and once.
//!
//! The signature covers the body as it is on the wire, so it is computed from the chunks while
//! they arrive and nothing is kept. A signature is remembered until its time is over, and
//! forgotten when the backend did not take the delivery: the sender then tries again.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use aws_lc_rs::{constant_time, hmac};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fastwaf_core::path_pattern::PathPattern;
use fastwaf_core::{
    CompileError, CompiledGuard, Feature, GuardDecision, GuardHit, GuardVisit, HeadFacts,
    HeaderList, PluginContext, Reason, RequestGuard, ResponseHead, SecretValues,
};
use fastwaf_ir::plugins::{
    SignatureEncodingIr, SignatureHashIr, WebhookIr, WebhookSignatureIr, WebhooksIr, ids,
};
use sha2::{Digest as _, Sha256};

use crate::guard::{invalid_rule, patterns};

/// Most secrets of one endpoint: the current one and those it replaces.
const MAX_KEYS: usize = 4;
/// Most signatures that are read from one request.
const MAX_SIGNATURES: usize = 8;
/// Longest value of a header that is read.
const MAX_HEADER: usize = 4096;
/// Deliveries a pod remembers.
const MAX_SEEN: usize = 200_000;
/// Stands for the time in the text before the body.
const TIMESTAMP: &str = "{timestamp}";

/// The `webhooks` plugin.
pub struct Webhooks;

struct Endpoint {
    rule: String,
    /// Keeps equal signatures of different endpoints apart.
    owner: String,
    paths: Vec<PathPattern>,
    ir: WebhookIr,
}

struct Compiled {
    endpoints: Vec<Arc<Endpoint>>,
    secrets: Option<Arc<dyn SecretValues>>,
}

impl RequestGuard for Webhooks {
    fn id(&self) -> &'static str {
        ids::WEBHOOKS
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledGuard>, CompileError> {
        let bad = |m: String| invalid_rule(ids::WEBHOOKS, m);
        let ir: WebhooksIr =
            serde_json::from_value(cx.config().clone()).map_err(|e| bad(e.to_string()))?;
        let mut endpoints = Vec::with_capacity(ir.endpoints.len());
        for mut e in ir.endpoints {
            if e.paths.is_empty() || e.keys.is_empty() || e.keys.len() > MAX_KEYS {
                return Err(bad(format!(
                    "{}: needs paths and 1 to {MAX_KEYS} keys",
                    e.name
                )));
            }
            if e.tolerance_ms == 0 {
                return Err(bad(format!("{}: needs a tolerance", e.name)));
            }
            if let WebhookSignatureIr::Header {
                header,
                timestamp_header,
                before,
                ..
            } = &mut e.signature
            {
                if timestamp_header.is_some() != before.contains(TIMESTAMP) {
                    return Err(bad(format!(
                        "{}: a time that is not signed proves nothing",
                        e.name
                    )));
                }
                header.make_ascii_lowercase();
                if let Some(t) = timestamp_header {
                    t.make_ascii_lowercase();
                }
            }
            endpoints.push(Arc::new(Endpoint {
                rule: format!("{}.{}", ids::WEBHOOKS, e.name),
                owner: format!("{}\0{}", cx.scope, e.name),
                paths: patterns(&e.paths).map_err(|m| bad(format!("{}: {m}", e.name)))?,
                ir: e,
            }));
        }
        Ok(Box::new(Compiled {
            endpoints,
            secrets: cx.secrets.cloned(),
        }))
    }
}

/// What a request says about its signature.
struct Claim {
    /// The signed text before the body.
    before: Vec<u8>,
    /// Any of these may be right.
    signatures: Vec<Vec<u8>>,
    /// Seconds since 1970; `None` for a sender that signs no time.
    time: Option<u64>,
}

fn text<'a>(headers: &'a HeaderList, name: &str) -> Option<&'a str> {
    let name = name.as_bytes();
    let v = headers.first(name).filter(|_| headers.count(name) == 1)?;
    (v.len() <= MAX_HEADER).then(|| std::str::from_utf8(v).ok().map(str::trim))?
}

fn seconds(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let n: u64 = digits.then(|| text.parse().ok())??;
    // Some senders write milliseconds; as seconds these would be the year 5138 and later.
    Some(if n >= 100_000_000_000 { n / 1000 } else { n })
}

fn decode(text: &str, encoding: SignatureEncodingIr) -> Option<Vec<u8>> {
    match encoding {
        SignatureEncodingIr::Base64 => STANDARD.decode(text).ok(),
        SignatureEncodingIr::Hex => {
            let nibble = |b: u8| char::from(b).to_digit(16);
            let pairs = text.as_bytes().chunks(2);
            pairs
                .map(|p| match *p {
                    [a, b] => u8::try_from(nibble(a)? * 16 + nibble(b)?).ok(),
                    _ => None,
                })
                .collect()
        }
    }
}

/// `t=1700000000,v1=5257…,v1=…`.
fn stripe(headers: &HeaderList) -> Option<Claim> {
    let (mut time, mut signatures) = (None, Vec::new());
    for part in text(headers, "stripe-signature")?.split(',') {
        match part.trim().split_once('=')? {
            ("t", v) if time.is_none() => time = Some(v),
            ("t", _) => return None,
            ("v1", v) if signatures.len() < MAX_SIGNATURES => {
                signatures.push(decode(v, SignatureEncodingIr::Hex)?);
            }
            _ => {}
        }
    }
    Some(Claim {
        before: format!("{}.", time?).into_bytes(),
        signatures,
        time: Some(seconds(time?)?),
    })
}

/// The headers of standardwebhooks.com, also under the names that Svix gives them.
fn standard(headers: &HeaderList) -> Option<Claim> {
    let prefix = ["webhook", "svix"]
        .into_iter()
        .find(|p| headers.first(format!("{p}-signature").as_bytes()).is_some())?;
    let id = text(headers, &format!("{prefix}-id"))?;
    let time = text(headers, &format!("{prefix}-timestamp"))?;
    let list = text(headers, &format!("{prefix}-signature"))?;
    // The parts are joined with dots, so an id with one could be read in another way.
    if id.is_empty() || id.contains('.') {
        return None;
    }
    let signatures = list
        .split_ascii_whitespace()
        .filter_map(|s| s.strip_prefix("v1,"))
        .take(MAX_SIGNATURES)
        .filter_map(|s| decode(s, SignatureEncodingIr::Base64))
        .collect();
    Some(Claim {
        before: format!("{id}.{time}.").into_bytes(),
        signatures,
        time: Some(seconds(time)?),
    })
}

impl Endpoint {
    fn covers(&self, head: &HeadFacts<'_>) -> bool {
        self.paths.iter().any(|p| p.restricts(&head.tx))
    }

    fn claim(&self, headers: &HeaderList) -> Option<Claim> {
        let claim = match &self.ir.signature {
            WebhookSignatureIr::Stripe => stripe(headers)?,
            WebhookSignatureIr::Standard => standard(headers)?,
            WebhookSignatureIr::Header {
                header,
                prefix,
                encoding,
                timestamp_header,
                before,
                ..
            } => {
                let signature = text(headers, header)?.strip_prefix(prefix.as_str())?;
                let time = match timestamp_header {
                    Some(h) => Some(text(headers, h)?),
                    None => None,
                };
                Claim {
                    before: before
                        .replace(TIMESTAMP, time.unwrap_or_default())
                        .into_bytes(),
                    signatures: vec![decode(signature, *encoding)?],
                    time: match time {
                        Some(t) => Some(seconds(t)?),
                        None => None,
                    },
                }
            }
        };
        (!claim.signatures.is_empty()).then_some(claim)
    }

    /// A running HMAC for every secret there is.
    fn macs(&self, secrets: &dyn SecretValues) -> Vec<hmac::Context> {
        let algorithm = match &self.ir.signature {
            WebhookSignatureIr::Header {
                hash: SignatureHashIr::Sha512,
                ..
            } => hmac::HMAC_SHA512,
            _ => hmac::HMAC_SHA256,
        };
        let keys = self.ir.keys.iter();
        keys.filter_map(|k| {
            let value = secrets.get(&self.ir.secret, k)?;
            let value = value.trim_ascii();
            let decoded;
            let value = if self.ir.signature == WebhookSignatureIr::Standard {
                decoded = STANDARD
                    .decode(value.strip_prefix(b"whsec_").unwrap_or(value))
                    .ok()?;
                decoded.as_slice()
            } else {
                value
            };
            let key = (!value.is_empty()).then(|| hmac::Key::new(algorithm, value))?;
            Some(hmac::Context::with_key(&key))
        })
        .collect()
    }

    fn refuse(&self, reason: Reason, code: &'static str) -> GuardDecision {
        let hit = GuardHit {
            rule: self.rule.clone(),
            family: ids::WEBHOOKS,
            score: 0,
            tag: None,
        };
        if self.ir.block {
            GuardDecision::Deny {
                hit,
                reason,
                code,
                retry_after: None,
            }
        } else {
            GuardDecision::Note(vec![hit])
        }
    }

    /// Checks what the head tells and begins with the signature.
    fn begin(
        self: &Arc<Self>,
        head: &HeadFacts<'_>,
        secrets: Option<&dyn SecretValues>,
        now: u64,
    ) -> Result<Delivery, GuardDecision> {
        let unsigned = |code| self.refuse(Reason::Unauthenticated, code);
        let claim = self
            .claim(head.tx.headers)
            .ok_or_else(|| unsigned("webhook.signature"))?;
        let tolerance = self.ir.tolerance_ms.div_ceil(1000);
        if claim.time.is_some_and(|t| t.abs_diff(now) > tolerance) {
            return Err(unsigned("webhook.timestamp"));
        }
        let mut macs = secrets.map(|s| self.macs(s)).unwrap_or_default();
        if macs.is_empty() {
            return Err(unsigned("webhook.secret"));
        }
        for m in &mut macs {
            m.update(&claim.before);
        }
        // What was signed names a delivery: it can carry signatures with several secrets.
        let mut content = Sha256::new();
        content.update(self.owner.as_bytes());
        content.update([0]);
        content.update(&claim.before);
        Ok(Delivery {
            endpoint: Arc::clone(self),
            macs,
            content,
            signatures: claim.signatures,
            timed: claim.time.is_some(),
            ticket: None,
        })
    }
}

impl CompiledGuard for Compiled {
    fn honours_allow(&self) -> bool {
        false
    }

    fn visit(&self, head: &HeadFacts<'_>) -> (GuardDecision, Option<Box<dyn GuardVisit>>) {
        let secrets = self.secrets.as_deref();
        if secrets.is_some_and(SecretValues::offline) {
            return (GuardDecision::Pass, None);
        }
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let now = now.unwrap_or_default().as_secs();
        let mut decision = GuardDecision::Pass;
        let mut deliveries = Vec::new();
        for e in self.endpoints.iter().filter(|e| e.covers(head)) {
            match e.begin(head, secrets, now) {
                Ok(d) => deliveries.push(d),
                Err(d) => decision = super::join(decision, d),
            }
        }
        if deliveries.is_empty() || matches!(decision, GuardDecision::Deny { .. }) {
            return (decision, None);
        }
        (decision, Some(Box::new(Visit(deliveries))))
    }

    fn visits(&self) -> bool {
        true
    }
}

/// One request at one endpoint.
struct Delivery {
    endpoint: Arc<Endpoint>,
    macs: Vec<hmac::Context>,
    content: Sha256,
    signatures: Vec<Vec<u8>>,
    timed: bool,
    ticket: Option<Ticket>,
}

struct Visit(Vec<Delivery>);

impl Delivery {
    fn finish(&mut self, complete: bool, seen: &'static Seen) -> GuardDecision {
        let e = &self.endpoint;
        if !complete {
            return e.refuse(Reason::Unauthenticated, "webhook.body");
        }
        let signatures = &self.signatures;
        let signed = std::mem::take(&mut self.macs)
            .into_iter()
            .map(hmac::Context::sign)
            .any(|tag| {
                signatures.iter().any(|s| {
                    constant_time::verify_slices_are_equal(tag.as_ref(), s.as_slice()).is_ok()
                })
            });
        if !signed {
            return e.refuse(Reason::Unauthenticated, "webhook.signature");
        }
        let content = std::mem::take(&mut self.content).finalize();
        // A time may be ahead by the tolerance and is then good for twice as long.
        let factor = if self.timed { 2 } else { 1 };
        let keep = Duration::from_millis(e.ir.tolerance_ms) * factor;
        match seen.take(content.into(), Instant::now(), keep) {
            Some(ticket) => {
                self.ticket = Some(ticket);
                GuardDecision::Pass
            }
            None => e.refuse(Reason::AccessDenied, "webhook.replay"),
        }
    }
}

impl GuardVisit for Visit {
    fn wants_raw(&self) -> bool {
        true
    }

    fn on_raw(&mut self, chunk: &[u8]) {
        for d in &mut self.0 {
            d.content.update(chunk);
            for m in &mut d.macs {
                m.update(chunk);
            }
        }
    }

    fn on_raw_end(&mut self, complete: bool) -> GuardDecision {
        let mut decision = GuardDecision::Pass;
        for d in &mut self.0 {
            decision = super::join(decision, d.finish(complete, &SEEN));
        }
        decision
    }

    fn on_response(&mut self, head: &ResponseHead<'_>, _documented: Option<bool>) {
        if head.status < 400 {
            for t in self.0.iter_mut().filter_map(|d| d.ticket.as_mut()) {
                t.keep = true;
            }
        }
    }

    fn on_refused(&mut self) {}
}

/// Deliveries whose time is not over.
struct Seen {
    max: usize,
    until: Mutex<HashMap<[u8; 32], Instant>>,
}

static SEEN: LazyLock<Seen> = LazyLock::new(|| Seen::new(MAX_SEEN));

/// A delivery on its way; forgotten when dropped, unless it is to be kept.
struct Ticket {
    seen: &'static Seen,
    id: [u8; 32],
    keep: bool,
}

impl Seen {
    fn new(max: usize) -> Self {
        Seen {
            max,
            until: Mutex::default(),
        }
    }

    /// `None` when the delivery was there before or is on its way.
    fn take(&'static self, id: [u8; 32], now: Instant, keep: Duration) -> Option<Ticket> {
        let mut map = self.until.lock().unwrap_or_else(PoisonError::into_inner);
        if map.get(&id).is_some_and(|until| *until > now) {
            return None;
        }
        if map.len() >= self.max {
            map.retain(|_, until| *until > now);
            if map.len() >= self.max {
                // Only signed deliveries are here, so this takes a very busy sender. Those
                // whose time ends first go.
                let mut ends: Vec<Instant> = map.values().copied().collect();
                let middle = ends.len() / 2;
                let (_, end, _) = ends.select_nth_unstable(middle);
                let end = *end;
                map.retain(|_, until| *until > end);
            }
        }
        map.insert(id, now + keep);
        Some(Ticket {
            seen: self,
            id,
            keep: false,
        })
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if !self.keep {
            let map = self.seen.until.lock();
            map.unwrap_or_else(PoisonError::into_inner).remove(&self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deliveries_are_taken_once_until_their_time_is_over() {
        let seen: &'static Seen = Box::leak(Box::new(Seen::new(4)));
        let (now, minute) = (Instant::now(), Duration::from_secs(60));
        let first = seen.take([1; 32], now, minute).unwrap();
        assert!(seen.take([1; 32], now, minute).is_none(), "on its way");
        drop(first);
        let mut second = seen.take([1; 32], now, minute).unwrap();
        second.keep = true;
        drop(second);
        assert!(seen.take([1; 32], now + minute / 2, minute).is_none());
        assert!(seen.take([1; 32], now + minute, minute).is_some());
        for i in 0..20 {
            let mut t = seen
                .take([i; 32], now + minute * 2, minute * (i.into()))
                .unwrap();
            t.keep = true;
        }
        assert!(seen.until.lock().unwrap().len() <= 4);
    }

    #[test]
    fn times_and_encodings() {
        assert_eq!(seconds("1700000000"), Some(1_700_000_000));
        assert_eq!(seconds("1700000000123"), Some(1_700_000_000));
        for bad in ["", "-1", "+5", "1.5", "99999999999999999999999"] {
            assert_eq!(seconds(bad), None, "{bad}");
        }
        assert_eq!(
            decode("0aFf", SignatureEncodingIr::Hex),
            Some(vec![10, 255])
        );
        assert_eq!(decode("0a1", SignatureEncodingIr::Hex), None);
        assert_eq!(decode("zz", SignatureEncodingIr::Hex), None);
    }
}
