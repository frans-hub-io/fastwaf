//! Records the endpoints of an API as its traffic shows them (`api-discovery`), into the
//! inventory of the process ([`fastwaf_core::inventory`]). It never refuses a request.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use fastwaf_core::inventory::{self, Endpoint, Observation};
use fastwaf_core::shape::{Shape, is_identifier};
use fastwaf_core::{
    CompileError, CompiledGuard, Feature, GuardDecision, GuardVisit, HeadFacts, HeaderList,
    PluginContext, RequestGuard, ResponseHead,
};
use fastwaf_ir::plugins::{ApiDiscoveryIr, ids};

use crate::guard::invalid_rule;

const FORM: &str = "application/x-www-form-urlencoded";
/// Parameters of one request that are looked at.
const MAX_FIELDS: usize = 128;

/// The `api-discovery` plugin.
pub struct ApiDiscovery;

struct Compiled;

struct Visit {
    seen: Observation,
    media: Option<String>,
}

impl RequestGuard for ApiDiscovery {
    fn id(&self) -> &'static str {
        ids::API_DISCOVERY
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledGuard>, CompileError> {
        serde_json::from_value::<ApiDiscoveryIr>(cx.config().clone())
            .map_err(|e| invalid_rule(ids::API_DISCOVERY, e.to_string()))?;
        Ok(Box::new(Compiled))
    }
}

/// The media type of `headers` without its parameters.
fn media(headers: &HeaderList) -> Option<String> {
    let v = std::str::from_utf8(headers.first(b"content-type")?).ok()?;
    let v = v.split(';').next()?.trim().to_ascii_lowercase();
    let fits = v.len() <= 100
        && v.split('/').count() == 2
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/.+-_".contains(&b));
    fits.then_some(v)
}

fn is_json(media: &str) -> bool {
    media == "application/json" || media.ends_with("+json")
}

/// Kinds of credentials a request carries, whether they are valid or not.
fn credentials(headers: &HeaderList) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let mut add = |k: &str| out.insert(k.to_owned(), 1);
    if let Some(a) = headers.first(b"authorization") {
        let scheme = a.split(|b| *b == b' ').next().unwrap_or(a);
        if scheme.eq_ignore_ascii_case(b"bearer") {
            add("bearer");
        } else if scheme.eq_ignore_ascii_case(b"basic") {
            add("basic");
        } else {
            add("authorization");
        }
    }
    if [&b"x-api-key"[..], b"api-key", b"apikey"]
        .iter()
        .any(|n| headers.first(n).is_some())
    {
        add("apiKey");
    }
    if headers.first(b"cookie").is_some() {
        add("cookie");
    }
    if out.is_empty() {
        out.insert("none".to_owned(), 1);
    }
    out
}

/// Adds `value` under a name that is no data itself.
fn add_field(to: &mut BTreeMap<String, Shape>, name: &[u8], value: &[u8]) {
    let (Ok(name), Ok(value)) = (std::str::from_utf8(name), std::str::from_utf8(value)) else {
        return;
    };
    if name.is_empty() || is_identifier(name) {
        return;
    }
    to.entry(name.to_owned())
        .or_default()
        .merge(Shape::text(value), &mut 1);
}

impl CompiledGuard for Compiled {
    fn visit(&self, head: &HeadFacts<'_>) -> (GuardDecision, Option<Box<dyn GuardVisit>>) {
        let tx = &head.tx;
        let text = |b: &[u8]| std::str::from_utf8(b).ok().map(str::to_owned);
        let (Some(path), Some(method)) = (text(tx.path), text(tx.method)) else {
            return (GuardDecision::Pass, None);
        };
        if !matches!(
            method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "QUERY"
        ) {
            return (GuardDecision::Pass, None);
        }
        let mut query = BTreeMap::new();
        for (n, v) in head.query.iter().take(MAX_FIELDS) {
            add_field(&mut query, n, v);
        }
        // `httproute/<ns>/<name>/<rule>`: the rules of a route are one API.
        let route = match head.route.match_indices('/').nth(2) {
            Some((at, _)) => &head.route[..at],
            None => head.route,
        };
        let host = text(tx.authority).unwrap_or_default().to_ascii_lowercase();
        let visit = Visit {
            media: media(tx.headers),
            seen: Observation {
                route: route.to_owned(),
                host: host.split(':').next().unwrap_or_default().to_owned(),
                path,
                method,
                endpoint: Endpoint {
                    requests: 1,
                    credentials: credentials(tx.headers),
                    query,
                    ..Endpoint::default()
                },
            },
        };
        (GuardDecision::Pass, Some(Box::new(visit)))
    }

    fn visits(&self) -> bool {
        true
    }

    fn honours_allow(&self) -> bool {
        false
    }
}

impl GuardVisit for Visit {
    fn wants_body(&self) -> bool {
        self.media.as_deref() == Some(FORM)
    }

    fn on_body(&mut self, fields: &[(&[u8], &[u8])]) -> GuardDecision {
        let mut members = BTreeMap::new();
        for (n, v) in fields.iter().take(MAX_FIELDS) {
            add_field(&mut members, n.strip_prefix(b"/").unwrap_or(n), v);
        }
        let shape = Shape {
            objects: 1,
            members,
            ..Shape::default()
        };
        self.seen.endpoint.bodies.insert(FORM.to_owned(), shape);
        GuardDecision::Pass
    }

    fn wants_shape(&self) -> bool {
        self.media.as_deref().is_some_and(is_json)
    }

    fn on_shape(&mut self, shape: &Shape) {
        if let Some(m) = &self.media {
            self.seen.endpoint.bodies.insert(m.clone(), shape.clone());
        }
    }

    fn on_response(&mut self, head: &ResponseHead<'_>, documented: Option<bool>) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let mut seen = std::mem::take(&mut self.seen);
        let e = &mut seen.endpoint;
        e.first_seen_ms = now;
        e.last_seen_ms = now;
        e.statuses = BTreeMap::from([(head.status, 1)]);
        e.undocumented = documented.map(|d| u64::from(!d));
        // What the backend refused says nothing about what it accepts.
        if (200..400).contains(&head.status) {
            e.answers = media(head.headers).into_iter().collect::<BTreeSet<_>>();
        } else {
            e.bodies.clear();
            e.query.clear();
        }
        inventory::record(seen);
    }

    fn on_refused(&mut self) {}
}
