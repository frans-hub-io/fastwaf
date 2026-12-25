//! `FastWafRoutePolicy`: what a rule of an `HTTPRoute` or `GRPCRoute` does that the Gateway API
//! has no field for: WebSocket limits, compression, caching and authentication.
//!
//! - A policy targets a whole route or, with `sectionName`, one named rule. For each setting the
//!   policy of the rule counts, then the policy of the route; so a policy of a rule cannot take
//!   the authentication of the route away, only replace it.
//! - Of two policies for one target the older counts.
//! - A rule whose policy cannot be applied as written answers 500. This includes a policy that
//!   lost its target to an older one, when it asks for an authentication the rule does not get.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use fastwaf_core::Digest;
use fastwaf_gw_model::http::{
    AuthenticationIr, CacheRuleIr, ClaimHeaderIr, CompressionIr, ContentCodingIr, FetchIr,
    JwtAlgorithmIr, JwtIr, JwtIssuerIr, JwtKeysIr, OidcEndpointsIr, OidcIr, RuleFeaturesIr,
    TokenSourceIr, WebSocketIr,
};
use fastwaf_gw_model::ir::RouteKindIr;
use fastwaf_http_core::{JwtAlgorithm, JwtIssuer, JwtKeys, JwtVerifier};
use serde::Deserialize;
use serde_json::Value;

use crate::certs::{self, LOGIN_SECRET_TYPE, LoginSecret};
use crate::model::{CaConfigMapView, GATEWAY_GROUP, GatewayView, RoutePolicyView, RouteView};
use crate::model::{route_kind_name, route_kind_of};
use crate::plan::{GwWorld, NsName, namespace_allowed};
use crate::refs::{MAX_GATEWAY_REFS, is_object_name};
use crate::status::{Condition, reasons, types};

/// JSON bytes the settings of all rules of one Gateway may take in its snapshot.
const MAX_GATEWAY_POLICY_BYTES: usize = 8 * 1024 * 1024;
/// How much of it the routes of one namespace may take.
const MAX_NAMESPACE_POLICY_BYTES: usize = MAX_GATEWAY_POLICY_BYTES / 2;
/// Largest inline key set.
pub const MAX_INLINE_JWKS: usize = 32 * 1024;
const DEFAULT_CLOCK_SKEW_SECONDS: u32 = 30;
const DEFAULT_MIN_COMPRESS_BYTES: u32 = 1024;
const DEFAULT_ALGORITHMS: [JwtAlgorithmIr; 2] = [JwtAlgorithmIr::RS256, JwtAlgorithmIr::ES256];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Spec {
    #[serde(rename = "targetRefs")]
    _target_refs: Value,
    web_socket: Option<WebSocketSpec>,
    compression: Option<CompressionSpec>,
    cache: Option<CacheSpec>,
    authentication: Option<AuthenticationSpec>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WebSocketSpec {
    max_frame_bytes: Option<u32>,
    max_message_bytes: Option<u32>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum CodingSpec {
    Br,
    Gzip,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompressionSpec {
    encodings: Option<Vec<CodingSpec>>,
    #[serde(default)]
    types: Vec<String>,
    min_bytes: Option<u32>,
    #[serde(default)]
    sensitive: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CacheSpec {
    #[serde(default)]
    key_headers: Vec<String>,
    #[serde(default)]
    ignore_headers: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthenticationSpec {
    jwt: Option<JwtSpec>,
    oidc: Option<OidcSpec>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct JwtSpec {
    issuers: Vec<IssuerSpec>,
    token_sources: Option<Vec<SourceSpec>>,
    #[serde(default)]
    optional: bool,
    #[serde(default)]
    claim_headers: Vec<ClaimHeaderIr>,
    #[serde(default)]
    forward_token: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IssuerSpec {
    issuer: String,
    audiences: Vec<String>,
    algorithms: Option<Vec<JwtAlgorithmIr>>,
    jwks: JwksSpec,
    clock_skew_seconds: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct JwksSpec {
    inline: Option<String>,
    url: Option<String>,
    ca_certificates: Option<String>,
}

#[derive(Clone, Copy, Deserialize)]
enum SourceKind {
    Bearer,
    Header,
    Cookie,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SourceSpec {
    #[serde(rename = "type")]
    kind: SourceKind,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecretRefSpec {
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EndpointsSpec {
    authorization: String,
    token: String,
    jwks: String,
    end_session: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OidcSpec {
    issuer: String,
    endpoints: Option<EndpointsSpec>,
    ca_certificates: Option<String>,
    client_id: String,
    secret_ref: SecretRefSpec,
    #[serde(default)]
    scopes: Vec<String>,
    algorithms: Option<Vec<JwtAlgorithmIr>>,
    cookie_name: Option<String>,
    callback_path: Option<String>,
    logout_path: Option<String>,
    after_logout_url: Option<String>,
    session_seconds: Option<u32>,
    #[serde(default)]
    claim_headers: Vec<ClaimHeaderIr>,
    #[serde(default)]
    forward_access_token: bool,
}

/// What the policies of a rule add to it.
#[derive(Clone, Debug, Default)]
pub(crate) struct Settings {
    pub(crate) features: RuleFeaturesIr,
    /// The Secret behind `authentication.oidc`; its digest is not in `features` yet.
    pub(crate) login: Option<Arc<LoginSecret>>,
    /// Ports of the servers the proxy asks for keys and tokens.
    pub(crate) fetch_ports: BTreeSet<u16>,
}

/// Why a policy cannot be applied.
#[derive(Clone, Debug)]
struct Fault {
    reason: &'static str,
    message: String,
    /// It is the reference, not the settings.
    reference: bool,
}

fn invalid(message: impl Into<String>) -> Fault {
    Fault {
        reason: reasons::INVALID,
        message: message.into(),
        reference: false,
    }
}

/// The port of an `https` URL of a server the proxy may ask.
fn server_port(url: &str, field: &str, fetch: &FetchIr) -> Result<u16, Fault> {
    let bad = |why: &str| invalid(format!("{field} {url:?} {why}"));
    let uri: ::http::Uri = url.parse().map_err(|_| bad("is not a URL"))?;
    let host = uri.host().unwrap_or_default();
    let authority = uri.authority().map_or("", |a| a.as_str());
    if uri.scheme_str() != Some("https") || host.is_empty() || authority.contains('@') {
        return Err(bad("is not an https URL of a plain host"));
    }
    let literal = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = literal.parse::<IpAddr>()
        && !fetch.permits(ip)
    {
        return Err(bad("has an address that is not public or allowed"));
    }
    Ok(uri.port_u16().unwrap_or(443))
}

fn ca_bundle(pem: Option<String>, field: &str) -> Result<Option<String>, Fault> {
    let Some(pem) = pem else { return Ok(None) };
    let view = CaConfigMapView {
        key: NsName::default(),
        ca_pem: Some(pem),
        problem: None,
    };
    let certs = certs::client_ca(&view)
        .map_err(|e| invalid(format!("{field}: {}", e.replace("ca.crt", "the bundle"))))?;
    Ok(Some(certs::bundle_pem(&certs)))
}

fn lower(names: Vec<String>) -> Vec<String> {
    names.iter().map(|n| n.to_ascii_lowercase()).collect()
}

fn claims(list: Vec<ClaimHeaderIr>) -> Vec<ClaimHeaderIr> {
    list.into_iter()
        .map(|c| ClaimHeaderIr {
            header: c.header.to_ascii_lowercase(),
            ..c
        })
        .collect()
}

fn jwt(spec: JwtSpec, fetch: &FetchIr, ports: &mut BTreeSet<u16>) -> Result<JwtIr, Fault> {
    let mut issuers = Vec::with_capacity(spec.issuers.len());
    for (i, s) in spec.issuers.into_iter().enumerate() {
        let at = format!("authentication.jwt.issuers[{i}].jwks");
        let keys = match (s.jwks.inline, s.jwks.url) {
            (Some(jwks), None) => {
                if s.jwks.ca_certificates.is_some() {
                    return Err(invalid(format!("{at}.caCertificates needs a url")));
                }
                if jwks.len() > MAX_INLINE_JWKS {
                    return Err(invalid(format!(
                        "{at}.inline is larger than {MAX_INLINE_JWKS} bytes"
                    )));
                }
                JwtKeysIr::Inline { jwks }
            }
            (None, Some(url)) => {
                ports.insert(server_port(&url, &format!("{at}.url"), fetch)?);
                let ca_pem = ca_bundle(s.jwks.ca_certificates, &format!("{at}.caCertificates"))?;
                JwtKeysIr::Remote { url, ca_pem }
            }
            _ => return Err(invalid(format!("{at} needs either inline or url"))),
        };
        let algorithms = s.algorithms.unwrap_or_else(|| DEFAULT_ALGORITHMS.to_vec());
        if let JwtKeysIr::Inline { jwks } = &keys {
            // The same check as in the proxy, which must not get keys it cannot use.
            JwtVerifier::new(JwtIssuer {
                issuer: "keys".into(),
                audiences: vec!["keys".into()],
                algorithms: vec![JwtAlgorithm::RS256],
                keys: JwtKeys::Inline(jwks.clone()),
                clock_skew: std::time::Duration::ZERO,
            })
            .map_err(|e| invalid(format!("{at}.inline: {e}")))?;
        }
        issuers.push(JwtIssuerIr {
            issuer: s.issuer,
            audiences: s.audiences,
            algorithms,
            keys,
            clock_skew_seconds: s.clock_skew_seconds.unwrap_or(DEFAULT_CLOCK_SKEW_SECONDS),
        });
    }
    let sources = match spec.token_sources {
        None => vec![TokenSourceIr::Bearer],
        Some(list) => list
            .into_iter()
            .map(|s| match (s.kind, s.name) {
                (SourceKind::Bearer, None) => Ok(TokenSourceIr::Bearer),
                (SourceKind::Header, Some(name)) => Ok(TokenSourceIr::Header {
                    name: name.to_ascii_lowercase(),
                }),
                (SourceKind::Cookie, Some(name)) => Ok(TokenSourceIr::Cookie { name }),
                _ => Err(invalid(
                    "authentication.jwt.tokenSources: Header and Cookie need a name, Bearer has none",
                )),
            })
            .collect::<Result<_, _>>()?,
    };
    Ok(JwtIr {
        issuers,
        sources,
        optional: spec.optional,
        claim_headers: claims(spec.claim_headers),
        forward_token: spec.forward_token,
    })
}

fn oidc(spec: OidcSpec, fetch: &FetchIr, ports: &mut BTreeSet<u16>) -> Result<OidcIr, Fault> {
    let at = "authentication.oidc";
    let issuer_port = server_port(&spec.issuer, &format!("{at}.issuer"), fetch)?;
    match &spec.endpoints {
        Some(e) => {
            for (name, url) in [("token", &e.token), ("jwks", &e.jwks)] {
                ports.insert(server_port(url, &format!("{at}.endpoints.{name}"), fetch)?);
            }
        }
        // Where the discovered endpoints are is not known; 443 is the usual port.
        None => ports.extend([issuer_port, 443]),
    }
    Ok(OidcIr {
        issuer: spec.issuer,
        endpoints: spec.endpoints.map(|e| OidcEndpointsIr {
            authorization: e.authorization,
            token: e.token,
            jwks: e.jwks,
            end_session: e.end_session,
        }),
        ca_pem: ca_bundle(spec.ca_certificates, &format!("{at}.caCertificates"))?,
        client_id: spec.client_id,
        credentials: Digest::sha256(b""),
        scopes: spec.scopes,
        algorithms: spec
            .algorithms
            .unwrap_or_else(|| DEFAULT_ALGORITHMS.to_vec()),
        cookie_name: spec.cookie_name.unwrap_or_else(|| "fastwaf-session".into()),
        callback_path: spec
            .callback_path
            .unwrap_or_else(|| "/oauth2/callback".into()),
        logout_path: spec.logout_path.unwrap_or_else(|| "/oauth2/logout".into()),
        after_logout: spec.after_logout_url,
        session_seconds: spec.session_seconds.unwrap_or(8 * 3600),
        claim_headers: claims(spec.claim_headers),
        forward_access_token: spec.forward_access_token,
    })
}

/// The settings `spec` asks for and the name of the Secret they need.
fn read(spec: &Value, fetch: &FetchIr) -> Result<(Settings, Option<String>), Fault> {
    let spec: Spec =
        serde_json::from_value(spec.clone()).map_err(|e| invalid(format!("spec: {e}")))?;
    let mut fetch_ports = BTreeSet::new();
    let mut secret = None;
    let authentication = match spec.authentication {
        None => None,
        Some(AuthenticationSpec {
            jwt: Some(s),
            oidc: None,
        }) => Some(AuthenticationIr::Jwt(jwt(s, fetch, &mut fetch_ports)?)),
        Some(AuthenticationSpec {
            jwt: None,
            oidc: Some(s),
        }) => {
            secret = Some(s.secret_ref.name.clone());
            let oidc = oidc(s, fetch, &mut fetch_ports)?;
            Some(AuthenticationIr::Oidc(Box::new(oidc)))
        }
        Some(_) => return Err(invalid("authentication needs either jwt or oidc")),
    };
    let features = RuleFeaturesIr {
        web_socket: spec.web_socket.map(|s| {
            let d = WebSocketIr::default();
            let max_message_bytes = s.max_message_bytes.unwrap_or(d.max_message_bytes);
            WebSocketIr {
                max_frame_bytes: s.max_frame_bytes.unwrap_or(max_message_bytes),
                max_message_bytes,
            }
        }),
        compression: spec.compression.map(|s| CompressionIr {
            encodings: match s.encodings {
                None => vec![ContentCodingIr::Brotli, ContentCodingIr::Gzip],
                Some(list) => list
                    .into_iter()
                    .map(|c| match c {
                        CodingSpec::Br => ContentCodingIr::Brotli,
                        CodingSpec::Gzip => ContentCodingIr::Gzip,
                    })
                    .collect(),
            },
            types: lower(s.types),
            min_bytes: s.min_bytes.unwrap_or(DEFAULT_MIN_COMPRESS_BYTES),
            sensitive: s.sensitive,
        }),
        cache: spec.cache.map(|s| CacheRuleIr {
            key_headers: lower(s.key_headers),
            ignore_headers: lower(s.ignore_headers),
        }),
        authentication,
        ..RuleFeaturesIr::default()
    };
    let problems = features.problems();
    if !problems.is_empty() {
        return Err(invalid(format!("not valid: {}", problems.join("; "))));
    }
    let settings = Settings {
        features,
        login: None,
        fetch_ports,
    };
    Ok((settings, secret))
}

/// The kind and name of a route, and one of its rules.
type Target = (RouteKindIr, NsName, Option<String>);

fn targets(p: &RoutePolicyView) -> impl Iterator<Item = Target> + '_ {
    p.target_refs.iter().filter_map(|t| {
        let kind = route_kind_of(&t.kind).filter(|k| k.is_http() && t.group == GATEWAY_GROUP)?;
        let route = NsName::new(p.meta.key.namespace.clone(), t.name.clone());
        Some((kind, route, t.section_name.clone()))
    })
}

/// What became of one policy on one Gateway.
#[derive(Default)]
struct Outcome {
    generation: i64,
    applied: BTreeSet<String>,
    faults: Vec<Fault>,
}

/// The `FastWafRoutePolicy` objects by target, oldest first, as one Gateway sees them.
pub(crate) struct RoutePolicies<'a> {
    by_target: BTreeMap<Target, Vec<&'a RoutePolicyView>>,
    fetch: FetchIr,
    /// Secrets over the Gateway's limit; they are not read.
    over: BTreeSet<NsName>,
    room: usize,
    /// What the routes of each namespace took of it.
    used: BTreeMap<String, usize>,
    read: BTreeMap<NsName, Result<Settings, Fault>>,
    outcomes: BTreeMap<NsName, Outcome>,
    /// Secrets in use that were never read, and why.
    pub(crate) unread: BTreeSet<String>,
}

fn index(world: &GwWorld) -> BTreeMap<Target, Vec<&RoutePolicyView>> {
    let mut out: BTreeMap<Target, Vec<&RoutePolicyView>> = BTreeMap::new();
    for p in &world.route_policies {
        for t in targets(p) {
            let list = out.entry(t).or_default();
            if !list.iter().any(|o| o.meta.key == p.meta.key) {
                list.push(p);
            }
        }
    }
    for list in out.values_mut() {
        list.sort_by(|a, b| a.meta.age_key().cmp(&b.meta.age_key()));
    }
    out
}

/// The Secrets of the logins on the routes that name `gw`, those of older policies first: up to
/// [`MAX_GATEWAY_REFS`] to read, and the others.
pub(crate) fn login_secrets(world: &GwWorld, gw: &GatewayView) -> (Vec<NsName>, BTreeSet<NsName>) {
    let (mut wanted, mut over) = (Vec::new(), BTreeSet::new());
    let mut policies: Vec<(&RoutePolicyView, NsName)> = world
        .route_policies
        .iter()
        .filter(|p| world.gateway_namespaces.contains(&p.meta.key.namespace))
        .filter_map(|p| {
            let name = p
                .spec
                .pointer("/authentication/oidc/secretRef/name")
                .and_then(Value::as_str)
                .filter(|n| is_object_name(n))?;
            Some((p, NsName::new(p.meta.key.namespace.clone(), name)))
        })
        .collect();
    policies.sort_by(|a, b| a.0.meta.age_key().cmp(&b.0.meta.age_key()));
    for (p, secret) in policies {
        if wanted.contains(&secret) || over.contains(&secret) {
            continue;
        }
        let used = targets(p).any(|(kind, name, _)| {
            world.routes.iter().any(|r| {
                r.kind == kind
                    && r.meta.key == name
                    && r.parent_refs.iter().any(|x| x.is_gateway(&gw.meta.key))
                    && gw
                        .listeners
                        .iter()
                        .any(|l| namespace_allowed(world, gw, l, &name.namespace))
            })
        });
        if !used {
            continue;
        }
        if wanted.len() < MAX_GATEWAY_REFS {
            wanted.push(secret);
        } else {
            over.insert(secret);
        }
    }
    (wanted, over)
}

fn asks_for_authentication(p: &RoutePolicyView) -> bool {
    p.spec.get("authentication").is_some_and(|a| !a.is_null())
}

fn shown(route: &RouteView, rule: usize, name: Option<&str>) -> String {
    let kind = route_kind_name(route.kind);
    match name {
        Some(name) => format!("{kind} {} rule {rule} ({name})", route.meta.key),
        None => format!("{kind} {} rule {rule}", route.meta.key),
    }
}

impl<'a> RoutePolicies<'a> {
    pub(crate) fn new(world: &'a GwWorld, gw: &GatewayView) -> RoutePolicies<'a> {
        RoutePolicies {
            by_target: index(world),
            fetch: world.dataplane.tenancy.fetch(),
            over: login_secrets(world, gw).1,
            room: MAX_GATEWAY_POLICY_BYTES,
            used: BTreeMap::new(),
            read: BTreeMap::new(),
            outcomes: BTreeMap::new(),
            unread: BTreeSet::new(),
        }
    }

    fn settings(&mut self, world: &GwWorld, p: &RoutePolicyView) -> Result<Settings, Fault> {
        let key = &p.meta.key;
        if let Some(done) = self.read.get(key) {
            return done.clone();
        }
        let out = read(&p.spec, &self.fetch).and_then(|(mut settings, secret)| {
            if let Some(name) = secret {
                settings.login = Some(self.login(world, &key.namespace, &name)?);
            }
            Ok(settings)
        });
        self.read.insert(key.clone(), out.clone());
        out
    }

    fn login(
        &mut self,
        world: &GwWorld,
        namespace: &str,
        name: &str,
    ) -> Result<Arc<LoginSecret>, Fault> {
        let secret = NsName::new(namespace, name);
        let fault = |reason: &'static str, why: String| Fault {
            reason,
            message: format!("Secret {secret}: {why}"),
            reference: true,
        };
        let bad = reasons::INVALID_SECRET_REF;
        if !world.gateway_namespaces.iter().any(|n| n == namespace) {
            return Err(fault(
                bad,
                "the namespace is not in gateway.namespaces, so the controller cannot read its Secrets".into(),
            ));
        }
        if !is_object_name(name) {
            return Err(fault(bad, "not a valid object name".into()));
        }
        if self.over.contains(&secret) {
            return Err(fault(
                bad,
                format!(
                    "the routes of the Gateway use more than {MAX_GATEWAY_REFS} distinct login Secrets; this one is not read"
                ),
            ));
        }
        if let Some(why) = world.unread_logins.get(&secret) {
            self.unread.insert(format!("{secret}: Secret {why}"));
            return Err(fault(reasons::PENDING, why.clone()));
        }
        match world.logins.get(&secret).map(|l| &l.data) {
            None => Err(fault(
                bad,
                format!("not found; it needs type {LOGIN_SECRET_TYPE}"),
            )),
            Some(Err(e)) => Err(fault(bad, e.clone())),
            Some(Ok(s)) => Ok(Arc::clone(s)),
        }
    }

    fn outcome(&mut self, p: &RoutePolicyView) -> &mut Outcome {
        let out = self.outcomes.entry(p.meta.key.clone()).or_default();
        out.generation = p.meta.generation;
        out
    }

    fn fault(&mut self, p: &RoutePolicyView, fault: Fault) {
        let faults = &mut self.outcome(p).faults;
        if !faults.iter().any(|f| f.message == fault.message) {
            faults.push(fault);
        }
    }

    /// The policies of a rule: the ones that count and the ones that lost their target.
    fn of_rule(
        &self,
        route: &RouteView,
        name: Option<&str>,
    ) -> (Vec<&'a RoutePolicyView>, Vec<(&'a RoutePolicyView, NsName)>) {
        let key = |section| (route.kind, route.meta.key.clone(), section);
        let lists = [
            name.and_then(|n| self.by_target.get(&key(Some(n.to_owned())))),
            self.by_target.get(&key(None)),
        ];
        let (mut winners, mut losers): (Vec<&'a RoutePolicyView>, Vec<_>) = Default::default();
        for list in lists.into_iter().flatten() {
            let Some((first, rest)) = list.split_first() else {
                continue;
            };
            winners.push(first);
            losers.extend(rest.iter().map(|l| (*l, first.meta.key.clone())));
        }
        (winners, losers)
    }

    /// What the policies add to rule `index` of `route`; `None` without a policy, an error when
    /// the rule must not be served.
    pub(crate) fn for_rule(
        &mut self,
        world: &GwWorld,
        route: &RouteView,
        index: usize,
        name: Option<&str>,
    ) -> Option<Result<Settings, String>> {
        let (winners, losers) = self.of_rule(route, name);
        if winners.is_empty() {
            return None;
        }
        let at = shown(route, index, name);
        let mut out = Settings::default();
        let mut refused: Option<String> = None;
        for p in &winners {
            let settings = match self.settings(world, p) {
                Ok(s) => s,
                Err(f) => {
                    refused.get_or_insert_with(|| {
                        format!("FastWafRoutePolicy {}: {}", p.meta.key, f.message)
                    });
                    self.fault(p, f);
                    continue;
                }
            };
            let s = settings.features;
            let grpc = route.kind == RouteKindIr::Grpc;
            let login = matches!(s.authentication, Some(AuthenticationIr::Oidc(_)));
            if grpc
                && (login || s.web_socket.is_some() || s.compression.is_some() || s.cache.is_some())
            {
                let why = format!("{at}: only authentication.jwt is supported for a GRPCRoute");
                refused.get_or_insert_with(|| why.clone());
                self.fault(p, invalid(why));
                continue;
            }
            let f = &mut out.features;
            f.web_socket = f.web_socket.take().or(s.web_socket);
            f.compression = f.compression.take().or(s.compression);
            f.cache = f.cache.take().or(s.cache);
            if f.authentication.is_none() && s.authentication.is_some() {
                f.authentication = s.authentication;
                out.login = settings.login;
                out.fetch_ports = settings.fetch_ports;
            }
        }
        let protected = out.features.authentication.is_some();
        for (p, winner) in losers {
            let mut message =
                format!("the older FastWafRoutePolicy {winner} already applies to {at}");
            if !protected && asks_for_authentication(p) {
                message.push_str(
                    ", without authentication; the rule answers 500 until one of them is changed",
                );
                refused.get_or_insert_with(|| {
                    format!(
                        "FastWafRoutePolicy {} asks for authentication, but the older {winner} applies",
                        p.meta.key
                    )
                });
            }
            self.fault(
                p,
                Fault {
                    reason: reasons::CONFLICTED,
                    message,
                    reference: false,
                },
            );
        }
        if refused.is_none() {
            let size = serde_json::to_vec(&out.features).map_or(usize::MAX, |v| v.len());
            let ns = &route.meta.key.namespace;
            let own = self.used.get(ns).copied().unwrap_or(0).saturating_add(size);
            match self.room.checked_sub(size) {
                Some(left) if own <= MAX_NAMESPACE_POLICY_BYTES => {
                    self.room = left;
                    self.used.insert(ns.clone(), own);
                }
                left => {
                    let (whose, max) = match left {
                        Some(_) => ("namespace", MAX_NAMESPACE_POLICY_BYTES),
                        None => ("Gateway", MAX_GATEWAY_POLICY_BYTES),
                    };
                    let why = format!(
                        "{at}: the policies of the {whose}'s routes take more than {max} bytes; older routes keep theirs"
                    );
                    self.refuse(route, name, reasons::LIMIT_EXCEEDED, &why);
                    refused = Some(why);
                }
            }
        }
        Some(match refused {
            Some(why) => Err(why),
            None => {
                for p in winners {
                    self.outcome(p).applied.insert(at.clone());
                }
                Ok(out)
            }
        })
    }

    /// What is taken so far, for [`Self::give_back`].
    pub(crate) fn taken(&self) -> (usize, BTreeMap<String, usize>) {
        (self.room, self.used.clone())
    }

    /// Undoes what was taken since: the route is not served by the Gateway.
    pub(crate) fn give_back(&mut self, taken: (usize, BTreeMap<String, usize>)) {
        (self.room, self.used) = taken;
    }

    /// Records that a rule is not served although its policies could be read.
    pub(crate) fn refuse(
        &mut self,
        route: &RouteView,
        name: Option<&str>,
        reason: &'static str,
        why: &str,
    ) {
        for p in self.of_rule(route, name).0 {
            self.fault(
                p,
                Fault {
                    reason,
                    message: why.to_owned(),
                    reference: false,
                },
            );
        }
    }

    /// [`Self::refuse`] for a rule that was served by [`Self::for_rule`].
    pub(crate) fn withdraw(
        &mut self,
        route: &RouteView,
        index: usize,
        name: Option<&str>,
        why: &str,
    ) {
        let at = shown(route, index, name);
        for p in self.of_rule(route, name).0 {
            self.outcome(p).applied.remove(&at);
        }
        self.refuse(route, name, reasons::INVALID, &format!("{at}: {why}"));
    }

    /// Records the targets that name a rule `route` does not have.
    pub(crate) fn check_sections(&mut self, route: &RouteView, names: &BTreeSet<&str>) {
        let missing: Vec<(&'a RoutePolicyView, String)> = self
            .by_target
            .iter()
            .filter(|((kind, name, _), _)| *kind == route.kind && *name == route.meta.key)
            .filter_map(|((_, _, section), list)| Some((section.as_deref()?, list)))
            .filter(|(section, _)| !names.contains(section))
            .flat_map(|(section, list)| list.iter().map(move |p| (*p, section.to_owned())))
            .collect();
        for (p, section) in missing {
            let kind = route_kind_name(route.kind);
            let message = format!("{kind} {} has no rule named {section}", route.meta.key);
            self.fault(
                p,
                Fault {
                    reason: reasons::TARGET_NOT_FOUND,
                    message,
                    reference: false,
                },
            );
        }
    }

    /// The policies that count for some rule of `route`, by name.
    pub(crate) fn names(&self, route: &RouteView, rules: &[Option<&str>]) -> BTreeSet<String> {
        rules
            .iter()
            .flat_map(|r| self.of_rule(route, *r).0)
            .map(|p| p.meta.key.to_string())
            .collect()
    }

    /// The conditions of every policy that targets a route of the Gateway.
    pub(crate) fn statuses(self) -> Vec<(NsName, Vec<Condition>)> {
        self.outcomes
            .into_iter()
            .map(|(key, o)| {
                let g = o.generation;
                let shown = |list: Vec<&Fault>| {
                    list.iter()
                        .map(|f| f.message.as_str())
                        .collect::<Vec<_>>()
                        .join("; ")
                };
                let all = shown(o.faults.iter().collect());
                let accepted = match o.faults.first() {
                    None => Condition::new(
                        types::ACCEPTED,
                        true,
                        reasons::ACCEPTED,
                        format!("applies to {}", list(&o.applied)),
                        g,
                    ),
                    Some(_) if !o.applied.is_empty() => Condition::new(
                        types::ACCEPTED,
                        true,
                        reasons::ACCEPTED,
                        format!("applies to {}; not everywhere: {all}", list(&o.applied)),
                        g,
                    ),
                    Some(f) => {
                        let served =
                            matches!(f.reason, reasons::CONFLICTED | reasons::TARGET_NOT_FOUND);
                        let end = if served {
                            ""
                        } else {
                            "; the target rules answer 500"
                        };
                        Condition::new(types::ACCEPTED, false, f.reason, format!("{all}{end}"), g)
                    }
                };
                let reference: Vec<&Fault> = o.faults.iter().filter(|f| f.reference).collect();
                let resolved = match reference.first() {
                    None => Condition::new(
                        types::RESOLVED_REFS,
                        true,
                        reasons::RESOLVED_REFS,
                        "all references resolved",
                        g,
                    ),
                    Some(f) => {
                        let reason = f.reason;
                        let message = shown(reference);
                        Condition::new(types::RESOLVED_REFS, false, reason, message, g)
                    }
                };
                (key, vec![accepted, resolved])
            })
            .collect()
    }
}

/// The first few of `items` and how many more there are.
fn list(items: &BTreeSet<String>) -> String {
    const SHOWN: usize = 8;
    let mut out = items
        .iter()
        .take(SHOWN)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if items.len() > SHOWN {
        out.push_str(&format!(" and {} more", items.len() - SHOWN));
    }
    out
}
