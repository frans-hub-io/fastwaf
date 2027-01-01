//! Test helpers for the inspection plugins: a policy with the native base rules and
//! some extension objects, and requests, responses and messages driven through the engine.

pub mod https;
pub mod mmdb;

use std::sync::Arc;
use std::time::{Duration, Instant};

use fastwaf_core::{
    AdapterKind, BodyChunk, ClientGeo, GatewayKind, HeaderList, Ja4, PendingOutcome, Phases,
    PluginRegistry, RequestHead, RequestId, ResponseChanges, ResponseHead, Step, TxMeta, Verdict,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::{ApiModel, CanonicalJson, ExtensionIr, ExtensionRef, PolicyIr};
use fastwaf_rules::{BASE_RULES_YAML, LoadLimits, load_rule_set_yaml};
use serde::Serialize;

/// The address of the test client.
pub const CLIENT: &str = "203.0.113.5";

/// An extension object from a typed configuration.
pub fn object(plugin: &str, config: &impl Serialize) -> ExtensionIr {
    ExtensionIr {
        plugin: plugin.to_owned(),
        version: 1,
        config: serde_json::to_value(config).expect("config"),
    }
}

/// A policy in `enforceKnown` mode with the base rules and `extensions`.
pub fn policy(
    registry: &PluginRegistry,
    extensions: Vec<ExtensionIr>,
    tune: impl FnOnce(&mut PolicyIr),
) -> Arc<CompiledPolicy> {
    try_policy(registry, extensions, tune).expect("policy")
}

/// [`policy`] with an API model.
pub fn policy_with_api(
    registry: &PluginRegistry,
    api: ApiModel,
    extensions: Vec<ExtensionIr>,
    tune: impl FnOnce(&mut PolicyIr),
) -> Arc<CompiledPolicy> {
    build(registry, Some(api), extensions, tune).expect("policy")
}

/// [`policy`], or the messages of its compile errors.
pub fn try_policy(
    registry: &PluginRegistry,
    extensions: Vec<ExtensionIr>,
    tune: impl FnOnce(&mut PolicyIr),
) -> Result<Arc<CompiledPolicy>, Vec<String>> {
    build(registry, None, extensions, tune)
}

fn build(
    registry: &PluginRegistry,
    api: Option<ApiModel>,
    extensions: Vec<ExtensionIr>,
    tune: impl FnOnce(&mut PolicyIr),
) -> Result<Arc<CompiledPolicy>, Vec<String>> {
    let mut objects = ObjectStore::new();
    let rules = load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default())
        .expect("base rules")
        .rule_set;
    let mut ir = PolicyIr::with_defaults(objects.add_rule_set(rules).expect("rules"));
    ir.api = api.map(|a| objects.add_api_model(a).expect("api"));
    for e in extensions {
        let digest = e.digest().expect("digest");
        ir.extensions.push(ExtensionRef {
            plugin: e.plugin.clone(),
            digest,
        });
        objects.insert_extension(digest, e);
    }
    tune(&mut ir);
    compile_policy(&ir, &objects, registry, &CompileLimits::default())
        .map(Arc::new)
        .map_err(|d| d.into_iter().map(|d| d.message).collect())
}

/// A header list.
pub fn headers(pairs: &[(&str, &str)]) -> HeaderList {
    let mut h = HeaderList::new();
    for (k, v) in pairs {
        h.push(k.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    h
}

/// A transaction after its request head, with the step it gave.
pub fn begin(
    policy: &Arc<CompiledPolicy>,
    method: &str,
    path: &str,
    head: &[(&str, &str)],
    end_of_stream: bool,
) -> (Transaction, Step) {
    begin_from(
        (ClientGeo::default(), None),
        policy,
        method,
        path,
        head,
        end_of_stream,
    )
}

/// [`begin`] with a country and network of the client.
pub fn begin_from(
    (geo, ja4): (ClientGeo, Option<Ja4>),
    policy: &Arc<CompiledPolicy>,
    method: &str,
    path: &str,
    head: &[(&str, &str)],
    end_of_stream: bool,
) -> (Transaction, Step) {
    let mut tx = Transaction::new(
        Arc::clone(policy),
        TxMeta {
            request_id: RequestId::generate(),
            adapter: AdapterKind::Embedded,
            gateway: GatewayKind::Fastwaf,
            started: Instant::now(),
        },
    );
    tx.set_wall_ceiling(Duration::from_secs(5));
    tx.set_route_key("httproute/demo/orders/rule/0".into());
    tx.set_client_geo(geo);
    tx.set_client_ja4(ja4);
    tx.set_challenge_keys(Arc::new(fastwaf_core::ChallengeKeys::of_process([7; 32])));
    let h = headers(head);
    let step = tx.on_request_headers(&RequestHead {
        method: method.as_bytes(),
        path_and_query: path.as_bytes(),
        authority: b"www.example.com",
        scheme: b"https",
        headers: &h,
        client_ip: CLIENT.parse().ok(),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream,
    });
    (tx, step)
}

/// A POST with a body whose files `scanner` looks at.
pub async fn upload(
    policy: &Arc<CompiledPolicy>,
    scanner: Arc<dyn fastwaf_core::FileScanner>,
    content_type: &str,
    body: &[u8],
) -> (Transaction, Verdict) {
    let mut tx = Transaction::new(
        Arc::clone(policy),
        TxMeta {
            request_id: RequestId::generate(),
            adapter: AdapterKind::Embedded,
            gateway: GatewayKind::Fastwaf,
            started: Instant::now(),
        },
    );
    tx.set_file_scanner(scanner);
    let h = headers(&[("content-type", content_type)]);
    let mut step = tx.on_request_headers(&RequestHead {
        method: b"POST",
        path_and_query: b"/upload",
        authority: b"www.example.com",
        scheme: b"https",
        headers: &h,
        client_ip: CLIENT.parse().ok(),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: false,
    });
    if matches!(step, Step::NeedBody) {
        step = tx.on_request_body(BodyChunk {
            data: body,
            end_of_stream: true,
            last_delivery: true,
        });
    }
    match settle(&mut tx, step).await {
        Step::Done(v) => (tx, v),
        _ => panic!("the request was not decided"),
    }
}

/// A whole request; `None` as body means the head ends it.
pub fn request(
    policy: &Arc<CompiledPolicy>,
    method: &str,
    path: &str,
    head: &[(&str, &str)],
    body: Option<&[u8]>,
) -> (Transaction, Verdict) {
    let (mut tx, mut step) = begin(policy, method, path, head, body.is_none());
    if let (Step::NeedBody, Some(data)) = (&step, body) {
        step = tx.on_request_body(BodyChunk {
            data,
            end_of_stream: true,
            last_delivery: true,
        });
    }
    match step {
        Step::Done(v) => (tx, v),
        _ => panic!("the request was not decided"),
    }
}

/// A POST with a JSON body.
pub fn post_json(policy: &Arc<CompiledPolicy>, path: &str, body: &str) -> (Transaction, Verdict) {
    request(
        policy,
        "POST",
        path,
        &[("content-type", "application/json")],
        Some(body.as_bytes()),
    )
}

/// Awaits pending work and resumes until the step is something else.
pub async fn settle(tx: &mut Transaction, mut step: Step) -> Step {
    while let Step::Pending(p) = step {
        let outcome = tokio_timeout(p.deadline, p.work).await;
        step = tx.resume(outcome);
    }
    step
}

async fn tokio_timeout(
    deadline: Instant,
    work: fastwaf_core::BoxFut<'static, PendingOutcome>,
) -> PendingOutcome {
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), work)
        .await
        .unwrap_or(PendingOutcome::DeadlineExceeded)
}

/// What a response became.
#[derive(Debug, Default)]
pub struct Answer {
    /// The blocking verdict.
    pub refused: Option<Verdict>,
    /// The body the client gets.
    pub body: Vec<u8>,
    /// Header changes of every call.
    pub changes: Vec<ResponseChanges>,
}

impl Answer {
    /// The body as text.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Passes a response in `parts` (one part is the whole body of a buffered response).
pub fn respond(
    tx: &mut Transaction,
    status: u16,
    head: &[(&str, &str)],
    parts: &[&[u8]],
) -> Answer {
    let h = headers(head);
    let mut out = Answer::default();
    let mut step = tx.on_response_headers(&ResponseHead {
        status,
        headers: &h,
    });
    out.changes.push(tx.take_response_changes());
    for (i, data) in parts.iter().enumerate() {
        match step {
            Step::NeedBody => {
                let end = i + 1 == parts.len();
                step = tx.on_response_body(BodyChunk {
                    data,
                    end_of_stream: end,
                    last_delivery: end,
                });
                let c = tx.take_response_changes();
                if !matches!(step, Step::Done(_)) {
                    out.body
                        .extend_from_slice(c.body.as_deref().unwrap_or(data));
                }
                out.changes.push(c);
            }
            Step::Done(_) => break,
            _ => out.body.extend_from_slice(data),
        }
    }
    if let Step::Done(v) = step {
        out.refused = Some(v);
    }
    out
}

/// Rule ids of the findings of a transaction.
pub fn rules(tx: &Transaction) -> Vec<String> {
    tx.findings()
        .iter()
        .filter_map(|f| f.rule.clone())
        .collect()
}
