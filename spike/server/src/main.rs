use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::any;
use envoy_types::pb::envoy::config::core::v3::{HeaderValue, HeaderValueOption};
use envoy_types::pb::envoy::r#type::v3::HttpStatus;
use envoy_types::pb::envoy::service::ext_proc::v3::external_processor_server::{
    ExternalProcessor, ExternalProcessorServer,
};
use envoy_types::pb::envoy::service::ext_proc::v3::processing_request::Request as Req;
use envoy_types::pb::envoy::service::ext_proc::v3::processing_response::Response as Resp;
use envoy_types::pb::envoy::service::ext_proc::v3::{
    BodyResponse, CommonResponse, HeaderMutation, HeadersResponse, ImmediateResponse,
    ProcessingRequest, ProcessingResponse, TrailersResponse,
};
use envoy_types::pb::envoy::extensions::filters::http::ext_proc::v3::ProcessingMode;
use envoy_types::pb::envoy::extensions::filters::http::ext_proc::v3::processing_mode::{BodySendMode, HeaderSendMode};
use regex::bytes::Regex;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

const PROBLEM: &str = r#"{"type":"about:blank","title":"Forbidden","status":403}"#;

struct Engine {
    attack: Regex,
    logged: AtomicU64,
    decisions: AtomicU64,
    log_limit: u64,
    ws_override: bool,
}

impl Engine {
    fn new() -> Self {
        Self {
            attack: Regex::new(r"(?i)(union\s+select|<script|\bor\s+1\s*=\s*1)").unwrap(),
            logged: AtomicU64::new(0),
            decisions: AtomicU64::new(0),
            log_limit: std::env::var("SPIKE_LOG_LIMIT").ok().and_then(|v| v.parse().ok()).unwrap_or(20),
            ws_override: std::env::var("SPIKE_WS_OVERRIDE").is_ok_and(|v| v == "1"),
        }
    }

    fn path_blocked(&self, path: &str) -> bool {
        path.contains("/attack")
    }

    fn body_blocked(&self, body: &[u8]) -> bool {
        self.attack.is_match(body)
    }

    fn log_once(&self, line: String) {
        if self.logged.fetch_add(1, Ordering::Relaxed) < self.log_limit {
            println!("{line}");
        }
    }
}

fn header_value(h: &HeaderValue) -> String {
    if h.raw_value.is_empty() {
        h.value.clone()
    } else {
        String::from_utf8_lossy(&h.raw_value).into_owned()
    }
}

fn block() -> ProcessingResponse {
    ProcessingResponse {
        response: Some(Resp::ImmediateResponse(ImmediateResponse {
            status: Some(HttpStatus { code: 403 }),
            headers: Some(HeaderMutation {
                set_headers: vec![HeaderValueOption {
                    header: Some(HeaderValue {
                        key: "content-type".into(),
                        raw_value: b"application/problem+json".to_vec(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            body: PROBLEM.as_bytes().to_vec(),
            details: "fastwaf_spike_block".into(),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn cont(req: &Req) -> ProcessingResponse {
    let common = Some(CommonResponse::default());
    let response = match req {
        Req::RequestHeaders(_) => Resp::RequestHeaders(HeadersResponse { response: common }),
        Req::ResponseHeaders(_) => Resp::ResponseHeaders(HeadersResponse { response: common }),
        Req::RequestBody(_) => Resp::RequestBody(BodyResponse { response: common }),
        Req::ResponseBody(_) => Resp::ResponseBody(BodyResponse { response: common }),
        Req::RequestTrailers(_) => Resp::RequestTrailers(TrailersResponse::default()),
        Req::ResponseTrailers(_) => Resp::ResponseTrailers(TrailersResponse::default()),
    };
    ProcessingResponse {
        response: Some(response),
        ..Default::default()
    }
}

#[derive(Clone)]
struct Proc(Arc<Engine>);

#[tonic::async_trait]
impl ExternalProcessor for Proc {
    type ProcessStream = ReceiverStream<Result<ProcessingResponse, Status>>;

    async fn process(
        &self,
        request: Request<Streaming<ProcessingRequest>>,
    ) -> Result<Response<Self::ProcessStream>, Status> {
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(8);
        let engine = self.0.clone();
        tokio::spawn(async move {
            let mut body = Vec::new();
            let mut upgrade = false;
            while let Ok(Some(msg)) = inbound.message().await {
                let Some(req) = msg.request.as_ref() else { continue };
                let mut blocked = false;
                match req {
                    Req::RequestHeaders(h) => {
                        let mut path = String::new();
                        let mut names = Vec::new();
                        if let Some(map) = &h.headers {
                            for v in &map.headers {
                                if v.key == ":path" {
                                    path = header_value(v);
                                }
                                if v.key == "upgrade" && header_value(v).eq_ignore_ascii_case("websocket") {
                                    upgrade = true;
                                }
                                names.push(v.key.clone());
                            }
                        }
                        engine.log_once(format!(
                            "ext_proc request_headers path={path:?} end_of_stream={} headers={names:?} attributes={:?} metadata={:?} observability_mode={}",
                            h.end_of_stream, msg.attributes, msg.metadata_context, msg.observability_mode
                        ));
                        blocked = engine.path_blocked(&path);
                    }
                    Req::RequestBody(b) => {
                        body.extend_from_slice(&b.body);
                        engine.log_once(format!(
                            "ext_proc request_body chunk={} total={} end_of_stream={}",
                            b.body.len(),
                            body.len(),
                            b.end_of_stream
                        ));
                        blocked = engine.body_blocked(&body);
                    }
                    _ => {}
                }
                engine.decisions.fetch_add(1, Ordering::Relaxed);
                let mut out = if blocked { block() } else { cont(req) };
                if !blocked && engine.ws_override && upgrade && matches!(req, Req::RequestHeaders(_)) {
                    out.mode_override = Some(ProcessingMode {
                        request_body_mode: BodySendMode::None as i32,
                        response_header_mode: HeaderSendMode::Skip as i32,
                        ..Default::default()
                    });
                    engine.log_once("ext_proc mode_override request_body_mode=NONE for websocket upgrade".into());
                }
                if tx.send(Ok(out)).await.is_err() || blocked {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

async fn check(
    State(engine): State<Arc<Engine>>,
    Path((ns, policy)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let uri = headers
        .get("x-forwarded-uri")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let names: Vec<_> = headers.keys().map(|k| k.as_str().to_string()).collect();
    engine.log_once(format!(
        "forward_auth policy={ns}/{policy} uri={uri:?} body_len={} headers={names:?}",
        body.len()
    ));
    if engine.path_blocked(&uri) || engine.body_blocked(&body) {
        (
            StatusCode::FORBIDDEN,
            [("content-type", "application/problem+json")],
            PROBLEM,
        )
            .into_response()
    } else {
        StatusCode::OK.into_response()
    }
}

#[tokio::main]
async fn main() {
    let engine = Arc::new(Engine::new());
    let grpc_addr = "0.0.0.0:9002".parse().unwrap();
    let grpc = tonic::transport::Server::builder()
        .add_service(ExternalProcessorServer::new(Proc(engine.clone())))
        .serve(grpc_addr);
    let app = axum::Router::new()
        .route("/v1/check/{ns}/{policy}", any(check))
        .route("/healthz", any(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(16 << 20))
        .with_state(engine);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8081").await.unwrap();
    println!("fastwaf-spike listening: grpc :9002, http :8081");
    tokio::select! {
        r = grpc => r.unwrap(),
        r = axum::serve(listener, app) => r.unwrap(),
        _ = tokio::signal::ctrl_c() => {}
    }
}
