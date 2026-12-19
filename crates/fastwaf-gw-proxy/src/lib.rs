//! FastWAF Gateway proxy: the L4 data plane (L4 gateway contract §3.1, §3.2).
//!
//! Listener set and rebinding, TLS terminate and SNI peek, TCP and UDP forwarding, L4 limits,
//! memory budget and admission, backpressure, staged drain, the gateway snapshot sink on
//! 9444 and its `KeyStore`, the MQTT host (an adapter from `fastwaf_mqtt::Subject` to
//! `fastwaf_gw_model::MessageCtx`), metrics on 9090 and audit.
//!
//! Track B owns this crate; track 0 froze its entry point.

use std::net::SocketAddr;

use fastwaf_snapshot::TlsFiles;
use tokio_util::sync::CancellationToken;

/// The pod this proxy runs as (downward API).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodIdentity {
    /// `POD_NAME`.
    pub name: String,
    /// `POD_UID`.
    pub uid: String,
}

/// Configuration of `fastwaf gateway proxy`.
#[derive(Clone, Debug)]
pub struct GatewayProxyConfig {
    /// Snapshot sink listen address (0.0.0.0:9444).
    pub snapshot_listen: SocketAddr,
    /// Server certificate, key and CA of the snapshot sink.
    pub snapshot_tls: TlsFiles,
    /// SAN the controller's client certificate must carry.
    pub controller_san: String,
    /// Admin listen address: metrics and probes (0.0.0.0:9090).
    pub admin_listen: SocketAddr,
    /// Pod identity.
    pub pod: PodIdentity,
    /// Memory limit; `None` reads the cgroup `memory.max`.
    pub memory_limit_bytes: Option<u64>,
}

/// Runs the proxy until `shutdown` is cancelled, then drains.
pub async fn run(cfg: GatewayProxyConfig, shutdown: CancellationToken) -> anyhow::Result<()> {
    let _ = (cfg, shutdown);
    todo!("track B: gateway proxy")
}
