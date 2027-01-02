//! `fastwaf controller` configuration (contract §10.2).
//!
//! Keys beyond §10.2 (documented here, all optional): `leaderElection.retrySeconds`,
//! `reconcile.debounceMillis`, `reconcile.resyncSeconds`, `reconcile.statusMillis`,
//! `glueNamespaces`, `istio.rootNamespace`, `installationId`, `maxTenantBodyBytes`,
//! `sources.fileSourcesSharedDirs`, `dataPlane.tls` (gateway TLS to the data plane),
//! `sources.remote.*` (Enterprise remote sources).

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use fastwaf_core::ConfigError;
use fastwaf_ir::UnmappedAction;
use serde::{Deserialize, Serialize};

/// Largest configuration file.
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
/// Default `maxTenantBodyBytes` (4 MiB).
pub const DEFAULT_MAX_TENANT_BODY_BYTES: u64 = 4 * 1024 * 1024;
/// Smallest and largest `maxBodyBytes` the CRD accepts (1 KiB and 16 MiB).
pub const BODY_BYTES_RANGE: std::ops::RangeInclusive<u64> = 1024..=16 * 1024 * 1024;
/// Default configuration path.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/fastwaf/controller.yaml";

/// Controller configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ControllerConfig {
    /// `status.ancestors[].controllerName`.
    pub controller_name: String,
    /// Namespaces to watch; empty = cluster-wide.
    pub watch_namespaces: Vec<String>,
    /// With `watchNamespaces`: the namespaces the controller writes policy and Gateway glue in
    /// (empty = `watchNamespaces`). Only valid together with `watchNamespaces`. See
    /// [`crate::rbac::GlueScope`].
    pub glue_namespaces: Vec<String>,
    /// Id written to the `fastwaf.franshub.io/installation` label of every glue object; orphan
    /// cleanup deletes only glue with this id. Empty = the controller namespace.
    pub installation_id: String,
    /// Ceiling for the gateway-level buffer contribution of route-level policies when the
    /// Gateway's own policy sets no `overrides.bodyLimits.maxBodyBytes` (bytes, 1 KiB–16 MiB).
    pub max_tenant_body_bytes: u64,
    /// Data-plane Service and pods.
    pub data_plane: DataPlaneSettings,
    /// Gateway integrations.
    pub gateways: GatewaySwitches,
    /// Traefik attachment.
    pub traefik: TraefikSettings,
    /// Istio settings.
    pub istio: IstioSettings,
    /// Write `FastWafPolicyAffected` on targets.
    pub target_conditions: bool,
    /// Unmapped requests.
    pub unmapped: UnmappedSettings,
    /// Spec sources.
    pub sources: SourceSettings,
    /// CVE rule packs installed with FastWAF.
    pub cve_packs: CvePackSettings,
    /// The data plane's own values of the settings a `FastWafInstallation` can replace (shown
    /// in its status; the data plane reads them from its configuration).
    pub data_plane_defaults: DataPlaneDefaults,
    /// License Secret (Enterprise).
    pub license: LicenseSettings,
    /// Leader election.
    pub leader_election: LeaderElectionSettings,
    /// Listen addresses.
    pub listen: ListenSettings,
    /// TLS files.
    pub tls: TlsSettings,
    /// `json` or `text`.
    pub log_format: String,
    /// Reconcile timing.
    pub reconcile: ReconcileSettings,
    /// Installation keys of encrypted payload capture (Enterprise `events.payloadCapture`).
    pub payload_capture: crate::payload::PayloadCaptureSettings,
    /// Process identity (downward API); not read from the file.
    #[serde(skip)]
    pub pod: PodIdentity,
}

/// Downward-API identity of the controller pod.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodIdentity {
    /// `POD_NAME`.
    pub name: String,
    /// `POD_NAMESPACE`.
    pub namespace: String,
    /// `POD_UID`.
    pub uid: String,
}

impl Default for ControllerConfig {
    fn default() -> Self {
        ControllerConfig {
            controller_name: crate::crd::CONTROLLER_NAME.to_owned(),
            watch_namespaces: Vec::new(),
            glue_namespaces: Vec::new(),
            installation_id: String::new(),
            max_tenant_body_bytes: DEFAULT_MAX_TENANT_BODY_BYTES,
            data_plane: DataPlaneSettings::default(),
            gateways: GatewaySwitches::default(),
            traefik: TraefikSettings::default(),
            istio: IstioSettings::default(),
            target_conditions: true,
            unmapped: UnmappedSettings::default(),
            sources: SourceSettings::default(),
            cve_packs: CvePackSettings::default(),
            data_plane_defaults: DataPlaneDefaults::default(),
            license: LicenseSettings::default(),
            leader_election: LeaderElectionSettings::default(),
            listen: ListenSettings::default(),
            tls: TlsSettings::default(),
            log_format: "json".to_owned(),
            reconcile: ReconcileSettings::default(),
            payload_capture: crate::payload::PayloadCaptureSettings::default(),
            pod: PodIdentity::default(),
        }
    }
}

/// `dataPlane`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct DataPlaneSettings {
    /// Service name.
    pub service: String,
    /// Label selector of data-plane pods (in the controller namespace).
    pub pod_selector: BTreeMap<String, String>,
    /// ext_proc / ext_authz port.
    pub grpc_port: u16,
    /// Forward-auth port.
    pub http_port: u16,
    /// Snapshot port (a container port named `snapshot` on the pod wins).
    pub snapshot_port: u16,
    /// Admin port (`/readyz` health checks in glue).
    pub admin_port: u16,
    /// Cluster DNS domain.
    pub cluster_domain: String,
    /// TLS from gateways to the data plane.
    pub tls: DataPlaneTlsSettings,
    /// Where `rateLimits[].distributed` counts over all pods.
    pub distributed_rate_limits: DistributedRateLimits,
    /// Address databases of the data plane.
    pub geo: GeoDatabases,
    /// Secrets that the data plane mounts for `webhooks`. A policy that names another one gets
    /// a warning in its status.
    pub webhook_secrets: Vec<String>,
    /// Longest time of the data plane's file scanner (`fileScan.timeoutSeconds`); 0 without
    /// a scanner.
    pub file_scan_seconds: u64,
}

/// `dataPlane.distributedRateLimits`: which pods have the shared store (`plugins.valkey` of
/// their configuration). Off: such limits count per pod, with a warning in the policy status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct DistributedRateLimits {
    /// Every pod of the shared data plane.
    pub shared_data_plane: bool,
    /// Every proxy of FastWAF's own gateway.
    pub gateway_proxies: bool,
}

/// `dataPlane.geo`: which address databases the data plane is configured with. A policy that
/// needs another one gets a warning in its status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct GeoDatabases {
    /// Countries.
    pub country: bool,
    /// Autonomous systems.
    pub network: bool,
}

/// `dataPlane.tls`: TLS from gateways to the data-plane gRPC and HTTP listeners. The chart
/// writes it together with the data plane's `tls.gateway`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct DataPlaneTlsSettings {
    /// Glue configures gateways for TLS to the data plane.
    pub enabled: bool,
    /// SNI and verified SAN; empty = `<service>.<namespace>.svc`.
    pub server_name: String,
    /// Secret in the data-plane namespace with `ca.crt` (verifies the data-plane certificate).
    pub ca_secret: String,
    /// Secret with `tls.crt`, `tls.key` and `ca.crt` (gateway client certificate).
    pub client_secret: String,
    /// Gateways present the client certificate.
    pub client_certificate: bool,
    /// Envoy Gateway `Backend` in the data-plane namespace; empty = reference the Service.
    pub envoy_gateway_backend: String,
    /// `mutual` or `istioMutual`.
    pub istio_mode: fastwaf_glue::IstioTlsMode,
}

impl Default for DataPlaneTlsSettings {
    fn default() -> Self {
        DataPlaneTlsSettings {
            enabled: false,
            server_name: String::new(),
            ca_secret: String::new(),
            client_secret: String::new(),
            client_certificate: true,
            envoy_gateway_backend: String::new(),
            istio_mode: fastwaf_glue::IstioTlsMode::Mutual,
        }
    }
}

impl Default for DataPlaneSettings {
    fn default() -> Self {
        DataPlaneSettings {
            service: "fastwaf-dataplane".to_owned(),
            pod_selector: BTreeMap::from([(
                "app.kubernetes.io/component".to_owned(),
                "dataplane".to_owned(),
            )]),
            grpc_port: 9002,
            http_port: 8081,
            snapshot_port: 9444,
            admin_port: 9090,
            cluster_domain: "cluster.local".to_owned(),
            tls: DataPlaneTlsSettings::default(),
            distributed_rate_limits: DistributedRateLimits::default(),
            geo: GeoDatabases::default(),
            webhook_secrets: Vec::new(),
            file_scan_seconds: 0,
        }
    }
}

/// `auto` (on when the CRDs exist), `on` or `off`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Switch {
    /// On when the CRDs exist.
    #[default]
    Auto,
    /// Always on (applies fail when CRDs are missing).
    On,
    /// Off.
    Off,
}

/// `gateways`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct GatewaySwitches {
    /// Envoy Gateway.
    pub envoy_gateway: Switch,
    /// kgateway.
    pub kgateway: Switch,
    /// Istio.
    pub istio: Switch,
    /// Traefik.
    pub traefik: Switch,
}

/// `traefik.routeAttachment`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RouteAttachment {
    /// The user adds the ExtensionRef filter.
    #[default]
    Manual,
    /// The controller applies it.
    Patch,
}

/// `traefik`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct TraefikSettings {
    /// Attachment mode.
    pub route_attachment: RouteAttachment,
    /// The controller holds the right to patch HTTPRoutes, so a `FastWafInstallation` may
    /// choose `patch`.
    pub allow_patch: bool,
}

/// `istio`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct IstioSettings {
    /// The mesh root namespace (`meshConfig.rootNamespace`). With `watchNamespaces`, the
    /// controller gets `EnvoyFilter` rights there only when `glueNamespaces` lists it.
    pub root_namespace: String,
}

impl Default for IstioSettings {
    fn default() -> Self {
        IstioSettings {
            root_namespace: "istio-system".to_owned(),
        }
    }
}

/// `unmapped`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct UnmappedSettings {
    /// Action.
    pub action: UnmappedAction,
}

impl Default for UnmappedSettings {
    fn default() -> Self {
        UnmappedSettings {
            action: UnmappedAction::Baseline,
        }
    }
}

/// `sources`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct SourceSettings {
    /// Root of `file` sources. A policy reads `<fileRoot>/<its namespace>/...` and the
    /// directories of [`SourceSettings::file_sources_shared_dirs`].
    pub file_root: PathBuf,
    /// Subdirectories of `fileRoot` that policies of every namespace may read (single path
    /// segments; default none).
    pub file_sources_shared_dirs: Vec<String>,
    /// Largest spec document.
    pub max_spec_bytes: u64,
    /// Imports of large documents running at once.
    pub max_concurrent_large_imports: usize,
    /// Remote sources (`url`, `git`, `oci`; Enterprise, ignored by Community).
    pub remote: RemoteSourceSettings,
}

impl Default for SourceSettings {
    fn default() -> Self {
        SourceSettings {
            file_root: PathBuf::from("/etc/fastwaf/specs"),
            file_sources_shared_dirs: Vec::new(),
            max_spec_bytes: 8 * 1024 * 1024,
            max_concurrent_large_imports: 1,
            remote: RemoteSourceSettings::default(),
        }
    }
}

/// `sources.remote`: how the controller fetches `url`, `git` and `oci` sources (Enterprise).
/// Only the controller fetches; the data plane never does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct RemoteSourceSettings {
    /// Allow `http://` URLs and plain-HTTP registries (default false: HTTPS only).
    pub allow_http: bool,
    /// Address ranges remote sources may connect to although they are private, loopback,
    /// link-local or otherwise not public (default none: such addresses are refused).
    #[serde(rename = "allowedCIDRs")]
    pub allowed_cidrs: Vec<String>,
    /// Secrets in the controller namespace that remote sources may use for credentials (the
    /// chart grants `get` on exactly these names).
    pub credential_secrets: Vec<String>,
    /// Connect timeout in seconds.
    pub connect_timeout_seconds: u64,
    /// Timeout of one fetch (all requests of it) in seconds.
    pub timeout_seconds: u64,
    /// Refresh interval when a source sets none, in seconds.
    pub default_refresh_seconds: u64,
    /// Shortest refresh interval a source may set, in seconds.
    pub min_refresh_seconds: u64,
    /// Largest Git pack a fetch may download, in bytes.
    pub max_git_pack_bytes: u64,
}

impl Default for RemoteSourceSettings {
    fn default() -> Self {
        RemoteSourceSettings {
            allow_http: false,
            allowed_cidrs: Vec::new(),
            credential_secrets: Vec::new(),
            connect_timeout_seconds: 10,
            timeout_seconds: 60,
            default_refresh_seconds: 300,
            min_refresh_seconds: 30,
            max_git_pack_bytes: 64 * 1024 * 1024,
        }
    }
}

/// `on` or `off`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OnOff {
    /// On.
    #[default]
    On,
    /// Off.
    Off,
}

/// `cvePacks`: the CVE rule packs installed with FastWAF, `FastWafRuleSet` objects of the
/// controller namespace.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct CvePackSettings {
    /// `on`: every policy and the baseline policy apply every rule set of the controller
    /// namespace that is labelled `fastwaf.franshub.io/default-pack: "true"` (a policy opts
    /// out with `virtualPatchDefaults: false` or `virtualPatchOverrides`); `off`: packs apply
    /// only through `virtualPatchRefs`.
    pub default: OnOff,
    /// Who writes the rule sets.
    pub source: PackSource,
    /// Settings per built-in pack; a pack that is not listed is installed with action `Block`.
    pub packs: BTreeMap<String, PackSettings>,
    /// The client of the rule feed (`fastwaf feed sync`).
    pub feed: FeedClient,
}

/// `cvePacks.feed`: what the client of the rule feed does. It runs apart from the controller and
/// has its own configuration; the controller needs to know which packs it may not write.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct FeedClient {
    /// The client runs; the controller reports its state.
    pub enabled: bool,
    /// It installs CVE rule packs.
    pub virtual_patches: bool,
    /// Packs it leaves to the controller.
    pub without: BTreeSet<String>,
    /// Packs that stay at a version.
    pub pinned: BTreeMap<String, String>,
}

impl FeedClient {
    /// True when the client installs the pack `name`.
    pub fn installs(&self, name: &str) -> bool {
        self.enabled && self.virtual_patches && !self.without.contains(name)
    }
}

/// `cvePacks.source`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PackSource {
    /// The controller installs and updates the packs of its own version.
    #[default]
    Builtin,
    /// The controller writes no packs and leaves the ones that exist to you.
    External,
}

/// `cvePacks.packs.<name>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct PackSettings {
    /// Installed.
    pub enabled: bool,
    /// Action of the rule set.
    pub action: crate::crd::PatchActionSpec,
}

impl Default for PackSettings {
    fn default() -> Self {
        PackSettings {
            enabled: true,
            action: crate::crd::PatchActionSpec::Block,
        }
    }
}

/// `dataPlaneDefaults`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct DataPlaneDefaults {
    /// `evaluation.queueTimeoutMillis`.
    pub queue_timeout_millis: u64,
    /// `evaluation.wallCeilingMillis`.
    pub wall_ceiling_millis: u64,
    /// `audit.stdout`.
    pub audit_stdout: bool,
    /// `audit.payloadEnvelopes`.
    pub audit_payload_envelopes: bool,
    /// `clientIp` without `gateways`.
    pub client_ip_default: fastwaf_ir::ClientIpRuleIr,
    /// `clientIp.gateways`.
    pub client_ip_gateways: BTreeMap<fastwaf_core::GatewayKind, fastwaf_ir::ClientIpRuleIr>,
}

impl Default for DataPlaneDefaults {
    fn default() -> Self {
        DataPlaneDefaults {
            queue_timeout_millis: 100,
            wall_ceiling_millis: 1000,
            audit_stdout: true,
            audit_payload_envelopes: false,
            client_ip_default: fastwaf_ir::ClientIpRuleIr::default(),
            client_ip_gateways: BTreeMap::new(),
        }
    }
}

/// `license`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct LicenseSettings {
    /// Secret name.
    pub secret_name: String,
    /// Key.
    pub key: String,
}

impl Default for LicenseSettings {
    fn default() -> Self {
        LicenseSettings {
            secret_name: "fastwaf-license".to_owned(),
            key: "license.json".to_owned(),
        }
    }
}

/// `leaderElection`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct LeaderElectionSettings {
    /// Lease name.
    pub lease_name: String,
    /// `leaseDurationSeconds`.
    pub lease_seconds: u64,
    /// Renew deadline.
    pub renew_seconds: u64,
    /// Retry period.
    pub retry_seconds: u64,
}

impl Default for LeaderElectionSettings {
    fn default() -> Self {
        LeaderElectionSettings {
            lease_name: "fastwaf-controller".to_owned(),
            lease_seconds: 15,
            renew_seconds: 10,
            retry_seconds: 2,
        }
    }
}

/// `listen`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ListenSettings {
    /// Admin server (`/metrics`, `/healthz`, `/readyz`).
    pub admin: SocketAddr,
}

impl Default for ListenSettings {
    fn default() -> Self {
        ListenSettings {
            admin: SocketAddr::from(([0, 0, 0, 0], 9090)),
        }
    }
}

/// `tls`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct TlsSettings {
    /// Snapshot client TLS.
    pub snapshot: SnapshotTls,
}

/// `tls.snapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct SnapshotTls {
    /// Client certificate.
    pub cert_file: PathBuf,
    /// Client key.
    pub key_file: PathBuf,
    /// CA.
    pub ca_file: PathBuf,
}

impl Default for SnapshotTls {
    fn default() -> Self {
        SnapshotTls {
            cert_file: PathBuf::from("/etc/fastwaf/tls/tls.crt"),
            key_file: PathBuf::from("/etc/fastwaf/tls/tls.key"),
            ca_file: PathBuf::from("/etc/fastwaf/tls/ca.crt"),
        }
    }
}

/// `reconcile` (extension of §10.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ReconcileSettings {
    /// Quiet time after a change before reconciling.
    pub debounce_millis: u64,
    /// Full reconcile at least this often.
    pub resync_seconds: u64,
    /// `Programmed` status refresh interval.
    pub status_millis: u64,
}

impl Default for ReconcileSettings {
    fn default() -> Self {
        ReconcileSettings {
            debounce_millis: 200,
            resync_seconds: 60,
            status_millis: 2000,
        }
    }
}

impl ControllerConfig {
    /// Parses YAML (unknown keys rejected).
    pub fn from_yaml(bytes: &[u8]) -> Result<Self, ConfigError> {
        let text = std::str::from_utf8(bytes).map_err(|e| err("<config>", e))?;
        let cfg: ControllerConfig = serde_saphyr::from_str(text).map_err(|e| err("<config>", e))?;
        cfg.check()?;
        Ok(cfg)
    }

    /// Reads `path` (default path may be absent) and applies the environment
    /// (`FASTWAF_WATCH_NAMESPACES`, `FASTWAF_LOG_FORMAT`, `POD_NAME`, `POD_NAMESPACE`, `POD_UID`).
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        let (p, explicit) = match path {
            Some(p) => (p.to_path_buf(), true),
            None => (PathBuf::from(DEFAULT_CONFIG_PATH), false),
        };
        let mut cfg = if explicit || p.exists() {
            let shown = p.display().to_string();
            let meta = std::fs::metadata(&p).map_err(|e| err(&shown, e))?;
            if meta.len() > MAX_CONFIG_BYTES {
                return Err(err(&shown, "configuration file larger than 1 MiB"));
            }
            let bytes = std::fs::read(&p).map_err(|e| err(&shown, e))?;
            Self::from_yaml(&bytes).map_err(|e| ConfigError {
                path: shown,
                message: e.message,
            })?
        } else {
            ControllerConfig::default()
        };
        if let Ok(ns) = std::env::var("FASTWAF_WATCH_NAMESPACES") {
            cfg.watch_namespaces = ns
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
        }
        if let Ok(f) = std::env::var("FASTWAF_LOG_FORMAT") {
            cfg.log_format = f;
        }
        cfg.pod = PodIdentity {
            name: std::env::var("POD_NAME").unwrap_or_default(),
            namespace: std::env::var("POD_NAMESPACE").unwrap_or_default(),
            uid: std::env::var("POD_UID").unwrap_or_default(),
        };
        cfg.check()?;
        Ok(cfg)
    }

    /// Consistency checks.
    pub fn check(&self) -> Result<(), ConfigError> {
        let le = &self.leader_election;
        if le.lease_seconds == 0 || le.renew_seconds == 0 || le.retry_seconds == 0 {
            return Err(err("leaderElection", "durations must be at least 1 second"));
        }
        if le.renew_seconds >= le.lease_seconds {
            return Err(err(
                "leaderElection",
                "renewSeconds must be lower than leaseSeconds",
            ));
        }
        if le.retry_seconds >= le.renew_seconds {
            return Err(err(
                "leaderElection",
                "retrySeconds must be lower than renewSeconds",
            ));
        }
        if self.data_plane.pod_selector.is_empty() {
            return Err(err("dataPlane.podSelector", "must not be empty"));
        }
        for name in self.cve_packs.packs.keys() {
            if !fastwaf_rules::CVE_PACKS.iter().any(|(n, _)| n == name) {
                return Err(err(
                    "cvePacks.packs",
                    format!("{name:?} is not a built-in pack"),
                ));
            }
        }
        if !matches!(self.log_format.as_str(), "json" | "text") {
            return Err(err("logFormat", "must be json or text"));
        }
        if let Err(m) = self.payload_capture.validate() {
            return Err(err("payloadCapture", m));
        }
        if !self.glue_namespaces.is_empty() && self.watch_namespaces.is_empty() {
            return Err(err(
                "glueNamespaces",
                "needs watchNamespaces (a cluster-wide controller writes glue in every namespace)",
            ));
        }
        for ns in self
            .watch_namespaces
            .iter()
            .chain(&self.glue_namespaces)
            .chain(std::iter::once(&self.istio.root_namespace))
        {
            if !is_dns_label(ns) {
                return Err(err(
                    "watchNamespaces/glueNamespaces/istio.rootNamespace",
                    format!("{ns:?} is not a namespace name"),
                ));
            }
        }
        if !self.installation_id.is_empty() && !is_label_value(&self.installation_id) {
            return Err(err("installationId", "must be a label value"));
        }
        if !BODY_BYTES_RANGE.contains(&self.max_tenant_body_bytes) {
            return Err(err("maxTenantBodyBytes", "must be between 1Ki and 16Mi"));
        }
        let tls = &self.data_plane.tls;
        if tls.enabled {
            for (key, v) in [
                ("dataPlane.tls.caSecret", &tls.ca_secret),
                ("dataPlane.tls.clientSecret", &tls.client_secret),
            ] {
                if !is_dns_subdomain(v) {
                    return Err(err(key, "required with enabled: true (a Secret name)"));
                }
            }
        }
        if !tls.server_name.is_empty() && !is_dns_subdomain(&tls.server_name) {
            return Err(err("dataPlane.tls.serverName", "must be a DNS name"));
        }
        if !tls.envoy_gateway_backend.is_empty() && !is_dns_subdomain(&tls.envoy_gateway_backend) {
            return Err(err(
                "dataPlane.tls.envoyGatewayBackend",
                "must be an object name",
            ));
        }
        let remote = &self.sources.remote;
        for c in &remote.allowed_cidrs {
            if c.parse::<ipnet::IpNet>().is_err() && c.parse::<std::net::IpAddr>().is_err() {
                return Err(err(
                    "sources.remote.allowedCIDRs",
                    format!("{c:?} is not a CIDR"),
                ));
            }
        }
        for n in &remote.credential_secrets {
            if n.is_empty() || n.len() > 253 || !n.split('.').all(is_dns_label) {
                return Err(err(
                    "sources.remote.credentialSecrets",
                    format!("{n:?} is not a Secret name"),
                ));
            }
        }
        if remote.connect_timeout_seconds == 0 || remote.timeout_seconds == 0 {
            return Err(err(
                "sources.remote",
                "connectTimeoutSeconds and timeoutSeconds must be at least 1",
            ));
        }
        if remote.min_refresh_seconds == 0
            || remote.default_refresh_seconds < remote.min_refresh_seconds
        {
            return Err(err(
                "sources.remote",
                "minRefreshSeconds must be at least 1 and defaultRefreshSeconds at least minRefreshSeconds",
            ));
        }
        for d in &self.sources.file_sources_shared_dirs {
            if d.is_empty() || d == "." || d == ".." || d.contains(['/', '\\']) {
                return Err(err(
                    "sources.fileSourcesSharedDirs",
                    format!("{d:?} must be one directory name under fileRoot"),
                ));
            }
        }
        Ok(())
    }

    /// The installation id: `installationId`, or the controller namespace when empty.
    pub fn installation_id(&self) -> String {
        if self.installation_id.is_empty() {
            self.pod.namespace.clone()
        } else {
            self.installation_id.clone()
        }
    }

    /// Where this controller writes glue (also what [`crate::rbac`] grants).
    pub fn glue_scope(&self) -> crate::rbac::GlueScope {
        crate::rbac::GlueScope {
            watch_namespaces: self.watch_namespaces.clone(),
            glue_namespaces: self.glue_namespaces.clone(),
            controller_namespace: self.pod.namespace.clone(),
            istio_root_namespace: self.istio.root_namespace.clone(),
        }
    }

    /// Checks the downward-API identity (`run_controller` needs it).
    pub fn check_identity(&self) -> Result<(), ConfigError> {
        if self.pod.name.is_empty() || self.pod.namespace.is_empty() {
            return Err(err("env", "POD_NAME and POD_NAMESPACE are required"));
        }
        Ok(())
    }

    /// The data-plane endpoint the glue points at.
    pub fn data_plane_endpoint(&self) -> fastwaf_glue::DataPlaneEndpoint {
        fastwaf_glue::DataPlaneEndpoint {
            namespace: self.pod.namespace.clone(),
            service: self.data_plane.service.clone(),
            grpc_port: self.data_plane.grpc_port,
            http_port: self.data_plane.http_port,
            admin_port: self.data_plane.admin_port,
            cluster_domain: self.data_plane.cluster_domain.clone(),
            tls: self.data_plane_tls(),
        }
    }

    /// The gateway TLS settings the glue writes (`None` unless `dataPlane.tls.enabled`).
    pub fn data_plane_tls(&self) -> Option<fastwaf_glue::DataPlaneTls> {
        let t = &self.data_plane.tls;
        t.enabled.then(|| fastwaf_glue::DataPlaneTls {
            server_name: if t.server_name.is_empty() {
                self.data_plane_server_name()
            } else {
                t.server_name.clone()
            },
            ca_secret: t.ca_secret.clone(),
            client_secret: t.client_secret.clone(),
            client_certificate: t.client_certificate,
            envoy_gateway_backend: (!t.envoy_gateway_backend.is_empty())
                .then(|| t.envoy_gateway_backend.clone()),
            istio_mode: t.istio_mode,
        })
    }

    /// The name the data-plane certificate must carry (`<service>.<namespace>.svc`).
    pub fn data_plane_server_name(&self) -> String {
        format!("{}.{}.svc", self.data_plane.service, self.pod.namespace)
    }

    /// The pod label selector string.
    pub fn pod_selector(&self) -> String {
        self.data_plane
            .pod_selector
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(",")
    }
}

fn is_dns_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

fn is_dns_subdomain(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(is_dns_label)
}

fn is_label_value(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
}

fn err(path: &str, e: impl std::fmt::Display) -> ConfigError {
    ConfigError {
        path: path.to_owned(),
        message: e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contract_example_parses() {
        let yaml = br#"
controllerName: fastwaf.franshub.io/controller
watchNamespaces: []
dataPlane: {service: fastwaf-dataplane, podSelector: {app.kubernetes.io/component: dataplane},
            grpcPort: 9002, httpPort: 8081, snapshotPort: 9444}
gateways: {envoyGateway: auto, kgateway: auto, istio: auto, traefik: auto}
traefik: {routeAttachment: manual}
targetConditions: true
unmapped: {action: baseline}
sources: {fileRoot: /etc/fastwaf/specs, maxSpecBytes: 8388608, maxConcurrentLargeImports: 1}
cvePacks: {default: on, source: builtin}
license: {secretName: fastwaf-license, key: license.json}
leaderElection: {leaseName: fastwaf-controller, leaseSeconds: 15, renewSeconds: 10}
listen: {admin: 0.0.0.0:9090}
tls: {snapshot: {certFile: /etc/fastwaf/tls/tls.crt, keyFile: /etc/fastwaf/tls/tls.key, caFile: /etc/fastwaf/tls/ca.crt}}
logFormat: json
"#;
        let cfg = ControllerConfig::from_yaml(yaml).unwrap();
        assert_eq!(cfg, ControllerConfig::default());
    }

    #[test]
    fn unknown_keys_and_bad_timing_are_rejected() {
        assert!(ControllerConfig::from_yaml(b"nope: 1").is_err());
        assert!(
            ControllerConfig::from_yaml(b"leaderElection: {leaseSeconds: 5, renewSeconds: 5}")
                .is_err()
        );
        let cfg = ControllerConfig::from_yaml(
            b"traefik: {routeAttachment: patch}\ngateways: {istio: off}",
        )
        .unwrap();
        assert_eq!(cfg.traefik.route_attachment, RouteAttachment::Patch);
        assert_eq!(cfg.gateways.istio, Switch::Off);
        let cfg = ControllerConfig::from_yaml(b"cvePacks: {default: off}").unwrap();
        assert_eq!(cfg.cve_packs.default, OnOff::Off);
        assert!(ControllerConfig::from_yaml(b"cvePacks: {packs: {nope: {}}}").is_err());
        assert!(ControllerConfig::from_yaml(b"cvePacks: {default: maybe}").is_err());
    }

    #[test]
    fn data_plane_tls_defaults_validation_and_endpoint() {
        let mut cfg = ControllerConfig::default();
        cfg.pod.namespace = "fastwaf-system".into();
        assert!(!cfg.data_plane.tls.enabled);
        assert!(cfg.data_plane.tls.client_certificate);
        assert_eq!(cfg.data_plane_endpoint().tls, None);
        assert!(ControllerConfig::from_yaml(b"dataPlane: {tls: {enabled: true}}").is_err());
        assert!(
            ControllerConfig::from_yaml(
                b"dataPlane: {tls: {enabled: true, caSecret: gw-ca, clientSecret: ''}}"
            )
            .is_err()
        );
        assert!(
            ControllerConfig::from_yaml(
                b"dataPlane: {tls: {enabled: true, caSecret: a, clientSecret: b, extra: 1}}"
            )
            .is_err()
        );
        assert!(ControllerConfig::from_yaml(b"dataPlane: {tls: {istioMode: strict}}").is_err());
        assert!(ControllerConfig::from_yaml(b"dataPlane: {tls: {serverName: Bad_Name}}").is_err());
        assert!(
            ControllerConfig::from_yaml(b"dataPlane: {tls: {envoyGatewayBackend: a/b}}").is_err()
        );
        let mut cfg = ControllerConfig::from_yaml(
            b"dataPlane: {tls: {enabled: true, caSecret: fastwaf-gateway-ca, clientSecret: fastwaf-gateway-client, envoyGatewayBackend: fastwaf-dataplane}}",
        )
        .unwrap();
        cfg.pod.namespace = "waf".into();
        let tls = cfg.data_plane_endpoint().tls.unwrap();
        assert_eq!(tls.server_name, "fastwaf-dataplane.waf.svc");
        assert_eq!(tls.client_secret, "fastwaf-gateway-client");
        assert_eq!(tls.ca_secret, "fastwaf-gateway-ca");
        assert_eq!(
            tls.envoy_gateway_backend.as_deref(),
            Some("fastwaf-dataplane")
        );
        assert_eq!(tls.istio_mode, fastwaf_glue::IstioTlsMode::Mutual);
        assert!(tls.client_certificate);
        let mut cfg = ControllerConfig::from_yaml(
            b"dataPlane: {tls: {enabled: true, caSecret: a, clientSecret: b, serverName: waf.example.com, clientCertificate: false, istioMode: istioMutual}}",
        )
        .unwrap();
        cfg.pod.namespace = "waf".into();
        let tls = cfg.data_plane_tls().unwrap();
        assert_eq!(tls.server_name, "waf.example.com");
        assert_eq!(tls.envoy_gateway_backend, None);
        assert_eq!(tls.istio_mode, fastwaf_glue::IstioTlsMode::IstioMutual);
        assert!(!tls.client_certificate);
    }

    #[test]
    fn glue_scope_installation_and_tenant_keys() {
        let cfg = ControllerConfig::default();
        assert_eq!(cfg.max_tenant_body_bytes, 4 * 1024 * 1024);
        assert_eq!(cfg.istio.root_namespace, "istio-system");
        assert!(ControllerConfig::from_yaml(b"glueNamespaces: [infra]").is_err());
        let mut cfg = ControllerConfig::from_yaml(
            b"watchNamespaces: [shop, infra]\nglueNamespaces: [infra]\nmaxTenantBodyBytes: 1048576\nsources: {fileSourcesSharedDirs: [shared]}",
        )
        .unwrap();
        cfg.pod.namespace = "fastwaf-system".into();
        assert_eq!(cfg.installation_id(), "fastwaf-system");
        assert_eq!(cfg.glue_scope().namespaces(), ["infra".to_owned()]);
        assert_eq!(cfg.sources.file_sources_shared_dirs, ["shared".to_owned()]);
        cfg.installation_id = "edge-a".into();
        assert_eq!(cfg.installation_id(), "edge-a");
        assert!(ControllerConfig::from_yaml(b"maxTenantBodyBytes: 100").is_err());
        assert!(ControllerConfig::from_yaml(b"maxTenantBodyBytes: 33554432").is_err());
        assert!(ControllerConfig::from_yaml(b"installationId: -bad").is_err());
        assert!(ControllerConfig::from_yaml(b"watchNamespaces: [Shop]").is_err());
        for bad in ["a/b", "..", ".", "''"] {
            let y = format!("sources: {{fileSourcesSharedDirs: [{bad}]}}");
            assert!(ControllerConfig::from_yaml(y.as_bytes()).is_err(), "{bad}");
        }
    }
}
