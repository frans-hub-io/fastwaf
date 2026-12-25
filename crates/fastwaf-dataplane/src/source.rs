//! Snapshot sources: the controller push ([`SinkSnapshotSource`], `SnapshotSink` on 9444, §5.2)
//! and the directory source ([`DirSource`]) used by local tests, the go-ftw harness and
//! `--snapshot-dir`.
//!
//! A snapshot directory holds `manifest.json` (canonical JSON, §5.1) and one file per object
//! under `objects/<64 hex>.json` with the object's canonical JSON. Every source builds
//! snapshots with [`fastwaf_snapshot::apply::build_snapshot`] (the one builder, §14): the
//! directory source after checking object sizes and digests itself, the sink after its own
//! delivery checks. Both apply into the same store; [`SnapshotApplier`] keeps the last good
//! snapshot on failure and records apply metrics, including the sink's ([`ApplyEvent`]).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use chrono::{DateTime, Utc};
use fastwaf_core::{BoxFut, Digest, PluginRegistry, SnapshotError};
use fastwaf_engine::CompileLimits;
use fastwaf_ir::{
    ApiModel, BindingTableIr, ExtensionIr, PolicyIr, RuleSet, SettingsIr, to_canonical_vec,
};
use fastwaf_snapshot::apply::{ObjectBytes, build_snapshot};
use fastwaf_snapshot::{
    ApplyEvent, EngineSnapshot, EngineStore, MAX_OBJECT_BYTES, Manifest, ObjectKind, ObjectRef,
};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::metrics::Metrics;
use crate::runtime::RuntimeApplier;

/// Manifest file name inside a snapshot directory.
pub const MANIFEST_FILE: &str = "manifest.json";
/// Object directory name inside a snapshot directory.
pub const OBJECTS_DIR: &str = "objects";
/// Largest manifest file read.
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

/// Applies snapshots to the store with metrics; failures keep the last good snapshot (§5.3).
#[derive(Clone)]
pub struct SnapshotApplier {
    store: Arc<EngineStore>,
    metrics: Arc<Metrics>,
    registry: PluginRegistry,
    runtime: Option<Arc<RuntimeApplier>>,
}

impl SnapshotApplier {
    pub(crate) fn new(
        store: Arc<EngineStore>,
        metrics: Arc<Metrics>,
        registry: PluginRegistry,
    ) -> Self {
        SnapshotApplier {
            store,
            metrics,
            registry,
            runtime: None,
        }
    }

    /// Applies the runtime settings of every snapshot in force through `runtime`.
    pub(crate) fn with_runtime(mut self, runtime: Arc<RuntimeApplier>) -> Self {
        self.runtime = Some(runtime);
        self
    }

    fn sync_runtime(&self) {
        if let Some(r) = &self.runtime {
            r.sync();
        }
    }

    /// The plugin registry snapshots are compiled with.
    pub fn registry(&self) -> &PluginRegistry {
        &self.registry
    }

    /// The store.
    pub fn store(&self) -> &Arc<EngineStore> {
        &self.store
    }

    /// Builds and swaps a snapshot. `build` runs under the store's apply lock.
    pub fn apply<F>(&self, build: F) -> Result<Arc<EngineSnapshot>, SnapshotError>
    where
        F: FnOnce(Option<&EngineSnapshot>) -> Result<EngineSnapshot, SnapshotError>,
    {
        let started = Instant::now();
        let result = self.store.apply(build);
        let elapsed = started.elapsed();
        match &result {
            Ok(s) => {
                self.sync_runtime();
                self.metrics.snapshot_applied(s, elapsed);
            }
            Err(_) => self.metrics.snapshot_apply_failed(elapsed),
        }
        result
    }

    /// Records an apply outcome reported by the sink (which swaps into the same store itself):
    /// `fastwaf_snapshot_apply_total`, the apply duration, `fastwaf_snapshot_info` and the
    /// snapshot age. No-ops change nothing.
    pub fn record(&self, event: &ApplyEvent) {
        if event.noop {
            return;
        }
        match (&event.snapshot, event.ok) {
            (Some(s), true) => {
                self.sync_runtime();
                self.metrics.snapshot_applied(s, event.elapsed);
            }
            _ => self.metrics.snapshot_apply_failed(event.elapsed),
        }
    }

    /// Sets `fastwaf_controller_connected`.
    pub fn set_controller_connected(&self, connected: bool) {
        self.metrics.controller_connected.set(i64::from(connected));
    }
}

/// A source of snapshots (directory, controller push). Runs until `shutdown`.
pub trait SnapshotSource: Send + 'static {
    /// Short name for logs.
    fn name(&self) -> &'static str;
    /// Runs the source, applying every new snapshot through `applier`.
    fn run(
        self: Box<Self>,
        applier: SnapshotApplier,
        shutdown: CancellationToken,
    ) -> BoxFut<'static, anyhow::Result<()>>;
}

fn encode<T: Serialize>(value: &T, what: &str) -> Result<Vec<u8>, SnapshotError> {
    to_canonical_vec(value).map_err(|e| SnapshotError::Decode {
        object: what.to_owned(),
        message: e.to_string(),
    })
}

/// Collects IR objects and writes or builds a snapshot (dev tooling, tests).
#[derive(Clone, Debug, Default)]
pub struct SnapshotBuilder {
    objects: BTreeMap<Digest, (ObjectKind, Vec<u8>, Option<String>)>,
    settings: Option<Digest>,
    bindings: Option<Digest>,
}

impl SnapshotBuilder {
    /// An empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    fn add<T: Serialize>(
        &mut self,
        kind: ObjectKind,
        value: &T,
        plugin: Option<String>,
    ) -> Result<Digest, SnapshotError> {
        let bytes = encode(value, &format!("{kind:?}"))?;
        let digest = Digest::sha256(&bytes);
        self.objects.insert(digest, (kind, bytes, plugin));
        Ok(digest)
    }

    /// Adds a `RULESET`.
    pub fn add_rule_set(&mut self, rules: &RuleSet) -> Result<Digest, SnapshotError> {
        self.add(ObjectKind::Ruleset, rules, None)
    }

    /// Adds an `API_MODEL`.
    pub fn add_api_model(&mut self, model: &ApiModel) -> Result<Digest, SnapshotError> {
        self.add(ObjectKind::ApiModel, model, None)
    }

    /// Adds a `POLICY`.
    pub fn add_policy(&mut self, policy: &PolicyIr) -> Result<Digest, SnapshotError> {
        self.add(ObjectKind::Policy, policy, None)
    }

    /// Adds an `EXTENSION`.
    pub fn add_extension(&mut self, ext: &ExtensionIr) -> Result<Digest, SnapshotError> {
        self.add(ObjectKind::Extension, ext, Some(ext.plugin.clone()))
    }

    /// Sets the `SETTINGS` object.
    pub fn set_settings(&mut self, settings: &SettingsIr) -> Result<Digest, SnapshotError> {
        if let Some(old) = self.settings.take() {
            self.objects.remove(&old);
        }
        let d = self.add(ObjectKind::Settings, settings, None)?;
        self.settings = Some(d);
        Ok(d)
    }

    /// Sets the `BINDINGS` object.
    pub fn set_bindings(&mut self, bindings: &BindingTableIr) -> Result<Digest, SnapshotError> {
        if let Some(old) = self.bindings.take() {
            self.objects.remove(&old);
        }
        let d = self.add(ObjectKind::Bindings, bindings, None)?;
        self.bindings = Some(d);
        Ok(d)
    }

    /// The sealed manifest.
    pub fn manifest(
        &self,
        epoch: u64,
        sequence: u64,
        created_at: DateTime<Utc>,
    ) -> Result<Manifest, SnapshotError> {
        let missing = |what: &str| SnapshotError::Format {
            message: format!("{what} object not set"),
        };
        let manifest = Manifest {
            format: fastwaf_snapshot::MANIFEST_FORMAT,
            epoch,
            sequence,
            created_at,
            controller: format!("fastwaf-dev/{}", env!("CARGO_PKG_VERSION")),
            settings: self.settings.ok_or_else(|| missing("SETTINGS"))?,
            bindings: self.bindings.ok_or_else(|| missing("BINDINGS"))?,
            objects: self
                .objects
                .iter()
                .map(|(d, (kind, bytes, plugin))| ObjectRef {
                    digest: *d,
                    kind: *kind,
                    format: 1,
                    size: bytes.len() as u64,
                    plugin: plugin.clone(),
                })
                .collect(),
            digest: Digest::from_bytes([0; 32]),
        };
        manifest.seal().map_err(|e| SnapshotError::Decode {
            object: "manifest".into(),
            message: e.to_string(),
        })
    }

    /// Object bytes by digest.
    pub fn object_bytes(&self) -> HashMap<Digest, Vec<u8>> {
        self.objects
            .iter()
            .map(|(d, (_, b, _))| (*d, b.clone()))
            .collect()
    }

    /// Builds the snapshot in memory.
    pub fn build(
        &self,
        epoch: u64,
        sequence: u64,
        registry: &PluginRegistry,
    ) -> Result<EngineSnapshot, SnapshotError> {
        let manifest = self.manifest(epoch, sequence, now())?;
        build_engine_snapshot(
            &manifest,
            &self.object_bytes(),
            registry,
            &CompileLimits::default(),
        )
    }

    /// Writes the snapshot directory: objects first, the manifest last (renamed into place), so
    /// a polling reader never sees a manifest whose objects are missing.
    pub fn write_dir(
        &self,
        dir: &Path,
        epoch: u64,
        sequence: u64,
    ) -> Result<Manifest, std::io::Error> {
        let manifest = self
            .manifest(epoch, sequence, now())
            .map_err(std::io::Error::other)?;
        write_snapshot_dir(dir, &manifest, &self.object_bytes())?;
        Ok(manifest)
    }
}

/// Writes a snapshot directory from a manifest and its object bytes: objects first, the
/// manifest last (renamed into place), so a polling reader never sees a manifest whose objects
/// are missing. Fails when a listed object is missing.
pub fn write_snapshot_dir<B: AsRef<[u8]>>(
    dir: &Path,
    manifest: &Manifest,
    objects: &HashMap<Digest, B>,
) -> Result<(), std::io::Error> {
    let objects_dir = dir.join(OBJECTS_DIR);
    std::fs::create_dir_all(&objects_dir)?;
    if std::fs::symlink_metadata(&objects_dir)?
        .file_type()
        .is_symlink()
    {
        return Err(std::io::Error::other(format!(
            "{} is a symbolic link",
            objects_dir.display()
        )));
    }
    for o in &manifest.objects {
        let bytes = objects
            .get(&o.digest)
            .ok_or_else(|| std::io::Error::other(format!("object {} is missing", o.digest)))?;
        let path = objects_dir.join(object_file_name(&o.digest));
        let tmp = objects_dir.join(format!(".{}.tmp", o.digest.to_hex()));
        write_new(&tmp, bytes.as_ref())?;
        std::fs::rename(&tmp, &path)?;
    }
    let bytes = manifest
        .to_canonical_bytes()
        .map_err(std::io::Error::other)?;
    let tmp = dir.join(".manifest.json.tmp");
    write_new(&tmp, &bytes)?;
    std::fs::rename(&tmp, dir.join(MANIFEST_FILE))?;
    Ok(())
}

/// Writes `bytes` to a file that this call creates: whatever was at `path` before (a stale
/// temporary file or a symbolic link) is removed, never followed.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write;
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// File name of an object inside [`OBJECTS_DIR`]: `<64 hex>.json`.
pub fn object_file_name(digest: &Digest) -> String {
    format!("{}.json", digest.to_hex())
}

/// Builds a snapshot in memory from a manifest and its object bytes, with the same checks as
/// the directory source: object sizes and sha256 against the manifest, then
/// [`build_snapshot`].
pub fn build_engine_snapshot<B: AsRef<[u8]>>(
    manifest: &Manifest,
    objects: &HashMap<Digest, B>,
    registry: &PluginRegistry,
    limits: &CompileLimits,
) -> Result<EngineSnapshot, SnapshotError> {
    let objects = verify_objects(manifest, objects)?;
    build_snapshot(manifest, &objects, None, registry, limits).map_err(first_error)
}

fn now() -> DateTime<Utc> {
    DateTime::<Utc>::from(SystemTime::now())
}

/// The first of the errors [`build_snapshot`] returns (it returns at least one); the rest are
/// logged.
fn first_error(errors: Vec<SnapshotError>) -> SnapshotError {
    let mut it = errors.into_iter();
    let first = it.next().unwrap_or(SnapshotError::Format {
        message: "snapshot build failed".into(),
    });
    for more in it {
        tracing::warn!(code = more.code(), error = %more, "further snapshot error");
    }
    first
}

/// Verifies object bytes against the manifest (size bound and sha256), the delivery checks of
/// §5.3 step 2 for sources that read objects themselves.
fn verify_objects<B: AsRef<[u8]>>(
    manifest: &Manifest,
    objects: &HashMap<Digest, B>,
) -> Result<ObjectBytes, SnapshotError> {
    let mut out = ObjectBytes::with_capacity(manifest.objects.len());
    for o in &manifest.objects {
        let bytes = objects
            .get(&o.digest)
            .ok_or_else(|| SnapshotError::Format {
                message: format!("object {} is missing", o.digest),
            })?
            .as_ref();
        if bytes.len() as u64 != o.size || o.size > MAX_OBJECT_BYTES {
            return Err(SnapshotError::Budget {
                message: format!("object {} size does not match the manifest", o.digest),
            });
        }
        if Digest::sha256(bytes) != o.digest {
            return Err(SnapshotError::Digest {
                object: o.digest.to_string(),
            });
        }
        out.insert(o.digest, Arc::from(bytes));
    }
    Ok(out)
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, SnapshotError> {
    let meta = std::fs::metadata(path).map_err(|e| SnapshotError::Format {
        message: format!("{}: {e}", path.display()),
    })?;
    if meta.len() > limit {
        return Err(SnapshotError::Budget {
            message: format!("{} is larger than {limit} bytes", path.display()),
        });
    }
    std::fs::read(path).map_err(|e| SnapshotError::Format {
        message: format!("{}: {e}", path.display()),
    })
}

/// Reads and builds the snapshot in `dir` (objects verified by size and sha256, then
/// [`build_snapshot`]).
pub fn load_snapshot_dir(
    dir: &Path,
    registry: &PluginRegistry,
    limits: &CompileLimits,
) -> Result<EngineSnapshot, SnapshotError> {
    load_snapshot_dir_with(dir, None, registry, limits)
}

/// [`load_snapshot_dir`] reusing the compiled policies of `current` by digest.
fn load_snapshot_dir_with(
    dir: &Path,
    current: Option<&EngineSnapshot>,
    registry: &PluginRegistry,
    limits: &CompileLimits,
) -> Result<EngineSnapshot, SnapshotError> {
    let manifest =
        Manifest::from_bytes(&read_bounded(&dir.join(MANIFEST_FILE), MAX_MANIFEST_BYTES)?)?;
    let mut objects = HashMap::new();
    for o in &manifest.objects {
        let path = dir.join(OBJECTS_DIR).join(object_file_name(&o.digest));
        objects.insert(o.digest, read_bounded(&path, MAX_OBJECT_BYTES)?);
    }
    let objects = verify_objects(&manifest, &objects)?;
    build_snapshot(&manifest, &objects, current, registry, limits).map_err(first_error)
}

/// Polls a snapshot directory and applies it when `manifest.json` changes (mtime or size), or
/// when its digest differs from the current snapshot. Dev and test source; no ordering rule
/// between manifests (a rebuilt directory always applies).
#[derive(Clone, Debug)]
pub struct DirSource {
    dir: PathBuf,
    poll: Duration,
}

impl DirSource {
    /// A source for `dir`, polled every `poll`.
    pub fn new(dir: impl Into<PathBuf>, poll: Duration) -> Self {
        DirSource {
            dir: dir.into(),
            poll: poll.max(Duration::from_millis(10)),
        }
    }
}

fn stamp(path: &Path) -> Option<(SystemTime, u64)> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len()))
}

impl SnapshotSource for DirSource {
    fn name(&self) -> &'static str {
        "dir"
    }

    fn run(
        self: Box<Self>,
        applier: SnapshotApplier,
        shutdown: CancellationToken,
    ) -> BoxFut<'static, anyhow::Result<()>> {
        Box::pin(async move {
            let manifest_path = self.dir.join(MANIFEST_FILE);
            let mut last: Option<(SystemTime, u64)> = None;
            loop {
                let current = stamp(&manifest_path);
                if current.is_some() && current != last {
                    last = current;
                    let dir = self.dir.clone();
                    let applier2 = applier.clone();
                    let result = tokio::task::spawn_blocking(move || {
                        let current = applier2.store().load().map(|s| s.manifest.digest);
                        let offered = read_bounded(&dir.join(MANIFEST_FILE), MAX_MANIFEST_BYTES)
                            .and_then(|b| Manifest::from_bytes(&b))
                            .map(|m| m.digest);
                        if let (Ok(d), Some(c)) = (&offered, current)
                            && *d == c
                        {
                            return Ok(None);
                        }
                        let registry = applier2.registry().clone();
                        applier2
                            .apply(|current| {
                                load_snapshot_dir_with(
                                    &dir,
                                    current,
                                    &registry,
                                    &CompileLimits::default(),
                                )
                            })
                            .map(Some)
                    })
                    .await;
                    match result {
                        Ok(Ok(None)) => {}
                        Ok(Ok(Some(s))) => tracing::info!(
                            epoch = s.manifest.epoch,
                            sequence = s.manifest.sequence,
                            digest = %s.manifest.digest,
                            "snapshot applied"
                        ),
                        Ok(Err(e)) => {
                            tracing::warn!(code = e.code(), error = %e, "snapshot apply failed; keeping the last good snapshot")
                        }
                        Err(e) => tracing::error!(error = %e, "snapshot apply task failed"),
                    }
                }
                tokio::select! {
                    () = shutdown.cancelled() => return Ok(()),
                    () = tokio::time::sleep(self.poll) => {}
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use fastwaf_ir::{FailureMode, UnmappedAction};

    use super::*;
    use crate::testutil::{base_rules, policy_ir};

    fn builder(unmapped: UnmappedAction) -> SnapshotBuilder {
        let mut b = SnapshotBuilder::new();
        let rules = b.add_rule_set(&base_rules()).expect("rules");
        let p = b
            .add_policy(&policy_ir(
                rules,
                "a",
                fastwaf_ir::Level::Route,
                FailureMode::FailClosed,
            ))
            .expect("policy");
        let baseline = b
            .add_policy(&PolicyIr::with_defaults(rules))
            .expect("baseline");
        b.set_bindings(&BindingTableIr {
            routes: vec![],
            glue: vec![],
            unmapped: fastwaf_ir::UnmappedBindingIr {
                action: unmapped,
                policy: (unmapped == UnmappedAction::Baseline).then_some(baseline),
            },
        })
        .expect("bindings");
        b.set_settings(&SettingsIr {
            unmapped_action: unmapped,
            baseline_policy: baseline,
            allow_sample_permille: 0,
            test_mode: fastwaf_ir::TestModeIr::default(),
            runtime: None,
        })
        .expect("settings");
        let _ = p;
        b
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fastwaf-dp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn write_and_load_round_trip() {
        let d = dir("roundtrip");
        let b = builder(UnmappedAction::Baseline);
        let m = b.write_dir(&d, 3, 9).expect("write");
        let snap =
            load_snapshot_dir(&d, &PluginRegistry::new(), &CompileLimits::default()).expect("load");
        assert_eq!(snap.manifest.digest, m.digest);
        assert_eq!(snap.policies.len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tampering_and_missing_objects_are_rejected() {
        let d = dir("tamper");
        let b = builder(UnmappedAction::Baseline);
        let m = b.write_dir(&d, 1, 1).expect("write");
        let policy = m
            .objects
            .iter()
            .find(|o| o.kind == ObjectKind::Policy)
            .expect("policy object");
        let path = d
            .join(OBJECTS_DIR)
            .join(format!("{}.json", policy.digest.to_hex()));
        let mut bytes = std::fs::read(&path).expect("read");
        let i = bytes.iter().position(|c| *c == b'5').expect("a digit");
        bytes[i] = b'6';
        std::fs::write(&path, &bytes).expect("write");
        let err =
            load_snapshot_dir(&d, &PluginRegistry::new(), &CompileLimits::default()).unwrap_err();
        assert_eq!(err.code(), "digest");
        std::fs::remove_file(&path).expect("remove");
        assert!(load_snapshot_dir(&d, &PluginRegistry::new(), &CompileLimits::default()).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unmapped_without_baseline_policy() {
        for action in [UnmappedAction::FailClosed, UnmappedAction::Allow] {
            let snap = builder(action)
                .build(1, 1, &PluginRegistry::new())
                .expect("build");
            assert_eq!(snap.bindings.unmapped.action, action);
        }
        let mut b = builder(UnmappedAction::Baseline);
        b.set_bindings(&BindingTableIr {
            routes: vec![],
            glue: vec![],
            unmapped: fastwaf_ir::UnmappedBindingIr {
                action: UnmappedAction::Baseline,
                policy: None,
            },
        })
        .expect("bindings");
        let snap = b
            .build(1, 1, &PluginRegistry::new())
            .expect("falls back to SETTINGS.baselinePolicy");
        assert_eq!(snap.bindings.unmapped.policy, None);
        b.set_settings(&SettingsIr {
            unmapped_action: UnmappedAction::Baseline,
            baseline_policy: Digest::sha256(b"not a policy of the manifest"),
            allow_sample_permille: 0,
            test_mode: fastwaf_ir::TestModeIr::default(),
            runtime: None,
        })
        .expect("settings");
        let err = b.build(1, 1, &PluginRegistry::new()).unwrap_err();
        assert_eq!(err.code(), "compile");
    }

    #[tokio::test]
    async fn dir_source_reloads_and_keeps_last_good() {
        let d = dir("reload");
        let metrics = Arc::new(Metrics::new("community"));
        let store = Arc::new(EngineStore::new());
        let applier = SnapshotApplier::new(
            Arc::clone(&store),
            Arc::clone(&metrics),
            PluginRegistry::new(),
        );
        let token = CancellationToken::new();
        let src = Box::new(DirSource::new(&d, Duration::from_millis(20)));
        let task = tokio::spawn(src.run(applier, token.clone()));
        let first = builder(UnmappedAction::Baseline)
            .write_dir(&d, 0, 1)
            .expect("write");
        let wait_for = |digest: Digest| {
            let store = Arc::clone(&store);
            async move {
                for _ in 0..200 {
                    if store.load().is_some_and(|s| s.manifest.digest == digest) {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                false
            }
        };
        assert!(wait_for(first.digest).await);
        tokio::time::sleep(Duration::from_millis(30)).await;
        std::fs::write(d.join(MANIFEST_FILE), b"{\"broken\": true}").expect("break");
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            store.load().map(|s| s.manifest.digest),
            Some(first.digest),
            "last good kept"
        );
        assert!(
            metrics
                .encode()
                .contains("fastwaf_snapshot_apply_total{result=\"error\"}")
        );
        let second = builder(UnmappedAction::Allow)
            .write_dir(&d, 0, 2)
            .expect("write");
        assert!(wait_for(second.digest).await);
        let text = metrics.encode();
        assert!(
            text.contains("fastwaf_snapshot_info{epoch=\"0\",sequence=\"2\"} 1"),
            "{text}"
        );
        assert!(!text.contains("sequence=\"1\""));
        token.cancel();
        let _ = task.await;
        let _ = std::fs::remove_dir_all(&d);
    }
}
