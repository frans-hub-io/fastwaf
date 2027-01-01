//! Test-only licensing and plugins for the envtest suite: a stub `Entitlements` with a
//! persisted "seen valid" flag, a shiftable clock, a URL spec source backed by a map, a no-op
//! policy extension and the matching data-plane detector. Nothing here is a real license.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use fastwaf_controller::plugin::{
    FetchedDocument, PolicyExtension, PolicySource, SourceCtx, SourceError, SourceKind, SourceSpec,
};
use fastwaf_controller::{
    Edition, EntitlementState, Entitlements, ExtensionObject, LicenseStateStore, LicenseStatus,
};
use fastwaf_core::{
    BoxFut, CompileError, CompiledDetector, Detector, Diagnostic, Digest, Feature, FieldRef,
    Findings, InspectError, MediaRange, PluginRegistry, TxView,
};
use fastwaf_ir::{ApiModel, ExtensionIr};

/// A shiftable clock.
#[derive(Clone)]
pub struct TestClock(pub Arc<Mutex<DateTime<Utc>>>);

impl TestClock {
    pub fn at(t: &str) -> Self {
        TestClock(Arc::new(Mutex::new(t.parse().unwrap())))
    }

    pub fn set(&self, t: &str) {
        *self.0.lock().unwrap() = t.parse().unwrap();
    }

    pub fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap()
    }
}

/// Stub entitlements. The "license" Secret holds
/// `{"id": "...", "features": [...], "expiresAt": "..."}`; anything else is invalid. Once a
/// license was valid (persisted through [`LicenseStateStore`]), every non-valid state freezes.
#[derive(Default)]
pub struct TestEntitlements {
    seen_valid: Mutex<bool>,
}

impl TestEntitlements {
    pub fn license(id: &str, features: &[&str], expires_at: &str) -> Vec<u8> {
        serde_json::to_vec(
            &serde_json::json!({"id": id, "features": features, "expiresAt": expires_at}),
        )
        .unwrap()
    }
}

impl Entitlements for TestEntitlements {
    fn evaluate(
        &self,
        license: Option<&[u8]>,
        _cluster_uid: &str,
        now: DateTime<Utc>,
    ) -> EntitlementState {
        let mut seen = self.seen_valid.lock().unwrap();
        let frozen_state = |status: LicenseStatus, seen: bool| EntitlementState {
            edition: if seen {
                Edition::Enterprise
            } else {
                Edition::Community
            },
            status,
            granted: BTreeSet::new(),
            license_id: None,
            expires_at: None,
            freeze: seen,
        };
        let Some(bytes) = license else {
            return frozen_state(LicenseStatus::Absent, *seen);
        };
        let parsed: Option<(String, BTreeSet<Feature>, DateTime<Utc>)> = (|| {
            let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
            let id = v["id"].as_str()?.to_owned();
            let features = serde_json::from_value(v["features"].clone()).ok()?;
            let expires = v["expiresAt"].as_str()?.parse().ok()?;
            Some((id, features, expires))
        })();
        let Some((id, features, expires)) = parsed else {
            return frozen_state(
                LicenseStatus::Invalid {
                    reason: "malformed".into(),
                },
                *seen,
            );
        };
        *seen = true;
        if now >= expires {
            return EntitlementState {
                license_id: Some(id),
                expires_at: Some(expires),
                ..frozen_state(LicenseStatus::Frozen { since: expires }, true)
            };
        }
        EntitlementState {
            edition: Edition::Enterprise,
            status: LicenseStatus::Valid,
            granted: features,
            license_id: Some(id),
            expires_at: Some(expires),
            freeze: true,
        }
    }
}

/// [`TestEntitlements`] that keeps the cluster UID of every evaluation.
#[derive(Default)]
pub struct RecordedUids {
    pub inner: TestEntitlements,
    pub uids: Mutex<Vec<String>>,
}

impl Entitlements for RecordedUids {
    fn evaluate(
        &self,
        license: Option<&[u8]>,
        cluster_uid: &str,
        now: DateTime<Utc>,
    ) -> EntitlementState {
        self.uids.lock().unwrap().push(cluster_uid.to_owned());
        self.inner.evaluate(license, cluster_uid, now)
    }
}

impl LicenseStateStore for TestEntitlements {
    fn restore(&self, stored: Option<&[u8]>) {
        let seen = stored
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
            .and_then(|v| v["seenValid"].as_bool())
            .unwrap_or(false);
        let mut s = self.seen_valid.lock().unwrap();
        *s = *s || seen;
    }

    fn persist(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"seenValid": *self.seen_valid.lock().unwrap()}))
            .unwrap()
    }
}

/// URL documents served by [`TestUrlSource`] (`None` = unreachable).
pub type UrlDocs = Arc<Mutex<HashMap<String, Option<Vec<u8>>>>>;

/// A `url` spec source backed by a map (stands in for a remote source plugin). With
/// `keep_last_good` it behaves like the Enterprise remote sources (last good document on
/// failure, refresh with backoff); `fetches` counts calls.
pub struct TestUrlSource {
    pub docs: UrlDocs,
    pub keep_last_good: bool,
    pub fetches: Arc<std::sync::atomic::AtomicUsize>,
}

impl PolicySource for TestUrlSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Url
    }

    fn feature(&self) -> Option<Feature> {
        Some(Feature::OpenapiRemoteSources)
    }

    fn fetch<'a>(
        &'a self,
        spec: &'a SourceSpec,
        _ctx: &'a SourceCtx,
    ) -> BoxFut<'a, Result<FetchedDocument, SourceError>> {
        Box::pin(async move {
            let url = spec
                .source
                .url
                .as_ref()
                .map(|u| u.url.clone())
                .unwrap_or_default();
            self.fetches
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let doc = self.docs.lock().unwrap().get(&url).cloned().flatten();
            let bytes = doc.ok_or_else(|| SourceError::Fetch(format!("{url} unreachable")))?;
            let digest = Digest::sha256(&bytes);
            Ok(FetchedDocument {
                digest,
                bytes: Bytes::from(bytes),
                media_type: Some("application/json".into()),
                origin: format!("url:{url}"),
                fetched_at: fastwaf_controller::now(),
                version: Some(digest.to_hex()[..12].to_owned()),
                verified_by: None,
            })
        })
    }

    fn refresh_interval(&self, _spec: &SourceSpec) -> Option<Duration> {
        Some(Duration::from_millis(if self.keep_last_good {
            2000
        } else {
            500
        }))
    }

    fn keeps_last_good(&self) -> bool {
        self.keep_last_good
    }
}

/// Plugin id of the no-op extension and detector.
pub const NOOP: &str = "noop-ext";

/// A policy extension owning `/responseInspection/maxRatio`; its object carries that value.
pub struct NoopExtension;

impl PolicyExtension for NoopExtension {
    fn id(&self) -> &'static str {
        NOOP
    }

    fn feature(&self) -> Feature {
        Feature::EventsPayloadCapture
    }

    fn fields(&self) -> &[&'static str] {
        &["/responseInspection/maxRatio"]
    }

    fn compile(
        &self,
        settings: &serde_json::Value,
        _api: Option<&ApiModel>,
    ) -> Result<ExtensionObject, Vec<Diagnostic>> {
        Ok(ExtensionObject {
            ir: ExtensionIr {
                plugin: NOOP.into(),
                version: 1,
                config: settings
                    .pointer("/responseInspection/maxRatio")
                    .cloned()
                    .unwrap_or_default(),
            },
        })
    }
}

/// The data-plane side of [`NoopExtension`].
pub struct NoopDetector;

struct NoopCompiled;

impl CompiledDetector for NoopCompiled {
    fn media_types(&self) -> &[MediaRange] {
        &[]
    }

    fn inspect_field(&self, _field: &FieldRef<'_>, _out: &mut Findings) {}

    fn inspect_body(
        &self,
        _body: &[u8],
        _ctx: &TxView<'_>,
        _out: &mut Findings,
    ) -> Result<(), InspectError> {
        Ok(())
    }
}

impl Detector for NoopDetector {
    fn id(&self) -> &'static str {
        NOOP
    }

    fn feature(&self) -> Option<Feature> {
        Some(Feature::EventsPayloadCapture)
    }

    fn compile(
        &self,
        _config: &serde_json::Value,
    ) -> Result<Box<dyn CompiledDetector>, CompileError> {
        Ok(Box::new(NoopCompiled))
    }
}

/// A data-plane registry with the no-op detector.
pub fn noop_registry() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    r.detectors.push(Arc::new(NoopDetector));
    r
}
