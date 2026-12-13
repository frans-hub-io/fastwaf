//! Fixtures and the golden-file harness shared by the integration tests.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use fastwaf_core::RouteKind;
use fastwaf_glue::{
    DataPlaneEndpoint, DataPlaneTls, GlueInput, GlueSettings, GlueTarget, IstioTlsMode, PolicyRef,
    RouteRef, TargetKind, TargetRef,
};
use kube::core::DynamicObject;
use serde_json::Value;

/// Every golden file the tests write, relative to `tests/golden`.
pub const GOLDEN_CASES: &[&str] = &[
    "envoy-gateway/route-level.yaml",
    "envoy-gateway/gateway-level.yaml",
    "envoy-gateway/fail-open.yaml",
    "envoy-gateway/shadow.yaml",
    "envoy-gateway/large-body.yaml",
    "envoy-gateway/same-namespace.yaml",
    "kgateway/route-level.yaml",
    "kgateway/gateway-level.yaml",
    "kgateway/fail-open.yaml",
    "kgateway/shadow.yaml",
    "kgateway/large-body.yaml",
    "kgateway/same-namespace.yaml",
    "kgateway/data-plane.yaml",
    "istio/gateway-level.yaml",
    "istio/listener-level.yaml",
    "istio/multi-gateway.yaml",
    "istio/fail-open.yaml",
    "istio/shadow.yaml",
    "istio/large-body.yaml",
    "istio/data-plane.yaml",
    "traefik/route-level-body.yaml",
    "traefik/route-level-headers-only.yaml",
    "traefik/gateway-level.yaml",
    "traefik/large-body.yaml",
    "traefik/httproute-patch.yaml",
    "envoy-gateway/tls-backend.yaml",
    "envoy-gateway/tls-service.yaml",
    "kgateway/tls-data-plane.yaml",
    "kgateway/tls-simple-data-plane.yaml",
    "istio/tls-mutual-data-plane.yaml",
    "istio/tls-simple-data-plane.yaml",
    "istio/tls-istio-mutual-data-plane.yaml",
    "traefik/tls-gateway-level.yaml",
    "traefik/tls-no-client-certificate.yaml",
];

pub fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

pub fn shop_policy() -> PolicyRef {
    PolicyRef {
        namespace: "shop".into(),
        name: "orders-api".into(),
        uid: "6f1d2c3b-4a59-4e8f-9d7c-1b2a3c4d5e6f".into(),
    }
}

pub fn edge_policy() -> PolicyRef {
    PolicyRef {
        namespace: "infra".into(),
        name: "edge-policy".into(),
        uid: "0c9e8d7f-1a2b-4c3d-8e9f-a0b1c2d3e4f5".into(),
    }
}

pub fn system_policy() -> PolicyRef {
    PolicyRef {
        namespace: "fastwaf-system".into(),
        name: "status-api".into(),
        uid: "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d".into(),
    }
}

pub fn route_rule(name: &str, section: &str, index: u32) -> TargetRef {
    TargetRef {
        section_name: Some(section.into()),
        rule_index: Some(index),
        ..TargetRef::route(RouteKind::HttpRoute, name)
    }
}

pub fn attached(ns: &str, name: &str) -> RouteRef {
    RouteRef {
        kind: RouteKind::HttpRoute,
        namespace: ns.into(),
        name: name.into(),
    }
}

/// `Gateway public` with routes in `shop` and `infra`.
pub fn public_gateway() -> TargetRef {
    TargetRef::gateway(
        "public",
        vec![
            attached("shop", "orders"),
            attached("shop", "catalog"),
            attached("infra", "status"),
        ],
    )
}

/// Listener `https` (443) of `Gateway public`.
pub fn public_https_listener() -> TargetRef {
    TargetRef {
        kind: TargetKind::Gateway,
        name: "public".into(),
        section_name: Some("https".into()),
        rule_index: None,
        listener_port: Some(443),
        attached_routes: vec![attached("shop", "orders")],
    }
}

/// Route-level policy `shop/orders-api` on `orders` and rule `bulk-import` (index 2) of `orders-admin`.
pub fn route_level_input(settings: GlueSettings) -> GlueInput {
    GlueInput::new(
        GlueTarget {
            policy: shop_policy(),
            targets: vec![
                TargetRef::route(RouteKind::HttpRoute, "orders"),
                route_rule("orders-admin", "bulk-import", 2),
            ],
        },
        settings,
        DataPlaneEndpoint::default(),
    )
}

/// Gateway-level policy `infra/edge-policy` on `Gateway public`.
pub fn gateway_level_input(settings: GlueSettings) -> GlueInput {
    GlueInput::new(
        GlueTarget {
            policy: edge_policy(),
            targets: vec![public_gateway()],
        },
        settings,
        DataPlaneEndpoint::default(),
    )
}

/// Route-level policy `fastwaf-system/status-api` (same namespace as the data plane).
pub fn same_namespace_input() -> GlueInput {
    GlueInput::new(
        GlueTarget {
            policy: system_policy(),
            targets: vec![TargetRef::route(RouteKind::HttpRoute, "status")],
        },
        GlueSettings::default(),
        DataPlaneEndpoint::default(),
    )
}

/// The default data-plane endpoint with gateway TLS: chart Secret names, the default server
/// name, an Envoy Gateway `Backend` when `backend` is set.
pub fn tls_data_plane(
    backend: bool,
    client_certificate: bool,
    istio_mode: IstioTlsMode,
) -> DataPlaneEndpoint {
    let dp = DataPlaneEndpoint::default();
    DataPlaneEndpoint {
        tls: Some(DataPlaneTls {
            server_name: dp.service_host(),
            ca_secret: "fastwaf-gateway-ca".into(),
            client_secret: "fastwaf-gateway-client".into(),
            client_certificate,
            envoy_gateway_backend: backend.then(|| dp.service.clone()),
            istio_mode,
        }),
        ..dp
    }
}

/// `input` pointed at `data_plane`.
pub fn with_data_plane(mut input: GlueInput, data_plane: DataPlaneEndpoint) -> GlueInput {
    input.data_plane = data_plane;
    input
}

pub fn settings_2mi() -> GlueSettings {
    GlueSettings {
        max_body_bytes: 2 * 1024 * 1024,
        ..GlueSettings::default()
    }
}

pub fn fail_open() -> GlueSettings {
    GlueSettings {
        fail_open: true,
        message_timeout: Duration::from_millis(500),
        ..GlueSettings::default()
    }
}

pub fn shadow() -> GlueSettings {
    GlueSettings {
        shadow: true,
        ..GlueSettings::default()
    }
}

pub fn large_body() -> GlueSettings {
    GlueSettings {
        max_body_bytes: 16 * 1024 * 1024,
        message_timeout: Duration::from_secs(2),
        ..GlueSettings::default()
    }
}

/// Renders objects as a multi-document YAML stream; every document is parsed back and must
/// equal its JSON form.
pub fn render(objects: &[DynamicObject]) -> String {
    let mut out = String::new();
    for (i, o) in objects.iter().enumerate() {
        let v = serde_json::to_value(o).expect("object serializes");
        let y = serde_saphyr::to_string(&v).expect("yaml");
        let back: Value = serde_saphyr::from_str(&y).expect("yaml parses back");
        assert_eq!(back, v, "YAML round trip changed document {i}:\n{y}");
        if i > 0 {
            out.push_str("---\n");
        }
        out.push_str(&y);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

/// Compares `objects` with `tests/golden/<rel>`; `UPDATE_GOLDEN=1` rewrites the file.
pub fn check_golden(rel: &str, objects: &[DynamicObject]) {
    assert!(
        GOLDEN_CASES.contains(&rel),
        "{rel} missing from GOLDEN_CASES"
    );
    assert!(!objects.is_empty(), "{rel}: no objects");
    let path = golden_dir().join(rel);
    let rendered = render(objects);
    if std::env::var_os("UPDATE_GOLDEN").is_some_and(|v| v == "1") {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &rendered).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e} (run with UPDATE_GOLDEN=1)", path.display()));
    assert!(
        expected == rendered,
        "{rel} differs from the generated objects (run with UPDATE_GOLDEN=1 and review the diff)\n--- generated ---\n{rendered}"
    );
}
