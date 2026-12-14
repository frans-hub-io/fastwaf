//! The controller does not depend on a larger stack than the runtime default (tokio workers
//! have 2 MiB): its main future is small, and the resolve, merge and plan code of a reconcile
//! pass runs within 1 MiB in a debug build.
use std::sync::Arc;

use fastwaf_controller::offline::{self, OfflineInput};
use fastwaf_controller::{ControllerConfig, ControllerOptions, ControllerPlugins};
use tokio_util::sync::CancellationToken;

/// The main future, with the reconcile pass it awaits inline, is moved into a task and
/// polled on a worker thread: it must stay far below the worker stack.
#[tokio::test]
async fn the_controller_future_is_small() {
    let client =
        kube::Client::try_from(kube::Config::new("http://127.0.0.1:1".parse().unwrap())).unwrap();
    let f = fastwaf_controller::run_controller_with(
        client,
        ControllerPlugins::community("/nonexistent"),
        Arc::new(fastwaf_controller::entitlements::CommunityEntitlements::new()),
        ControllerConfig::default(),
        CancellationToken::new(),
        ControllerOptions::default(),
    );
    let size = std::mem::size_of_val(&f);
    eprintln!("run_controller_with future: {size} bytes");
    assert!(size < 64 * 1024, "{size} bytes");
}

const WORLD: &str = r#"
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: public, namespace: infra}
spec:
  gatewayClassName: eg
  listeners:
    - {name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: orders, namespace: shop}
spec:
  parentRefs: [{name: public, namespace: infra}]
  rules:
    - name: main
      backendRefs: [{name: orders, port: 8080}]
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: gw, namespace: infra}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: public}]
  overrides:
    mode: strict
    rateLimits: [{name: owner, key: clientIP, requests: 5, period: 1m}]
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders-api, namespace: shop}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}]
  defaults:
    mode: enforce-known
    openapi:
      sources:
        - name: orders
          inline: |
            openapi: 3.0.3
            info: {title: orders, version: "1"}
            paths:
              /orders/{id}:
                get:
                  parameters:
                    - {name: id, in: path, required: true, schema: {type: integer}}
                  responses: {"200": {description: ok}}
"#;

#[test]
fn a_reconcile_pass_fits_in_one_mebibyte_of_stack() {
    let r = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let mut input = OfflineInput::new(offline::read_documents(WORLD).unwrap());
                input.builtin = Some(
                    fastwaf_controller::build::BuiltinRules::from_rule_set(fastwaf_ir::RuleSet {
                        name: "test".into(),
                        version: "0".into(),
                        rules: Vec::new(),
                    })
                    .unwrap(),
                );
                let r = Box::pin(offline::run(input)).await.unwrap();
                (r.plan.bindings.routes.len(), r.failures().len())
            })
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(r.0 >= 1, "{r:?}");
    assert_eq!(r.1, 0, "{r:?}");
}
