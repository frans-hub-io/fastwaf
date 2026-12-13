//! Names, labels and owner references of generated objects (contract §7.3).

use std::collections::BTreeMap;

use fastwaf_core::Digest;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference};
use kube::core::{DynamicObject, TypeMeta};
use serde_json::Value;

use crate::types::PolicyRef;

/// Longest generated object name and label value.
pub const MAX_NAME_LEN: usize = 63;
/// Prefix of every generated object name.
pub const NAME_PREFIX: &str = "fastwaf-";
/// `app.kubernetes.io/managed-by` label key.
pub const LABEL_MANAGED_BY: &str = "app.kubernetes.io/managed-by";
/// Value of [`LABEL_MANAGED_BY`].
pub const MANAGED_BY: &str = "fastwaf";
/// Label naming the owning policy.
pub const LABEL_POLICY: &str = "fastwaf.franshub.io/policy";
/// Label carrying the owning policy's uid (orphan cleanup across namespaces).
pub const LABEL_POLICY_UID: &str = "fastwaf.franshub.io/policy-uid";
/// Label naming the Gateway of gateway-level objects.
pub const LABEL_GATEWAY: &str = "fastwaf.franshub.io/gateway";
/// Label carrying the id of the installation that wrote the object. The controller sets it on
/// every glue object it applies and deletes orphaned glue only when the value is its own id.
pub const LABEL_INSTALLATION: &str = "fastwaf.franshub.io/installation";
/// FastWafPolicy `apiVersion`.
pub const POLICY_API_VERSION: &str = "fastwaf.franshub.io/v1alpha1";
/// FastWafPolicy kind.
pub const POLICY_KIND: &str = "FastWafPolicy";

/// `value` when it fits in [`MAX_NAME_LEN`]; otherwise its first characters, a `-` and the first
/// six hex digits of its SHA-256, so distinct long values stay distinct and the result stays a
/// valid name and label value (ends with an alphanumeric character).
pub fn truncate_name(value: &str) -> String {
    if value.len() <= MAX_NAME_LEN {
        return value.to_owned();
    }
    let hash = Digest::sha256(value.as_bytes()).to_hex();
    let mut cut = MAX_NAME_LEN - 7;
    while !value.is_char_boundary(cut) {
        cut -= 1;
    }
    let prefix = value[..cut].trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
    format!("{prefix}-{}", &hash[..6])
}

/// `fastwaf-<policy name>`, truncated per [`truncate_name`].
pub fn glue_name(policy_name: &str) -> String {
    truncate_name(&format!("{NAME_PREFIX}{policy_name}"))
}

/// True for a DNS-1123 subdomain of at most [`MAX_NAME_LEN`] characters.
pub fn is_valid_glue_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name.split('.').all(|label| {
            let b = label.as_bytes();
            !b.is_empty()
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
                && b[0] != b'-'
                && b[b.len() - 1] != b'-'
        })
}

/// Labels of objects generated for a policy.
pub fn policy_labels(policy: &PolicyRef) -> BTreeMap<String, String> {
    BTreeMap::from([
        (LABEL_MANAGED_BY.to_owned(), MANAGED_BY.to_owned()),
        (LABEL_POLICY.to_owned(), truncate_name(&policy.name)),
        (LABEL_POLICY_UID.to_owned(), truncate_name(&policy.uid)),
    ])
}

/// Labels of gateway-level objects.
pub fn gateway_labels(gateway: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (LABEL_MANAGED_BY.to_owned(), MANAGED_BY.to_owned()),
        (LABEL_GATEWAY.to_owned(), truncate_name(gateway)),
    ])
}

/// Labels of installation-level objects (data-plane health, ReferenceGrant).
pub fn managed_labels() -> BTreeMap<String, String> {
    BTreeMap::from([(LABEL_MANAGED_BY.to_owned(), MANAGED_BY.to_owned())])
}

/// Controller owner reference to the policy.
pub fn owner_reference(policy: &PolicyRef) -> OwnerReference {
    OwnerReference {
        api_version: POLICY_API_VERSION.to_owned(),
        kind: POLICY_KIND.to_owned(),
        name: policy.name.clone(),
        uid: policy.uid.clone(),
        controller: Some(true),
        block_owner_deletion: None,
    }
}

/// Builds a [`DynamicObject`]. `spec` holds every top-level field other than `apiVersion`,
/// `kind` and `metadata` (normally `{"spec": ...}`).
pub(crate) fn object(
    api_version: &str,
    kind: &str,
    namespace: &str,
    name: &str,
    labels: BTreeMap<String, String>,
    owner: Option<OwnerReference>,
    data: Value,
) -> DynamicObject {
    DynamicObject {
        types: Some(TypeMeta {
            api_version: api_version.to_owned(),
            kind: kind.to_owned(),
        }),
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            namespace: Some(namespace.to_owned()),
            labels: Some(labels),
            owner_references: owner.map(|o| vec![o]),
            ..ObjectMeta::default()
        },
        data,
    }
}

/// An object generated for a policy: policy labels, and the owner reference when the object is
/// in the policy's namespace (otherwise the controller deletes orphans by label).
pub(crate) fn policy_object(
    policy: &PolicyRef,
    api_version: &str,
    kind: &str,
    namespace: &str,
    name: &str,
    data: Value,
) -> DynamicObject {
    let owner = (namespace == policy.namespace).then(|| owner_reference(policy));
    object(
        api_version,
        kind,
        namespace,
        name,
        policy_labels(policy),
        owner,
        data,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_names_are_kept() {
        assert_eq!(glue_name("orders-api"), "fastwaf-orders-api");
        let exact = "a".repeat(MAX_NAME_LEN - NAME_PREFIX.len());
        assert_eq!(glue_name(&exact).len(), MAX_NAME_LEN);
        assert_eq!(glue_name(&exact), format!("{NAME_PREFIX}{exact}"));
    }

    #[test]
    fn long_names_get_a_hash_suffix() {
        let a = format!("orders-{}-a", "x".repeat(80));
        let b = format!("orders-{}-b", "x".repeat(80));
        let na = glue_name(&a);
        let nb = glue_name(&b);
        assert_eq!(na.len(), MAX_NAME_LEN);
        assert_eq!(nb.len(), MAX_NAME_LEN);
        assert_ne!(na, nb);
        assert_eq!(na, glue_name(&a));
        let full = format!("{NAME_PREFIX}{a}");
        let hash = Digest::sha256(full.as_bytes()).to_hex();
        assert!(na.ends_with(&format!("-{}", &hash[..6])));
        assert!(full.starts_with(&na[..MAX_NAME_LEN - 7]));
        assert!(is_valid_glue_name(&na));
    }

    #[test]
    fn truncation_never_leaves_a_separator_before_the_hash() {
        let name = format!("{}.-{}", "a".repeat(54), "b".repeat(20));
        let t = truncate_name(&name);
        assert!(t.len() <= MAX_NAME_LEN);
        assert!(!t.contains(".-"));
        assert!(is_valid_glue_name(&t), "{t}");
        let dotted = format!("{}.{}", "a".repeat(55), "b".repeat(20));
        let t = truncate_name(&dotted);
        assert!(is_valid_glue_name(&t), "{t}");
    }

    #[test]
    fn glue_name_validity() {
        assert!(is_valid_glue_name("fastwaf-orders-api"));
        assert!(is_valid_glue_name("fastwaf-orders.v2"));
        assert!(!is_valid_glue_name(""));
        assert!(!is_valid_glue_name("Fastwaf"));
        assert!(!is_valid_glue_name("fastwaf-"));
        assert!(!is_valid_glue_name("a..b"));
        assert!(!is_valid_glue_name(&"a".repeat(64)));
    }

    #[test]
    fn labels_fit_label_value_limits() {
        let policy = PolicyRef {
            namespace: "shop".into(),
            name: "p".repeat(200),
            uid: "6f1d2c3b-4a59-4e8f-9d7c-1b2a3c4d5e6f".into(),
        };
        let labels = policy_labels(&policy);
        assert_eq!(labels[LABEL_MANAGED_BY], MANAGED_BY);
        assert_eq!(labels[LABEL_POLICY].len(), MAX_NAME_LEN);
        assert_eq!(labels[LABEL_POLICY_UID], policy.uid);
        let owner = owner_reference(&policy);
        assert_eq!(owner.controller, Some(true));
        assert_eq!(owner.kind, POLICY_KIND);
        let other = policy_object(
            &policy,
            "v1",
            "X",
            "infra",
            "fastwaf-x",
            serde_json::json!({}),
        );
        assert!(other.metadata.owner_references.is_none());
        let same = policy_object(
            &policy,
            "v1",
            "X",
            "shop",
            "fastwaf-x",
            serde_json::json!({}),
        );
        assert_eq!(same.metadata.owner_references.unwrap().len(), 1);
    }
}
