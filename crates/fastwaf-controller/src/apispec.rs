//! `FastWafApiSpec` (`fastwaf.franshub.io/v1alpha1`): one OpenAPI document, referenced by
//! `openapi.sources[].apiSpecRef` of a `FastWafPolicy`.
//!
//! The document is stored as text (`document`) or as base64 of a gzip stream (`gzip`). The
//! decompressed size is limited by the controller's `sources.maxSpecBytes`; the importer stops
//! reading at that limit. The status says whether the document parsed.

use std::sync::Arc;

use base64::Engine as _;
use bytes::Bytes;
use fastwaf_core::Digest;
use fastwaf_openapi::Imported;
use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::controller::accepted;
use crate::crd::Condition;
use crate::plugin::{FetchedDocument, SourceError};

/// Kind.
pub const KIND: &str = "FastWafApiSpec";
/// Largest `document` in characters.
pub const MAX_DOCUMENT_CHARS: usize = 1_048_576;
/// Largest `gzip` in base64 characters.
pub const MAX_GZIP_CHARS: usize = 1_400_000;

/// `FastWafApiSpec` spec.
#[derive(CustomResource, Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "fastwaf.franshub.io",
    version = "v1alpha1",
    kind = "FastWafApiSpec",
    plural = "fastwafapispecs",
    shortname = "fwas",
    category = "fastwaf",
    namespaced,
    status = "FastWafApiSpecStatus",
    printcolumn = r#"{"name":"Accepted","type":"string","jsonPath":".status.conditions[?(@.type==\"Accepted\")].status"}"#,
    printcolumn = r#"{"name":"OpenAPI","type":"string","jsonPath":".status.openapiVersion"}"#,
    printcolumn = r#"{"name":"Operations","type":"integer","jsonPath":".status.operations"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
#[schemars(extend("x-kubernetes-validations" = [
    {"rule": "has(self.document) != has(self.gzip)", "message": "exactly one of document, gzip is required"}
]))]
pub struct FastWafApiSpecSpec {
    /// The OpenAPI document (3.0, 3.1 or Swagger 2.0) as YAML or JSON text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 1048576))]
    pub document: Option<String>,
    /// The OpenAPI document compressed with gzip and encoded as base64, for documents that do
    /// not fit as text. The decompressed size is limited by the controller's
    /// `sources.maxSpecBytes` (default 8 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 1400000))]
    #[schemars(regex(pattern = r"^[A-Za-z0-9+/\s]+={0,2}\s*$"))]
    pub gzip: Option<String>,
}

/// `FastWafApiSpec` status.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FastWafApiSpecStatus {
    /// `Accepted`: `True` when the document parsed as an OpenAPI document.
    #[serde(default)]
    #[schemars(length(max = 8))]
    pub conditions: Vec<Condition>,
    /// Generation the status was computed for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// sha256 of the stored document (of the gzip stream for `gzip`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// Spec version (`2.0`, `3.0`, `3.1`).
    #[serde(
        default,
        rename = "openapiVersion",
        skip_serializing_if = "Option::is_none"
    )]
    pub openapi_version: Option<String>,
    /// Imported operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operations: Option<i64>,
    /// Import warnings (≤ 10 entries, ≤ 256 bytes each).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 10))]
    #[schemars(inner(length(max = 256)))]
    pub warnings: Vec<String>,
}

/// `FastWafApiSpec <namespace>/<name>`, as messages and origins name it.
pub fn shown(ns: &str, name: &str) -> String {
    format!("{KIND} {ns}/{name}")
}

/// The stored document: the text, or the decoded gzip stream (the importer decompresses it
/// within its size limit).
pub fn document(o: &FastWafApiSpec, max_bytes: u64) -> Result<FetchedDocument, SourceError> {
    let origin = shown(
        o.metadata.namespace.as_deref().unwrap_or_default(),
        o.metadata.name.as_deref().unwrap_or_default(),
    );
    let bytes = match (&o.spec.document, &o.spec.gzip) {
        (Some(text), None) => Bytes::copy_from_slice(text.as_bytes()),
        (None, Some(b64)) => {
            let compact: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let raw = base64::engine::general_purpose::STANDARD
                .decode(compact)
                .map_err(|_| SourceError::Invalid(format!("{origin}: gzip is not valid base64")))?;
            if raw.get(..2) != Some(&[0x1f, 0x8b]) {
                return Err(SourceError::Invalid(format!(
                    "{origin}: gzip does not hold a gzip stream"
                )));
            }
            Bytes::from(raw)
        }
        _ => {
            return Err(SourceError::Invalid(format!(
                "{origin}: exactly one of document, gzip is required"
            )));
        }
    };
    if bytes.len() as u64 > max_bytes {
        return Err(SourceError::Invalid(format!(
            "{origin}: larger than {max_bytes} bytes"
        )));
    }
    Ok(FetchedDocument {
        digest: Digest::sha256(&bytes),
        bytes,
        media_type: None,
        origin,
        fetched_at: crate::now(),
        version: Some(version_of(&o.metadata)),
        verified_by: None,
    })
}

/// What identifies the content of an object with a status subresource: uid and generation
/// (status writes change neither).
pub fn version_of(m: &kube::api::ObjectMeta) -> String {
    format!(
        "{}/{}",
        m.uid.as_deref().unwrap_or_default(),
        m.generation.unwrap_or_default()
    )
}

/// The status for the outcome of an import (`Err`: reason and message).
pub fn status(
    r: Result<(Digest, Arc<Imported>), (&'static str, String)>,
    generation: i64,
    old: &[Condition],
) -> FastWafApiSpecStatus {
    match r {
        Ok((digest, i)) => {
            let n = i.spec.operations.len();
            FastWafApiSpecStatus {
                conditions: vec![accepted(
                    true,
                    "Accepted",
                    &format!("the document parsed: {n} operations"),
                    generation,
                    old,
                )],
                observed_generation: Some(generation),
                digest: Some(digest.to_string()),
                openapi_version: Some(crate::build::spec_version_label(i.spec.version).to_owned()),
                operations: i64::try_from(n).ok(),
                warnings: i
                    .diagnostics
                    .iter()
                    .filter(|d| !d.is_error())
                    .take(10)
                    .map(|d| cut(&d.to_string(), 256))
                    .collect(),
            }
        }
        Err((reason, message)) => FastWafApiSpecStatus {
            conditions: vec![accepted(false, reason, &message, generation, old)],
            observed_generation: Some(generation),
            ..FastWafApiSpecStatus::default()
        },
    }
}

fn cut(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn gz(text: &str) -> String {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(text.as_bytes()).unwrap();
        base64::engine::general_purpose::STANDARD.encode(e.finish().unwrap())
    }

    fn spec(document: Option<&str>, gzip: Option<String>) -> FastWafApiSpec {
        let mut o = FastWafApiSpec::new(
            "orders",
            FastWafApiSpecSpec {
                document: document.map(str::to_owned),
                gzip,
            },
        );
        o.metadata.namespace = Some("shop".into());
        o
    }

    #[test]
    fn exactly_one_form_is_read() {
        let d = document(&spec(Some("openapi: 3.1.0"), None), 1024).unwrap();
        assert_eq!(&d.bytes[..], b"openapi: 3.1.0");
        assert_eq!(d.origin, "FastWafApiSpec shop/orders");
        let z = document(&spec(None, Some(gz("openapi: 3.1.0"))), 1024).unwrap();
        assert_eq!(&z.bytes[..2], [0x1f, 0x8b]);
        for bad in [
            spec(None, None),
            spec(Some("a"), Some(gz("a"))),
            spec(None, Some("***".into())),
            spec(None, Some("aGVsbG8=".into())),
        ] {
            let e = document(&bad, 1024).unwrap_err();
            assert_eq!(e.reason(), "SpecInvalid");
            assert!(e.to_string().contains("FastWafApiSpec shop/orders"), "{e}");
        }
        assert!(document(&spec(Some("0123456789"), None), 4).is_err());
    }
}
