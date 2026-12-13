//! Findings collected while inspecting a request (contract §4.1, §9.2).

use serde::{Deserialize, Serialize};

/// Where in the request a field or finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Location {
    /// The method.
    Method,
    /// The path (raw, normalized or segments).
    Path,
    /// Query names or values.
    Query,
    /// Header names or values.
    Header,
    /// Cookie names or values.
    Cookie,
    /// Body (JSON, form, multipart, raw).
    Body,
    /// The client address (`client.ip` rule target, CRS `REMOTE_ADDR`). Serialized as
    /// `"clientIp"`.
    #[serde(rename = "clientIp")]
    ClientIp,
}

/// OpenAPI violation class (FW-R13). Also the `class` metric label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ViolationClass {
    /// No operation matched.
    UndefinedEndpoint,
    /// Query parameter not declared.
    UndefinedParameter,
    /// Value does not have the declared type.
    TypeMismatch,
    /// Required parameter or body missing.
    RequiredMissing,
    /// Body fails its schema.
    BodySchema,
    /// Content type not declared for the operation.
    ContentType,
    /// Required security scheme credential absent.
    AuthMissing,
}

impl ViolationClass {
    /// Every class.
    pub const ALL: [ViolationClass; 7] = [
        ViolationClass::UndefinedEndpoint,
        ViolationClass::UndefinedParameter,
        ViolationClass::TypeMismatch,
        ViolationClass::RequiredMissing,
        ViolationClass::BodySchema,
        ViolationClass::ContentType,
        ViolationClass::AuthMissing,
    ];

    /// Parses the metric label / audit spelling.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }

    /// Metric label / audit spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            ViolationClass::UndefinedEndpoint => "undefinedEndpoint",
            ViolationClass::UndefinedParameter => "undefinedParameter",
            ViolationClass::TypeMismatch => "typeMismatch",
            ViolationClass::RequiredMissing => "requiredMissing",
            ViolationClass::BodySchema => "bodySchema",
            ViolationClass::ContentType => "contentType",
            ViolationClass::AuthMissing => "authMissing",
        }
    }
}

/// Kind of a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingKind {
    /// A signature rule (including rules with operator `detect`).
    Signature,
    /// A positive-model (OpenAPI) violation.
    Openapi,
    /// A body-level detector plugin.
    Detector,
    /// A request normalization problem scored outside strict normalization (§4.6), e.g.
    /// double encoding or invalid UTF-8 in the path; `rule` holds the engine code.
    Normalization,
}

/// One finding. Never carries field values or matched text (FW-R16).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// Kind.
    pub kind: FindingKind,
    /// Rule id (signature) or detector id (detector).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Rule family (signature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// Rule paranoia level (signature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paranoia: Option<u8>,
    /// Violation class (openapi).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<ViolationClass>,
    /// Failing schema keyword (openapi), e.g. `maxLength`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyword: Option<String>,
    /// Score contribution.
    pub score: u32,
    /// Counts toward the threshold (signature rules over `blockingParanoia` do not).
    pub counted: bool,
    /// Where.
    pub location: Location,
    /// Field path (JSON pointer or parameter name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Transform chain that produced the match.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transforms: Vec<String>,
    /// Exclusion that suppressed this finding (kept in the log).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excluded_by: Option<String>,
}

/// Findings of one request, in discovery order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Findings(Vec<Finding>);

impl Findings {
    /// No findings.
    pub fn new() -> Self {
        Findings(Vec::new())
    }

    /// Adds a finding.
    pub fn push(&mut self, finding: Finding) {
        self.0.push(finding);
    }

    /// Number of findings.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Findings in order.
    pub fn iter(&self) -> std::slice::Iter<'_, Finding> {
        self.0.iter()
    }

    /// Mutable access (exclusions set `excluded_by`).
    pub fn iter_mut(&mut self) -> std::slice::IterMut<'_, Finding> {
        self.0.iter_mut()
    }

    /// Anomaly score: sum of counted, not excluded findings (saturating).
    pub fn score(&self) -> u32 {
        self.0
            .iter()
            .filter(|f| f.counted && f.excluded_by.is_none())
            .fold(0_u32, |acc, f| acc.saturating_add(f.score))
    }

    /// Consumes into the underlying vector.
    pub fn into_vec(self) -> Vec<Finding> {
        self.0
    }
}

impl Extend<Finding> for Findings {
    fn extend<I: IntoIterator<Item = Finding>>(&mut self, iter: I) {
        self.0.extend(iter);
    }
}

/// A scanned field after transforms, passed to field-level detectors.
#[derive(Clone, Copy, Debug)]
pub struct FieldRef<'a> {
    /// Where the field is.
    pub location: Location,
    /// Field path (JSON pointer or parameter / header / cookie name).
    pub name: &'a str,
    /// Field bytes after the rule's transform chain.
    pub value: &'a [u8],
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(score: u32, counted: bool, excluded: bool) -> Finding {
        Finding {
            kind: FindingKind::Signature,
            rule: Some("942100".into()),
            family: Some("sqli".into()),
            paranoia: Some(1),
            class: None,
            keyword: None,
            score,
            counted,
            location: Location::Body,
            field: Some("/comment".into()),
            transforms: vec!["urlDecodeUni".into()],
            excluded_by: excluded.then(|| "exclusion/0".into()),
        }
    }

    #[test]
    fn score_counts_only_counted_unexcluded() {
        let mut f = Findings::new();
        f.push(sig(5, true, false));
        f.push(sig(4, false, false));
        f.push(sig(3, true, true));
        f.push(sig(u32::MAX, true, false));
        assert_eq!(f.score(), u32::MAX);
        let mut g = Findings::new();
        g.extend([sig(5, true, false), sig(2, true, false)]);
        assert_eq!(g.score(), 7);
    }

    #[test]
    fn audit_shape() {
        let json = serde_json::to_string(&sig(5, true, false)).unwrap();
        assert_eq!(
            json,
            r#"{"kind":"signature","rule":"942100","family":"sqli","paranoia":1,"score":5,"counted":true,"location":"body","field":"/comment","transforms":["urlDecodeUni"]}"#
        );
    }

    #[test]
    fn location_spellings() {
        for (l, s) in [
            (Location::Method, "\"method\""),
            (Location::Path, "\"path\""),
            (Location::Query, "\"query\""),
            (Location::Header, "\"header\""),
            (Location::Cookie, "\"cookie\""),
            (Location::Body, "\"body\""),
            (Location::ClientIp, "\"clientIp\""),
        ] {
            assert_eq!(serde_json::to_string(&l).unwrap(), s);
            assert_eq!(serde_json::from_str::<Location>(s).unwrap(), l);
        }
    }
}
