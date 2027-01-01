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
    /// A response header or the status. Serialized as `"responseHeader"`.
    #[serde(rename = "responseHeader")]
    ResponseHeader,
    /// The response body. Serialized as `"responseBody"`.
    #[serde(rename = "responseBody")]
    ResponseBody,
    /// A message of an upgraded connection.
    Message,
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
    /// Failing schema keyword (openapi), e.g. `maxLength`, or what is special about the finding,
    /// e.g. `undeclaredFile`.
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
    /// Rule severity (`critical`, `error`, `warning`, `notice`; signature rules).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// The rule's paranoia level is above the policy's blocking paranoia (logged, not
    /// counted); omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub above_blocking_paranoia: bool,
    /// Match metadata (contract §15.12.3): the rule's side of the match, never request bytes.
    #[serde(rename = "match", default, skip_serializing_if = "Option::is_none")]
    pub match_meta: Option<Box<MatchMeta>>,
}

impl Finding {
    /// A finding with the given kind, location and score, and nothing else set.
    pub fn new(kind: FindingKind, location: Location, score: u32) -> Self {
        Finding {
            kind,
            rule: None,
            family: None,
            paranoia: None,
            class: None,
            keyword: None,
            score,
            counted: true,
            location,
            field: None,
            transforms: Vec::new(),
            excluded_by: None,
            severity: None,
            above_blocking_paranoia: false,
            match_meta: None,
        }
    }
}

/// Native rule operator in match metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MatchOperator {
    /// `rx` (and `engine: backtrack` rules).
    Rx,
    /// `pm` phrase list.
    Pm,
    /// `contains`.
    Contains,
    /// `beginsWith`.
    BeginsWith,
    /// `endsWith`.
    EndsWith,
    /// `eq`.
    Eq,
    /// `detect` (libinjection or a detector plugin).
    Detect,
    /// `ipMatch`.
    IpMatch,
    /// `lengthGt`.
    LengthGt,
    /// `allOf`.
    AllOf,
    /// OpenAPI schema constraint.
    Schema,
}

/// XSS detector context of a `detect: xss` match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XssMeta {
    /// Start context: `data`, `unquoted`, `single_quote`, `double_quote`, `back_quote`.
    pub context: String,
    /// Trigger: `tag`, `attribute`, `attribute_value`, `url`, `style`, `comment`, `doctype`.
    pub trigger: String,
    /// The blacklist entry from the detector's own list (≤ 32 bytes).
    pub entry: String,
}

/// OpenAPI constraint of a schema finding: the spec's side and the observed shape only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaMeta {
    /// Spec keyword (`maxLength`, `type`, `additionalProperties`, ...).
    pub keyword: String,
    /// The spec's expected value (≤ 64 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    /// The observed shape (`string of 1482 characters`, `integer`), never content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<String>,
    /// Schema pointer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
    /// Spec source and version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Match metadata of one finding (contract §15.12.3). Rule-set and policy data, positions
/// and lengths; never the request bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MatchMeta {
    /// Native target that matched (`query.values`, `headers.values:user-agent`).
    pub variable: String,
    /// Rule operator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<MatchOperator>,
    /// `pm`/`contains`: the entry of the rule's own list that matched (≤ 64 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phrase: Option<String>,
    /// `rx`: index of the top-level alternative of the pattern that matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_alternative: Option<u16>,
    /// `detect: sqli`: the libinjection fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// `detect: xss`: start context, trigger and blacklist entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xss: Option<XssMeta>,
    /// OpenAPI constraint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<SchemaMeta>,
    /// Byte offset of the match in the inspected (transformed) value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// Byte length of the match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u32>,
    /// Length of the inspected value after transforms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_length: Option<u32>,
    /// Bit `i` set when `transforms[i]` of the finding changed the value.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub transforms_changed: u32,
    /// The inspected value differed from the raw value (some transform changed it).
    #[serde(skip)]
    pub from_transformed: bool,
    /// Plaintext snippet around the match for encrypted payload capture; never serialized,
    /// redacted in `Debug`, zeroed on drop. The data plane takes it out (and seals or drops
    /// it) before the event leaves the request.
    #[serde(skip)]
    pub snippet: Option<Box<Snippet>>,
}

/// Plaintext bytes around a match, for encrypted payload capture only (contract §15.12.5).
#[derive(Clone, Default)]
pub struct Snippet {
    /// Snippet bytes (≤ 256).
    pub bytes: Vec<u8>,
    /// Match start within the snippet.
    pub match_start: u16,
    /// Match length within the snippet.
    pub match_len: u16,
    /// Snippet offset in the value.
    pub offset: u32,
    /// Bytes before the snippet were cut.
    pub cut_before: bool,
    /// Bytes after the snippet were cut.
    pub cut_after: bool,
    /// Cut from the transformed value.
    pub transformed: bool,
}

impl Snippet {
    /// Cuts at most `max` bytes of `value` around `offset..offset + len`, the match centred.
    pub fn cut(value: &[u8], offset: usize, len: usize, max: usize, transformed: bool) -> Self {
        let max = max.max(1);
        let start = offset.min(value.len());
        let len = len.min(value.len() - start).min(max);
        let room = max - len;
        let after = (room - (room / 2).min(start)).min(value.len() - start - len);
        let before = (room - after).min(start);
        let from = start - before;
        let to = start + len + after;
        Snippet {
            bytes: value[from..to].to_vec(),
            match_start: u16::try_from(before).unwrap_or(u16::MAX),
            match_len: u16::try_from(len).unwrap_or(u16::MAX),
            offset: u32::try_from(from).unwrap_or(u32::MAX),
            cut_before: from > 0,
            cut_after: to < value.len(),
            transformed,
        }
    }
}

impl std::fmt::Debug for Snippet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Snippet({} bytes, redacted)", self.bytes.len())
    }
}

impl PartialEq for Snippet {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
            && self.match_start == other.match_start
            && self.match_len == other.match_len
            && self.offset == other.offset
    }
}

impl Eq for Snippet {}

impl Drop for Snippet {
    fn drop(&mut self) {
        for b in self.bytes.iter_mut() {
            *std::hint::black_box(b) = 0;
        }
    }
}

fn is_zero(v: &u32) -> bool {
    *v == 0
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
            severity: None,
            above_blocking_paranoia: false,
            match_meta: None,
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
