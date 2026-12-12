//! IR types that the core API needs (contract §2.3, §4.2).
//!
//! The dependency direction (`core` ← `ir`) forbids `fastwaf-core` from depending on `fastwaf-ir`,
//! yet the plugin traits and audit event name a few IR types. They are defined here and
//! re-exported unchanged by `fastwaf-ir`, so there is one definition.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Policy mode (FW-R13). Serialized as in the CRD and the audit event: `monitor`,
/// `enforce-known`, `strict`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Inline, never blocks; would-be blocks are logged.
    Monitor,
    /// Blocks violations on known routes; unknown routes get signatures only.
    EnforceKnown,
    /// Unknown routes and parameters are violations too.
    Strict,
}

impl Mode {
    /// The CRD / audit spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Monitor => "monitor",
            Mode::EnforceKnown => "enforce-known",
            Mode::Strict => "strict",
        }
    }
}

/// Content type of a policy-defined block response body (`blockResponse.contentType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BlockContentType {
    /// `application/json`.
    Json,
    /// `text/html; charset=utf-8`.
    Html,
    /// `text/plain; charset=utf-8`.
    Text,
}

impl BlockContentType {
    /// The `content-type` header value sent with the body.
    pub fn header_value(self) -> &'static str {
        match self {
            BlockContentType::Json => "application/json",
            BlockContentType::Html => "text/html; charset=utf-8",
            BlockContentType::Text => "text/plain; charset=utf-8",
        }
    }
}

/// Key of a Community rate limit (`rateLimits[].key`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RateLimitKey {
    /// Per client IP.
    #[serde(rename = "clientIP")]
    ClientIp,
    /// Per route.
    #[serde(rename = "route")]
    Route,
    /// Per client IP and route.
    #[serde(rename = "clientIPAndRoute")]
    ClientIpAndRoute,
}

/// One rate limit of an effective policy (`PolicyIr.rate_limits`, contract §6.3).
///
/// Durations are integer milliseconds in the IR.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitIr {
    /// Unique name within the policy.
    pub name: String,
    /// What the limit is counted per.
    pub key: RateLimitKey,
    /// Requests allowed per period.
    pub requests: u32,
    /// Period in milliseconds.
    pub period_ms: u64,
    /// Burst size.
    pub burst: u32,
}

/// A media range: `type/subtype`, either part may be `*` (`*/*`, `type/*`). Parameters are
/// dropped; both parts are lowercase. Serialized as the `type/subtype` string.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct MediaRange {
    main: String,
    sub: String,
}

/// A string that is not a media range.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid media range")]
pub struct MediaRangeError;

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

impl MediaRange {
    /// Parses `type/subtype[; parameters]`, case-insensitively. Parameters are ignored.
    pub fn parse(s: &str) -> Result<Self, MediaRangeError> {
        let essence = s.split(';').next().unwrap_or("").trim();
        let (main, sub) = essence.split_once('/').ok_or(MediaRangeError)?;
        let valid = |p: &str| !p.is_empty() && p.len() <= 127 && p.bytes().all(is_tchar);
        if !valid(main) || !valid(sub) {
            return Err(MediaRangeError);
        }
        if (main.contains('*') && main != "*")
            || (sub.contains('*') && sub != "*" && !is_suffix_wildcard(sub))
        {
            return Err(MediaRangeError);
        }
        if main == "*" && sub != "*" {
            return Err(MediaRangeError);
        }
        Ok(MediaRange {
            main: main.to_ascii_lowercase(),
            sub: sub.to_ascii_lowercase(),
        })
    }

    /// The type part.
    pub fn main_type(&self) -> &str {
        &self.main
    }

    /// The subtype part.
    pub fn subtype(&self) -> &str {
        &self.sub
    }

    /// True when this range contains the concrete media type `other`.
    ///
    /// `*/*` matches everything, `type/*` every subtype of `type`, `type/*+suffix` every
    /// subtype of `type` ending in `+suffix`; otherwise both parts must be equal.
    pub fn matches(&self, other: &MediaRange) -> bool {
        if self.main == "*" {
            return true;
        }
        if self.main != other.main {
            return false;
        }
        if self.sub == "*" {
            return true;
        }
        if let Some(suffix) = self.sub.strip_prefix('*') {
            return other.sub.len() > suffix.len() && other.sub.ends_with(suffix);
        }
        self.sub == other.sub
    }
}

fn is_suffix_wildcard(sub: &str) -> bool {
    sub.strip_prefix("*+")
        .is_some_and(|rest| !rest.is_empty() && !rest.contains('*'))
}

impl fmt::Display for MediaRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.main, self.sub)
    }
}

impl FromStr for MediaRange {
    type Err = MediaRangeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        MediaRange::parse(s)
    }
}

impl TryFrom<String> for MediaRange {
    type Error = MediaRangeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        MediaRange::parse(&value)
    }
}

impl From<MediaRange> for String {
    fn from(value: MediaRange) -> Self {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_range_parse_and_match() {
        let json = MediaRange::parse("Application/JSON; charset=utf-8").unwrap();
        assert_eq!(json.to_string(), "application/json");
        assert!(MediaRange::parse("*/*").unwrap().matches(&json));
        assert!(MediaRange::parse("application/*").unwrap().matches(&json));
        let problem = MediaRange::parse("application/problem+json").unwrap();
        assert!(
            MediaRange::parse("application/*+json")
                .unwrap()
                .matches(&problem)
        );
        assert!(
            !MediaRange::parse("application/*+json")
                .unwrap()
                .matches(&json)
        );
        assert!(!MediaRange::parse("text/*").unwrap().matches(&json));
        for bad in ["", "json", "*/json", "a/b/c", "app*/json", "a b/c", "text/"] {
            assert!(MediaRange::parse(bad).is_err(), "{bad}");
        }
        let s = serde_json::to_string(&json).unwrap();
        assert_eq!(s, "\"application/json\"");
        assert_eq!(serde_json::from_str::<MediaRange>(&s).unwrap(), json);
    }

    #[test]
    fn enum_spellings() {
        assert_eq!(
            serde_json::to_string(&Mode::EnforceKnown).unwrap(),
            "\"enforce-known\""
        );
        assert_eq!(
            serde_json::to_string(&RateLimitKey::ClientIpAndRoute).unwrap(),
            "\"clientIPAndRoute\""
        );
        assert_eq!(
            serde_json::to_string(&BlockContentType::Html).unwrap(),
            "\"html\""
        );
    }
}
