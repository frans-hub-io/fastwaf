//! Who sends a request, as its token says.

use serde_json::{Map, Value};

use crate::decode::PluginContext;
use crate::error::CompileError;
use crate::ids::HeaderList;
use crate::plugin::Feature;

/// The caller of a request.
#[derive(Clone, Debug, PartialEq)]
pub enum Caller {
    /// The request has no token.
    Missing,
    /// The request has a token that is not valid now or not for this policy.
    Invalid,
    /// The claims of a token whose signature, validity, issuer and audience were verified.
    Verified(Map<String, Value>),
}

impl Caller {
    /// A claim of a verified token: its name, or a JSON pointer when it begins with `/`.
    pub fn claim(&self, name: &str) -> Option<&Value> {
        let Caller::Verified(claims) = self else {
            return None;
        };
        let Some(pointer) = name.strip_prefix('/') else {
            return claims.get(name);
        };
        let unescape = |s: &str| s.replace("~1", "/").replace("~0", "~");
        let mut parts = pointer.split('/').map(unescape);
        let mut at = claims.get(&parts.next()?)?;
        for part in parts {
            at = at.as_object()?.get(&part)?;
        }
        Some(at)
    }

    /// The texts of a claim: a string, an integer or a boolean, or each of a list of them.
    pub fn texts(&self, name: &str) -> Vec<String> {
        let one = |v: &Value| match v {
            Value::String(s) if !s.is_empty() => Some(s.clone()),
            Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        };
        match self.claim(name) {
            Some(Value::Array(all)) => all.iter().filter_map(one).collect(),
            Some(v) => one(v).into_iter().collect(),
            None => Vec::new(),
        }
    }
}

/// Reads the caller from the token of a request.
pub trait CallerVerifier: Send + Sync + 'static {
    /// Plugin id.
    fn id(&self) -> &'static str;
    /// Enterprise feature, `None` for Community.
    fn feature(&self) -> Option<Feature>;
    /// Compiles the plugin's object.
    fn compile(
        &self,
        cx: &PluginContext<'_>,
    ) -> Result<Box<dyn CompiledCallerVerifier>, CompileError>;
}

/// A compiled verifier.
pub trait CompiledCallerVerifier: Send + Sync {
    /// The caller. Must not block.
    fn verify(&self, headers: &HeaderList) -> Caller;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_are_found_by_name_and_by_pointer() {
        let Value::Object(claims) = serde_json::json!({
            "sub": "u1", "tenant": 7, "https://example.com/team": "a",
            "realm_access": {"roles": ["admin", 3, null, 1.5]}
        }) else {
            unreachable!()
        };
        let c = Caller::Verified(claims);
        assert_eq!(c.texts("sub"), ["u1"]);
        assert_eq!(c.texts("tenant"), ["7"]);
        assert_eq!(c.texts("https://example.com/team"), ["a"]);
        assert_eq!(c.texts("/https:~1~1example.com~1team"), ["a"]);
        assert_eq!(c.texts("/realm_access/roles"), ["admin", "3"]);
        assert!(c.texts("/sub/x").is_empty() && c.texts("realm_access").is_empty());
        assert!(Caller::Invalid.texts("sub").is_empty());
    }
}
