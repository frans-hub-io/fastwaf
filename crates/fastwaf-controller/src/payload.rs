//! Installation keys of encrypted payload capture (Enterprise `events.payloadCapture`,
//! contract §15.12.5) and the checks of a policy's `payloadCapture` against them.
//!
//! The keys are installation-level (controller configuration `payloadCapture`, rendered by the
//! chart from the same values as the data plane's): the recipient decides who can read request
//! content, so only the platform owner sets them. A key may be limited to namespaces; a policy
//! picks one of the keys allowed for its namespace with `keyId`, else the active key is used.
//! The controller validates the keys (uncompressed P-256 points, key ids, no duplicates, at
//! most [`MAX_KEYS`]) at start and refuses a policy whose `keyId` is unknown or not allowed for
//! its namespace. The data plane seals only for keys its own configuration holds.

use aws_lc_rs::agreement::{self, ECDH_P256, PrivateKey, UnparsedPublicKey};
use aws_lc_rs::digest;
use base64::Engine as _;
use fastwaf_core::Diagnostic;
use fastwaf_core::diag::codes;
use serde::{Deserialize, Serialize};

use crate::crd::PolicySettings;

/// Most installation keys.
pub const MAX_KEYS: usize = 8;

/// `payloadCapture` of the controller configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct PayloadCaptureSettings {
    /// Recipient public keys.
    pub keys: Vec<PayloadKeySettings>,
    /// The key id used when a policy names none; the first key when empty.
    pub active_key: String,
}

/// One installation key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PayloadKeySettings {
    /// Uncompressed P-256 public point (`04 || X || Y`, 65 bytes), base64 or base64url.
    pub public_key: String,
    /// Label shown in the console.
    #[serde(default)]
    pub label: String,
    /// Namespaces whose policies may use the key (empty = every namespace).
    #[serde(default)]
    pub namespaces: Vec<String>,
}

/// A validated installation key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayloadKey {
    /// Key id: the first 16 hex digits of SHA-256 over the point.
    pub kid: String,
    /// Namespaces allowed (empty = every namespace).
    pub namespaces: Vec<String>,
}

impl PayloadKey {
    fn allows(&self, namespace: &str) -> bool {
        self.namespaces.is_empty() || self.namespaces.iter().any(|n| n == namespace)
    }
}

/// The validated keys, the active one first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PayloadKeys {
    /// Keys, the active key first.
    pub keys: Vec<PayloadKey>,
}

/// The key id of an uncompressed P-256 point.
pub fn key_id(point: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, point);
    d.as_ref()[..8].iter().map(|b| format!("{b:02x}")).collect()
}

fn decode(s: &str) -> Option<Vec<u8>> {
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let t = t.trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(t)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t))
        .ok()
}

fn on_curve(point: &[u8]) -> bool {
    PrivateKey::generate(&ECDH_P256)
        .ok()
        .and_then(|sk| {
            agreement::agree(&sk, UnparsedPublicKey::new(&ECDH_P256, point), (), |_| {
                Ok(())
            })
            .ok()
        })
        .is_some()
}

impl PayloadCaptureSettings {
    /// Validates the keys; returns them with the active key first.
    pub fn validate(&self) -> Result<PayloadKeys, String> {
        if self.keys.len() > MAX_KEYS {
            return Err(format!("at most {MAX_KEYS} keys"));
        }
        let mut keys: Vec<PayloadKey> = Vec::new();
        for (i, k) in self.keys.iter().enumerate() {
            let point = decode(&k.public_key)
                .filter(|p| p.len() == 65 && p[0] == 4)
                .ok_or_else(|| format!("keys[{i}]: not an uncompressed P-256 point"))?;
            if !on_curve(&point) {
                return Err(format!("keys[{i}]: not a point on P-256"));
            }
            let kid = key_id(&point);
            if keys.iter().any(|x| x.kid == kid) {
                return Err(format!("keys[{i}]: duplicate key {kid}"));
            }
            keys.push(PayloadKey {
                kid,
                namespaces: k.namespaces.clone(),
            });
        }
        if !self.active_key.is_empty() {
            let at = keys
                .iter()
                .position(|k| k.kid == self.active_key)
                .ok_or_else(|| format!("activeKey {} is not a listed key", self.active_key))?;
            let active = keys.remove(at);
            keys.insert(0, active);
        }
        Ok(PayloadKeys { keys })
    }
}

fn invalid(message: String) -> Diagnostic {
    Diagnostic::error(codes::POLICY_INVALID, message)
        .with_source("policy")
        .with_pointer("/payloadCapture/keyId".to_owned())
}

impl PayloadKeys {
    /// Checks a policy's merged settings: a named `keyId` must be allowed for the
    /// namespace, and with capture on it must be an installation key; with none named the
    /// active key must be allowed. Without any installation key the policy is accepted with a warning
    /// (nothing is captured until keys are configured). Returns the warnings.
    pub fn check(
        &self,
        settings: &PolicySettings,
        namespace: &str,
    ) -> Result<Vec<Diagnostic>, Vec<Diagnostic>> {
        let Some(pc) = &settings.payload_capture else {
            return Ok(Vec::new());
        };
        let on = pc.enabled == Some(true);
        // A key alone also counts: another policy above or below may turn the capture on.
        if !on && (pc.key_id.is_none() || self.keys.is_empty()) {
            return Ok(Vec::new());
        }
        if self.keys.is_empty() {
            return Ok(vec![
                Diagnostic::warning(
                    codes::POLICY_INVALID,
                    "payloadCapture is enabled but the installation has no payload capture keys (controller payloadCapture.keys): nothing is captured",
                )
                .with_source("policy"),
            ]);
        }
        match &pc.key_id {
            Some(kid) => match self.keys.iter().find(|k| &k.kid == kid) {
                None if !on => Ok(Vec::new()),
                None => Err(vec![invalid(format!(
                    "payloadCapture.keyId {kid} is not an installation key"
                ))]),
                Some(k) if !k.allows(namespace) => Err(vec![invalid(format!(
                    "payloadCapture.keyId {kid} is not allowed for namespace {namespace}"
                ))]),
                Some(_) => Ok(Vec::new()),
            },
            None => {
                if self.keys[0].allows(namespace) {
                    Ok(Vec::new())
                } else {
                    Err(vec![invalid(format!(
                        "payloadCapture names no keyId and the active key {} is not allowed for namespace {namespace}; set keyId to a key allowed here",
                        self.keys[0].kid
                    ))])
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::PayloadCaptureSpec;

    fn fresh_key() -> String {
        let sk = PrivateKey::generate(&ECDH_P256).unwrap();
        let pk = sk.compute_public_key().unwrap();
        base64::engine::general_purpose::STANDARD.encode(pk.as_ref())
    }

    fn settings(keys: &[(&str, &[&str])], active: &str) -> PayloadCaptureSettings {
        PayloadCaptureSettings {
            keys: keys
                .iter()
                .map(|(k, ns)| PayloadKeySettings {
                    public_key: (*k).to_owned(),
                    label: String::new(),
                    namespaces: ns.iter().map(|s| (*s).to_owned()).collect(),
                })
                .collect(),
            active_key: active.to_owned(),
        }
    }

    fn policy(enabled: bool, key: Option<&str>) -> PolicySettings {
        PolicySettings {
            payload_capture: Some(PayloadCaptureSpec {
                enabled: Some(enabled),
                key_id: key.map(str::to_owned),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn keys_are_validated_and_the_active_key_comes_first() {
        let (pk_r, pk_e) = (fresh_key(), fresh_key());
        let (pk_r_, pk_e_) = (pk_r.as_str(), pk_e.as_str());
        let k = settings(&[(pk_r_, &[]), (pk_e_, &["shop"])], "")
            .validate()
            .unwrap();
        assert_eq!(k.keys.len(), 2);
        let second = k.keys[1].kid.clone();
        let k = settings(&[(pk_r_, &[]), (pk_e_, &["shop"])], &second)
            .validate()
            .unwrap();
        assert_eq!(k.keys[0].kid, second);
        assert_eq!(k.keys[0].kid.len(), 16);
        assert!(
            settings(&[(pk_r_, &[]), (pk_r_, &[])], "")
                .validate()
                .is_err()
        );
        assert!(settings(&[("AAAA", &[])], "").validate().is_err());
        let mut off = decode(pk_r_).unwrap();
        off[64] ^= 1;
        let off = base64::engine::general_purpose::STANDARD.encode(off);
        assert!(
            settings(&[(&off, &[])], "")
                .validate()
                .unwrap_err()
                .contains("not a point on P-256")
        );
        assert!(
            settings(&[(pk_r_, &[])], "0011223344556677")
                .validate()
                .is_err()
        );
    }

    #[test]
    fn the_chart_rendering_loads_and_is_checked() {
        let k = fresh_key();
        let text = format!(
            r#"{{"payloadCapture": {{"activeKey": "", "keys": [{{"label": "security-team", "namespaces": ["shop"], "publicKey": "{k}"}}]}}}}"#
        );
        let cfg: crate::config::ControllerConfig = serde_json::from_str(&text).unwrap();
        cfg.check().unwrap();
        assert_eq!(cfg.payload_capture.validate().unwrap().keys.len(), 1);
        let bad = text.replace(&k, "AAAA");
        let cfg: crate::config::ControllerConfig = serde_json::from_str(&bad).unwrap();
        assert!(cfg.check().is_err());
    }

    #[test]
    fn policies_must_name_a_key_allowed_for_their_namespace() {
        let (pk_r, pk_e) = (fresh_key(), fresh_key());
        let (pk_r_, pk_e_) = (pk_r.as_str(), pk_e.as_str());
        let keys = settings(&[(pk_r_, &["infra"]), (pk_e_, &["shop"])], "")
            .validate()
            .unwrap();
        let shop_key = keys.keys[1].kid.clone();
        assert!(
            keys.check(&policy(false, Some("ffffffffffffffff")), "shop")
                .is_ok()
        );
        assert!(
            keys.check(&policy(true, Some(&shop_key)), "shop")
                .unwrap()
                .is_empty()
        );
        assert!(keys.check(&policy(true, Some(&shop_key)), "cms").is_err());
        assert!(
            keys.check(&policy(false, Some(&shop_key)), "cms").is_err(),
            "another policy may turn the capture on"
        );
        assert!(
            keys.check(&policy(true, Some("ffffffffffffffff")), "shop")
                .is_err()
        );
        assert!(
            keys.check(&policy(true, None), "shop").is_err(),
            "active key is infra-only"
        );
        assert!(keys.check(&policy(true, None), "infra").unwrap().is_empty());
        let none = PayloadKeys::default();
        assert_eq!(none.check(&policy(true, None), "shop").unwrap().len(), 1);
    }
}
