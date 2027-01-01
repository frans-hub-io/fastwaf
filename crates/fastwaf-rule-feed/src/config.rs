//! Client configuration (the chart writes it from `feed`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use ipnet::IpNet;
use serde::Deserialize;
use url::Url;

use crate::format::Version;

/// The configuration file.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FeedConfig {
    /// Namespace of the rule sets and of the state ConfigMap (the FastWAF namespace).
    pub namespace: String,
    /// ConfigMap with the state of the client; it must exist.
    #[serde(default = "default_state")]
    pub state_config_map: String,
    /// The controller's entitlement summary, mounted from its ConfigMap. Only IP reputation needs
    /// it.
    #[serde(default)]
    pub entitlements_file: Option<PathBuf>,
    /// Where the feed is.
    pub source: Source,
    /// PEM file with the public key the feed must be signed with.
    pub public_key_file: PathBuf,
    /// Hours a new rule counts before it blocks.
    #[serde(default = "default_staging")]
    pub staging_hours: u32,
    /// CVE rule packs.
    #[serde(default)]
    pub virtual_patches: VirtualPatches,
    /// IP reputation.
    #[serde(default)]
    pub ip_reputation: IpReputation,
}

fn default_state() -> String {
    "fastwaf-feed-state".into()
}

fn default_staging() -> u32 {
    24
}

fn yes() -> bool {
    true
}

/// Location of the feed: exactly one of `url` and `oci`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Source {
    /// HTTPS URL of the document; the signature is at the same URL with `.sig`.
    pub url: Option<String>,
    /// `registry/repository:tag` or `@sha256:…` of an artifact with the layers `feed.json` and
    /// `feed.json.sig`.
    pub oci: Option<String>,
    /// PEM bundle that replaces the public certification authorities.
    pub ca_file: Option<PathBuf>,
    /// Directory with `token`, or `username` and `password`.
    pub credentials_dir: Option<PathBuf>,
    /// Private networks the source may be in.
    #[serde(rename = "allowedCIDRs")]
    pub allowed_cidrs: Vec<String>,
}

/// What a rule set does after staging.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
pub enum Action {
    /// Rules block after the staging window.
    #[default]
    Block,
    /// Rules only log.
    Log,
}

impl Action {
    /// `spec.action`.
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Block => "Block",
            Action::Log => "Log",
        }
    }
}

/// CVE rule packs.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct VirtualPatches {
    /// Install the packs of the feed.
    pub enabled: bool,
    /// The controller installs the packs that are built into this version. One that is missing is
    /// left to it, so that its rules block from the start instead of counting first.
    pub builtin_first: bool,
    /// Settings by pack name; a pack without an entry is installed.
    pub packs: BTreeMap<String, PackSettings>,
}

impl Default for VirtualPatches {
    fn default() -> Self {
        VirtualPatches {
            enabled: true,
            builtin_first: false,
            packs: BTreeMap::new(),
        }
    }
}

/// Settings of one pack.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackSettings {
    /// Take this pack from the feed.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// What the rules do after the window.
    #[serde(default)]
    pub action: Action,
    /// Stay at this version (also to go back to it).
    #[serde(default)]
    pub version: Option<String>,
}

/// IP reputation.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct IpReputation {
    /// Install the list.
    pub enabled: bool,
    /// What the rules do after the window.
    pub action: Action,
    /// Stay at this version.
    pub version: Option<String>,
    /// Networks that are never listed: an entry that overlaps one is left out.
    pub except: Vec<IpNet>,
}

impl FeedConfig {
    /// Parses and checks a configuration.
    pub fn parse(text: &str) -> Result<Self, String> {
        let c: FeedConfig = serde_saphyr::from_str(text).map_err(|e| e.to_string())?;
        match (&c.source.url, &c.source.oci) {
            (Some(u), None) => {
                let u = Url::parse(u).map_err(|_| "source.url is not a URL")?;
                if u.scheme() != "https" || u.query().is_some() || u.fragment().is_some() {
                    return Err("source.url must be https without a query".into());
                }
            }
            (None, Some(_)) => {}
            _ => return Err("source needs url or oci, one of them".into()),
        }
        if c.staging_hours > 24 * 90 {
            return Err("stagingHours must be at most 2160".into());
        }
        let pins = c.virtual_patches.packs.values().map(|p| &p.version);
        for v in pins.chain([&c.ip_reputation.version]).flatten() {
            if Version::parse(v).is_none() {
                return Err(format!("version {v:?} is not numbers with dots"));
            }
        }
        if !c.virtual_patches.enabled && !c.ip_reputation.enabled {
            return Err("virtualPatches and ipReputation are both off".into());
        }
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_is_one_https_url_or_one_artifact() {
        let parse = |source: &str| {
            FeedConfig::parse(&format!(
                "namespace: fastwaf-system\npublicKeyFile: /k\nsource: {source}\n"
            ))
        };
        let c = parse("{oci: 'registry.example.com/feed:stable'}").unwrap();
        assert_eq!((c.staging_hours, c.virtual_patches.enabled), (24, true));
        for bad in [
            "{}",
            "{url: 'http://rules.example.com/feed.json'}",
            "{url: 'https://rules.example.com/feed.json?token=x'}",
            "{url: 'https://rules.example.com/feed.json', oci: 'r.example.com/f:1'}",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
