//! `fastwaf feed sync`: one check of the feed.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, anyhow, bail};
use chrono::{DateTime, Duration, Utc};
use fastwaf_controller::config::RemoteSourceSettings;
use fastwaf_controller::ruleset;
use fastwaf_fetch::auth::Credentials;
use fastwaf_fetch::net::NetPolicy;
use fastwaf_fetch::pull;
use fastwaf_fetch::signature::PublicKey;
use kube::api::{Api, DynamicObject, ListParams, PostParams};
use kube::core::{ApiResource, GroupVersionKind};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::config::{Action, FeedConfig, Source};
use crate::format::{
    self, FEED_FILE, Feed, IP_RULE_SET, MAX_FEED_BYTES, SIGNATURE_FILE, Version, ip_list,
    rule_set_spec,
};
use crate::stage::{self, FirstSeen, Staged};

/// Label that marks who writes an object.
pub const MANAGED_BY: &str = ruleset::LABEL_MANAGED_BY;
/// Value of [`MANAGED_BY`] on the objects of this client.
pub const OWNER: &str = ruleset::FEED;
/// The controller's value: its built-in packs are taken over.
const CONTROLLER: &str = ruleset::MANAGED_BY;
/// Label that applies a pack to every policy.
pub const DEFAULT_PACK: &str = ruleset::LABEL_DEFAULT_PACK;
/// Annotation with the sequence of the feed an object came from.
pub const SEQUENCE: &str = ruleset::ANNOTATION_FEED_SEQUENCE;
/// Key of the state ConfigMap.
pub const STATE_KEY: &str = "state.json";
const MAX_SIGNATURE_BYTES: u64 = 4096;
/// `User-Agent` of the downloads: the same in every installation.
const USER_AGENT: &str = "fastwaf";
/// How often a check is repeated when another writer changed an object in between.
const ATTEMPTS: usize = 3;

/// Feature that IP reputation needs.
pub const IP_FEATURE: &str = "feeds.ipReputation";

/// A downloaded feed: the document and its signature, or why there is none.
pub type Download = Result<(Vec<u8>, Vec<u8>), String>;

/// What the client remembers between two runs; the console shows it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct State {
    /// Sequence of the newest accepted feed; an older feed is refused.
    pub sequence: u64,
    /// Digest of that feed.
    pub feed: String,
    /// When that feed expires.
    pub expires_at: Option<DateTime<Utc>>,
    /// Key it was signed with.
    pub signed_by: String,
    /// Last run.
    pub checked_at: Option<DateTime<Utc>>,
    /// Last run without problems.
    pub succeeded_at: Option<DateTime<Utc>>,
    /// Problems of the last run.
    pub problems: Vec<String>,
    /// What the last run left alone on purpose.
    pub notes: Vec<String>,
    /// Installed rule sets by name.
    pub rule_sets: BTreeMap<String, Installed>,
    /// An object changed while this run wrote it; the next run sees the change.
    #[serde(skip)]
    pub conflict: bool,
}

/// One installed rule set.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Installed {
    /// Version.
    pub version: String,
    /// Digest of that version in the feed.
    pub digest: String,
    /// True when the configuration holds it at this version.
    pub pinned: bool,
    /// Stage of the object.
    pub stage: String,
    /// Rules (networks for IP reputation) that still count.
    pub counting: usize,
    /// When the next of them may block.
    pub next_at: Option<DateTime<Utc>>,
    /// First installation of each rule.
    pub seen: FirstSeen,
    /// Digests of the rules that count only until their window ends. A state saved by an older
    /// version has none; then the next usable feed fills it in.
    pub waiting: BTreeSet<String>,
}

/// The objects the client reads and writes.
#[async_trait::async_trait]
pub trait Cluster: Send + Sync {
    /// The rule sets of the namespace by name.
    async fn rule_sets(&self) -> anyhow::Result<BTreeMap<String, Value>>;
    /// Creates or replaces a rule set (`metadata.resourceVersion` decides).
    async fn write(&self, object: Value) -> anyhow::Result<()>;
    /// The saved state.
    async fn state(&self) -> anyhow::Result<State>;
    /// Saves the state.
    async fn save(&self, state: &State) -> anyhow::Result<()>;
}

/// The Kubernetes API.
pub struct Kube {
    rule_sets: Api<DynamicObject>,
    config_maps: Api<k8s_openapi::api::core::v1::ConfigMap>,
    state: String,
}

impl Kube {
    /// From the service account of the pod.
    pub async fn connect(cfg: &FeedConfig) -> anyhow::Result<Self> {
        let client = kube::Client::try_default()
            .await
            .context("Kubernetes API")?;
        let kind = ApiResource::from_gvk(&GroupVersionKind::gvk(
            "fastwaf.franshub.io",
            "v1beta1",
            "FastWafRuleSet",
        ));
        Ok(Kube {
            rule_sets: Api::namespaced_with(client.clone(), &cfg.namespace, &kind),
            config_maps: Api::namespaced(client, &cfg.namespace),
            state: cfg.state_config_map.clone(),
        })
    }
}

#[async_trait::async_trait]
impl Cluster for Kube {
    async fn rule_sets(&self) -> anyhow::Result<BTreeMap<String, Value>> {
        let list = self
            .rule_sets
            .list(&ListParams::default())
            .await
            .context("listing the rule sets")?;
        list.items
            .into_iter()
            .map(|o| {
                Ok((
                    o.metadata.name.clone().unwrap_or_default(),
                    serde_json::to_value(o)?,
                ))
            })
            .collect()
    }

    async fn write(&self, object: Value) -> anyhow::Result<()> {
        let o: DynamicObject = serde_json::from_value(object)?;
        let name = o.metadata.name.clone().unwrap_or_default();
        let pp = PostParams {
            field_manager: Some(OWNER.to_owned()),
            ..PostParams::default()
        };
        if o.metadata.resource_version.is_some() {
            self.rule_sets.replace(&name, &pp, &o).await?;
        } else {
            self.rule_sets.create(&pp, &o).await?;
        }
        Ok(())
    }

    async fn state(&self) -> anyhow::Result<State> {
        let cm = self
            .config_maps
            .get(&self.state)
            .await
            .with_context(|| format!("ConfigMap {}", self.state))?;
        match cm.data.as_ref().and_then(|d| d.get(STATE_KEY)) {
            None => Ok(State::default()),
            Some(s) => serde_json::from_str(s)
                .with_context(|| format!("ConfigMap {} does not hold a valid state", self.state)),
        }
    }

    async fn save(&self, state: &State) -> anyhow::Result<()> {
        let mut cm = self.config_maps.get(&self.state).await?;
        cm.data
            .get_or_insert_default()
            .insert(STATE_KEY.to_owned(), serde_json::to_string(state)?);
        let pp = PostParams {
            field_manager: Some(OWNER.to_owned()),
            ..PostParams::default()
        };
        self.config_maps.replace(&self.state, &pp, &cm).await?;
        Ok(())
    }
}

fn credentials(source: &Source) -> anyhow::Result<Option<Credentials>> {
    let Some(dir) = &source.credentials_dir else {
        return Ok(None);
    };
    let read = |k: &str| {
        std::fs::read_to_string(dir.join(k))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    match (read("token"), read("username"), read("password")) {
        (Some(t), _, _) => Ok(Some(Credentials::Bearer(t))),
        (None, Some(username), Some(password)) => {
            Ok(Some(Credentials::Basic { username, password }))
        }
        _ => bail!("the credentials need the key token, or username and password"),
    }
}

/// Downloads the document and its signature.
pub async fn download(source: &Source) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let net = NetPolicy::new(&RemoteSourceSettings {
        allowed_cidrs: source.allowed_cidrs.clone(),
        ..RemoteSourceSettings::default()
    })
    .map_err(|e| anyhow!(e))?
    .user_agent(USER_AGENT)
    .explain_errors();
    let ca = source
        .ca_file
        .as_ref()
        .map(|p| std::fs::read(p).with_context(|| format!("reading {}", p.display())))
        .transpose()?;
    let creds = credentials(source)?;
    if let Some(reference) = &source.oci {
        let titles = [
            (FEED_FILE, MAX_FEED_BYTES),
            (SIGNATURE_FILE, MAX_SIGNATURE_BYTES),
        ];
        let (_, files) = pull::oci(&net, reference, creds, ca.as_deref(), &titles).await?;
        let mut files = files.into_iter();
        return match (files.next(), files.next()) {
            (Some(f), Some(s)) => Ok((f, s)),
            _ => bail!("the artifact is incomplete"),
        };
    }
    let url = Url::parse(source.url.as_deref().unwrap_or_default())?;
    let mut sig = url.clone();
    sig.set_path(&format!("{}.sig", url.path()));
    let client = net.client(ca.as_deref())?;
    let c = creds.as_ref();
    Ok((
        pull::https(&client, &net, &url, c, MAX_FEED_BYTES).await?,
        pull::https(&client, &net, &sig, c, MAX_SIGNATURE_BYTES).await?,
    ))
}

/// The features of the entitlement summary; no summary has none.
fn features(cfg: &FeedConfig) -> Vec<String> {
    cfg.entitlements_file
        .as_ref()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| serde_json::from_value(v.get("features")?.clone()).ok())
        .unwrap_or_default()
}

/// Which version to install: the pinned one, else the newest. `None` keeps what is installed.
fn choose<'a, T>(
    versions: &'a [T],
    version: impl Fn(&T) -> &Version,
    digest: impl Fn(&T) -> String,
    pin: Option<&str>,
    installed: Option<&str>,
    installed_digest: Option<&str>,
) -> Result<Option<&'a T>, String> {
    let current = installed.and_then(Version::parse);
    let pick = match pin.and_then(Version::parse) {
        Some(p) => match versions.iter().find(|v| version(v).same(&p)) {
            Some(v) => v,
            None if current.as_ref().is_some_and(|c| c.same(&p)) => return Ok(None),
            None => return Err(format!("the feed does not hold the pinned version {p}")),
        },
        None => match versions.first() {
            Some(v) if current.as_ref().is_some_and(|c| c.newer_than(version(v))) => {
                return Err(format!(
                    "the feed holds {} at most, older than the installed version; pin a version to go back",
                    version(v)
                ));
            }
            Some(v) => v,
            None => return Ok(None),
        },
    };
    if current.is_some_and(|c| c.same(version(pick)))
        && installed_digest.is_some_and(|d| !d.is_empty() && d != digest(pick))
    {
        return Err(format!(
            "version {} has other content than the installed one",
            version(pick)
        ));
    }
    Ok(Some(pick))
}

fn label<'a>(object: Option<&'a Value>, key: &str) -> Option<&'a str> {
    object?["metadata"]["labels"][key].as_str()
}

/// True when another writer was faster.
fn is_conflict(e: &anyhow::Error) -> bool {
    matches!(e.downcast_ref::<kube::Error>(), Some(kube::Error::Api(s)) if s.code == 409)
}

/// The object to write: `spec` on top of what is there.
fn object(
    cfg: &FeedConfig,
    name: &str,
    current: Option<&Value>,
    sequence: u64,
    spec: Value,
) -> Value {
    let mut o = current.cloned().unwrap_or_else(|| {
        json!({
            "apiVersion": "fastwaf.franshub.io/v1beta1",
            "kind": "FastWafRuleSet",
            "metadata": {
                "name": name,
                "namespace": cfg.namespace,
                "labels": {DEFAULT_PACK: "true"},
            },
        })
    });
    o["metadata"]["labels"][MANAGED_BY] = json!(OWNER);
    o["metadata"]["annotations"][SEQUENCE] = json!(sequence.to_string());
    if let Some(m) = o.as_object_mut() {
        m.remove("status");
    }
    o["spec"] = spec;
    o
}

struct Run<'a> {
    cfg: &'a FeedConfig,
    cluster: &'a dyn Cluster,
    objects: BTreeMap<String, Value>,
    state: State,
    problems: Vec<String>,
    notes: Vec<String>,
}

struct Target<'a> {
    name: &'a str,
    version: String,
    digest: String,
    pinned: bool,
    action: Action,
    product: &'a str,
    staged: Staged,
    seen: FirstSeen,
}

impl Run<'_> {
    /// The object under `name`; `None` when somebody else owns it.
    fn owned(&mut self, name: &str) -> Option<Option<Value>> {
        let o = self.objects.get(name);
        match (o, label(o, MANAGED_BY)) {
            (None, _) | (_, Some(OWNER | CONTROLLER)) => Some(o.cloned()),
            _ => {
                self.notes.push(format!(
                    "{name}: a rule set of your own has this name; it is left alone"
                ));
                self.state.rule_sets.remove(name);
                None
            }
        }
    }

    async fn write(&mut self, t: Target<'_>) -> Result<(), String> {
        let spec = rule_set_spec(&t.version, t.product, t.action.as_str(), &t.staged.rules);
        let current = self.objects.get(t.name);
        let next = object(self.cfg, t.name, current, self.state.sequence, spec);
        let same = current.is_some_and(|c| {
            c["spec"] == next["spec"]
                && c["metadata"]["labels"] == next["metadata"]["labels"]
                && c["metadata"]["annotations"] == next["metadata"]["annotations"]
        });
        if !same {
            if let Err(e) = self.cluster.write(next).await {
                self.state.conflict |= is_conflict(&e);
                return Err(format!("writing the rule set: {e:#}"));
            }
            tracing::info!(rule_set = t.name, version = %t.version, counting = t.staged.counting, "rule set written");
        }
        self.state.rule_sets.insert(
            t.name.to_owned(),
            Installed {
                version: t.version,
                digest: t.digest,
                pinned: t.pinned,
                stage: match t.action {
                    Action::Block => "block",
                    Action::Log => "count",
                }
                .to_owned(),
                counting: t.staged.counting,
                next_at: t.staged.next_at,
                seen: t.seen,
                waiting: t.staged.waiting,
            },
        );
        Ok(())
    }

    fn installed_version(&self, name: &str) -> (Option<String>, Option<String>) {
        let spec = self
            .objects
            .get(name)
            .and_then(|o| o["spec"]["version"].as_str())
            .map(str::to_owned);
        let st = self.state.rule_sets.get(name);
        let digest = st
            .filter(|s| Some(&s.version) == spec.as_ref())
            .map(|s| s.digest.clone());
        (spec, digest)
    }

    async fn packs(&mut self, feed: &Feed, now: DateTime<Utc>) {
        let (packs, problems) = feed.packs();
        self.problems.extend(problems);
        for (name, s) in &self.cfg.virtual_patches.packs {
            if packs.contains_key(name) || !s.enabled {
                continue;
            }
            let text = format!("pack {name}: not in the feed");
            match s.version {
                Some(_) => self.problems.push(text),
                None => self.notes.push(text),
            }
        }
        for (name, versions) in &packs {
            if let Err(e) = self.pack(name, versions, now).await {
                self.problems.push(format!("pack {name}: {e}"));
            }
        }
    }

    async fn pack(
        &mut self,
        name: &str,
        versions: &[format::Pack],
        now: DateTime<Utc>,
    ) -> Result<(), String> {
        let settings = self.cfg.virtual_patches.packs.get(name);
        if settings.is_some_and(|s| !s.enabled) {
            return Ok(());
        }
        let Some(current) = self.owned(name) else {
            return Ok(());
        };
        if current.is_none()
            && self.cfg.virtual_patches.builtin_first
            && fastwaf_rules::CVE_PACKS.iter().any(|(n, _)| *n == name)
        {
            self.notes.push(format!(
                "pack {name}: the controller installs the built-in version first"
            ));
            self.state.rule_sets.remove(name);
            return Ok(());
        }
        let pin = settings.and_then(|s| s.version.as_deref());
        let (iv, id) = self.installed_version(name);
        let builtin = label(current.as_ref(), MANAGED_BY) == Some(CONTROLLER);
        let newer = iv.as_deref().and_then(Version::parse).is_some_and(|i| {
            versions
                .first()
                .is_some_and(|newest| i.newer_than(&newest.version))
        });
        if builtin && newer && pin.is_none() {
            self.state.rule_sets.remove(name);
            return Ok(());
        }
        let pick = choose(
            versions,
            |p| &p.version,
            |p| p.digest.clone(),
            pin,
            iv.as_deref(),
            id.as_deref(),
        )?;
        let Some(p) = pick else {
            return self.promote(name, now).await;
        };
        let mut seen = self
            .state
            .rule_sets
            .get(name)
            .map(|s| s.seen.clone())
            .unwrap_or_default();
        stage::prune(&mut seen, versions);
        let window = Duration::hours(i64::from(self.cfg.staging_hours));
        let staged = stage::pack_rules(
            p,
            current.as_ref().map(|o| &o["spec"]),
            &mut seen,
            window,
            now,
        );
        self.write(Target {
            name,
            version: p.version.to_string(),
            digest: p.digest.clone(),
            pinned: pin.is_some(),
            action: settings.map(|s| s.action).unwrap_or_default(),
            product: &p.product,
            staged,
            seen,
        })
        .await
    }

    /// Goes on with the staging of the packs that are installed when there is no usable feed: their
    /// rules were accepted before, so they block once their window ended. An expired feed is no
    /// exception; it only brings nothing new.
    async fn promote_all(&mut self, now: DateTime<Utc>) {
        let names: Vec<String> = self.state.rule_sets.keys().cloned().collect();
        for name in names.iter().filter(|n| *n != IP_RULE_SET) {
            if let Err(e) = self.promote(name, now).await {
                self.problems.push(format!("pack {name}: {e}"));
            }
        }
    }

    /// Lets the rules of an installed pack block whose window ended. Only the stage changes, and
    /// only in an object of this client that still has the version the state was saved for.
    async fn promote(&mut self, name: &str, now: DateTime<Utc>) -> Result<(), String> {
        let settings = self.cfg.virtual_patches.packs.get(name);
        let (Some(o), Some(st)) = (self.objects.get(name), self.state.rule_sets.get_mut(name))
        else {
            return Ok(());
        };
        let version = o["spec"]["version"].as_str().unwrap_or_default();
        let pinned_elsewhere = settings
            .and_then(|s| s.version.as_deref())
            .and_then(Version::parse)
            .is_some_and(|p| !Version::parse(version).is_some_and(|v| v.same(&p)));
        if settings.is_some_and(|s| !s.enabled)
            || label(Some(o), MANAGED_BY) != Some(OWNER)
            || version != st.version
            || pinned_elsewhere
            || st.waiting.is_empty()
        {
            return Ok(());
        }
        let window = Duration::hours(i64::from(self.cfg.staging_hours));
        let staged = stage::promote(&o["spec"], &st.waiting, &st.seen, window, now);
        if o["spec"]["rules"].as_array() != Some(&staged.rules) {
            let mut next = o.clone();
            next["spec"]["rules"] = json!(staged.rules);
            if let Some(m) = next.as_object_mut() {
                m.remove("status");
            }
            if let Err(e) = self.cluster.write(next).await {
                self.state.conflict |= is_conflict(&e);
                return Err(format!("writing the rule set: {e:#}"));
            }
            tracing::info!(rule_set = name, version = %st.version, counting = staged.counting, "rules block now, their counting period is over");
        }
        st.counting = staged.counting;
        st.next_at = staged.next_at;
        st.waiting = staged.waiting;
        Ok(())
    }

    async fn ip(&mut self, feed: &Feed, now: DateTime<Utc>) -> Result<(), String> {
        let Some(current) = self.owned(IP_RULE_SET) else {
            return Ok(());
        };
        let mut lists = Vec::new();
        for l in &feed.ip_reputation {
            match ip_list(l) {
                Ok((v, nets)) => lists.push((v, nets, l)),
                Err(e) => self.problems.push(e),
            }
        }
        lists.sort_by(|a, b| b.0.cmp(&a.0));
        let s = &self.cfg.ip_reputation;
        let (iv, id) = self.installed_version(IP_RULE_SET);
        let digest = |l: &(Version, Vec<ipnet::IpNet>, &format::IpList)| {
            format::digest(&serde_json::to_value(l.2).unwrap_or_default())
        };
        let pick = choose(
            &lists,
            |l| &l.0,
            digest,
            s.version.as_deref(),
            iv.as_deref(),
            id.as_deref(),
        )?;
        let Some(l) = pick else {
            return if feed.ip_reputation.is_empty() {
                Err("the feed holds no list".into())
            } else {
                Ok(())
            };
        };
        let nets: Vec<_> =
            l.1.iter()
                .filter(|n| !s.except.iter().any(|x| x.contains(*n) || n.contains(x)))
                .copied()
                .collect();
        if nets.is_empty() {
            return Err("every entry overlaps an exception".into());
        }
        let window = Duration::hours(i64::from(self.cfg.staging_hours));
        let staged = stage::ip_rules(
            &nets,
            &l.2.review_by,
            current.as_ref().map(|o| &o["spec"]),
            window,
            now,
        );
        self.write(Target {
            name: IP_RULE_SET,
            version: l.0.to_string(),
            digest: digest(l),
            pinned: s.version.is_some(),
            action: s.action,
            product: "IP reputation",
            staged,
            seen: FirstSeen::new(),
        })
        .await
    }

    /// The highest feed number accepted before, and the rule set that holds it when that is not
    /// the state. Only rule sets the state lists are asked. A state without a number was lost or
    /// never written; then every rule set with the label of this client is asked.
    fn newest(&mut self) -> (u64, Option<String>) {
        let lost = self.state.sequence == 0;
        let mut newest = (self.state.sequence, None);
        for (name, o) in &self.objects {
            if label(Some(o), MANAGED_BY) != Some(OWNER) {
                continue;
            }
            if !lost && !self.state.rule_sets.contains_key(name) {
                self.notes.push(format!(
                    "{name}: has the label of the rule feed but is not in its state; its feed number is ignored"
                ));
                continue;
            }
            let number = o["metadata"]["annotations"][SEQUENCE].as_str();
            if let Some(n) = number.and_then(|n| n.parse().ok())
                && n > newest.0
            {
                newest = (n, Some(name.clone()));
            }
        }
        newest
    }

    /// Checks the document against what was accepted before.
    fn accept(
        &mut self,
        document: &(Vec<u8>, Vec<u8>),
        key: &PublicKey,
        now: DateTime<Utc>,
    ) -> Result<Feed, String> {
        let feed = Feed::verified(&document.0, &document.1, key)?;
        let digest = format::sha256(&document.0);
        let (newest, holder) = self.newest();
        if feed.sequence < newest {
            let from = holder.map_or_else(String::new, |name| {
                format!(" according to the annotation {SEQUENCE} of the rule set {name}")
            });
            return Err(format!(
                "feed {} is older than feed {newest}, which was accepted before{from}; refused",
                feed.sequence
            ));
        }
        if feed.sequence == self.state.sequence && digest != self.state.feed {
            return Err(format!(
                "feed {} has other content than the feed accepted under this number; refused",
                feed.sequence
            ));
        }
        if feed.expires_at <= now {
            return Err(format!(
                "feed {} expired at {}; the installed rules stay in force",
                feed.sequence,
                feed.expires_at.to_rfc3339()
            ));
        }
        self.state.sequence = feed.sequence;
        self.state.feed = digest;
        self.state.expires_at = Some(feed.expires_at);
        self.state.signed_by = key.id().to_owned();
        Ok(feed)
    }
}

/// Applies a downloaded document (or records why there is none) and saves the state. The
/// answer is the state; its `problems` are empty when everything worked. Without a usable
/// document nothing new is installed, but the rules that are installed still go on from counting
/// to blocking.
///
/// The CVE rule packs need no license. IP reputation needs [`IP_FEATURE`] in `features`.
pub async fn apply(
    cfg: &FeedConfig,
    cluster: &dyn Cluster,
    features: &[String],
    key: &PublicKey,
    document: &Download,
    now: DateTime<Utc>,
) -> anyhow::Result<State> {
    let state = cluster.state().await?;
    let mut run = Run {
        cfg,
        cluster,
        objects: cluster.rule_sets().await?,
        state,
        problems: Vec::new(),
        notes: Vec::new(),
    };
    let packs = cfg.virtual_patches.enabled;
    let ip = cfg.ip_reputation.enabled && features.iter().any(|f| f == IP_FEATURE);
    if cfg.ip_reputation.enabled && !ip {
        run.problems.push(format!(
            "IP reputation needs a FastWAF Enterprise license with {IP_FEATURE}; a list that is installed stays in force, and the CVE rule packs are not affected"
        ));
    }
    if packs || ip {
        let feed = match document {
            Ok(d) => run.accept(d, key, now),
            Err(e) => Err(format!("{e}; the installed rules stay in force")),
        };
        match feed {
            Ok(feed) => {
                if packs {
                    run.packs(&feed, now).await;
                }
                if ip && let Err(e) = run.ip(&feed, now).await {
                    run.problems.push(format!("IP reputation: {e}"));
                }
            }
            Err(e) => {
                run.problems.push(e);
                if packs {
                    run.promote_all(now).await;
                }
            }
        }
    }
    let mut state = run.state;
    state.checked_at = Some(now);
    if run.problems.is_empty() {
        state.succeeded_at = Some(now);
    }
    state.problems = run.problems;
    state.notes = run.notes;
    cluster.save(&state).await.context("saving the state")?;
    Ok(state)
}

/// One check with the real cluster and source.
pub async fn sync(cfg: &FeedConfig) -> anyhow::Result<State> {
    let pem = std::fs::read(&cfg.public_key_file)
        .with_context(|| format!("reading {}", cfg.public_key_file.display()))?;
    let key = PublicKey::from_pem(&pem).map_err(|e| anyhow!("public key: {e}"))?;
    let cluster = Kube::connect(cfg).await?;
    let document = download(&cfg.source).await.map_err(|e| format!("{e:#}"));
    let features = features(cfg);
    let mut attempt = 1;
    loop {
        let state = apply(cfg, &cluster, &features, &key, &document, Utc::now()).await?;
        if !state.conflict || attempt == ATTEMPTS {
            return Ok(state);
        }
        attempt += 1;
    }
}
