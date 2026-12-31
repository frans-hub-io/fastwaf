//! Why the controller does not work yet, and the wait until every object has the current format.
//!
//! The wait comes before the first watch and before the election: until it is over this process
//! leads nothing, writes nothing but the rule sets that FastWAF installed itself, and is not Ready.
//! It does not end the process, so the reason stays in the log, in `/readyz` and in an Event.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::ObjectReference;
use kube::api::{Api, DeleteParams, Patch, PatchParams};
use kube::runtime::events::{Event, EventType, Recorder};
use kube::{Client, ResourceExt};
use tokio_util::sync::CancellationToken;

use crate::config::{CvePackSettings, PackSettings, PackSource};
use crate::controller::FIELD_MANAGER;
use crate::gateway_waf::GatewayWaf;
use crate::leader::{Elector, Plan, SystemClock, record_of};
use crate::ruleset::{self, FastWafRuleSet};
use crate::unconverted::{self, Stored, Unconverted};

/// How often the objects are looked at again while some are not converted.
pub const LOOK_AGAIN: Duration = Duration::from_secs(5);
/// How often the same reason is logged and reported again.
pub const REPEAT: Duration = Duration::from_secs(600);
/// The most text the API server takes as the note of an Event.
const MAX_NOTE: usize = 1000;

/// What `/readyz` answers: the reason the controller is not Ready, or nothing when it is.
pub(crate) struct Readiness {
    problem: Mutex<Option<String>>,
    gateway: Option<Arc<GatewayWaf>>,
}

impl Readiness {
    /// Not Ready yet. The gateway controller of this process is told every change.
    pub(crate) fn new(gateway: Option<Arc<GatewayWaf>>) -> Self {
        let r = Readiness {
            problem: Mutex::new(None),
            gateway,
        };
        r.set(Some("caches not synced"));
        r
    }

    pub(crate) fn problem(&self) -> Option<String> {
        self.problem
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn set(&self, problem: Option<&str>) {
        let mut current = self.problem.lock().unwrap_or_else(PoisonError::into_inner);
        if current.as_deref() == problem {
            return;
        }
        *current = problem.map(str::to_owned);
        if let Some(g) = &self.gateway {
            g.set_problem(problem);
        }
    }
}

/// Logs why the controller waits and reports it as an Event of its Pod: when the reason changes, and
/// again after [`REPEAT`].
pub struct Told {
    recorder: Recorder,
    pod: ObjectReference,
    last: Option<(Instant, String)>,
}

impl Told {
    /// For the Pod `name` in `namespace`.
    pub fn new(recorder: Recorder, namespace: &str, name: &str) -> Self {
        Told {
            recorder,
            pod: ObjectReference {
                api_version: Some("v1".into()),
                kind: Some("Pod".into()),
                name: Some(name.to_owned()),
                namespace: Some(namespace.to_owned()),
                ..ObjectReference::default()
            },
            last: None,
        }
    }

    /// Says `why`, unless that was said a short time ago.
    pub async fn say(&mut self, why: &str) {
        let known = self.last.as_ref();
        if known.is_some_and(|(at, text)| text == why && at.elapsed() < REPEAT) {
            return;
        }
        self.last = Some((Instant::now(), why.to_owned()));
        tracing::error!(reason = why, "not ready; nothing is written or pushed");
        let event = Event {
            type_: EventType::Warning,
            reason: "WaitingForConversion".into(),
            note: Some(why.chars().take(MAX_NOTE).collect()),
            action: "Wait".into(),
            secondary: None,
        };
        if let Err(e) = self.recorder.publish(&event, &self.pod).await {
            tracing::debug!(error = %e, "event publish failed");
        }
    }
}

/// What the controller does with a rule set of its own that is still in the format of 0.4.
enum Own {
    /// Writes it as this version has it.
    Write(Box<FastWafRuleSet>),
    /// Deletes it: the settings do not want it.
    Delete,
}

/// `None` for an object that FastWAF did not install: one of another namespace, whatever its labels
/// say, or one of another author. Only the administrator can write in the release namespace.
fn own_pack(o: &Unconverted, namespace: &str, settings: &CvePackSettings) -> Option<Own> {
    let ours = o.kind == ruleset::KIND
        && o.namespace == namespace
        && o.managed_by.as_deref() == Some(ruleset::MANAGED_BY);
    if !ours {
        return None;
    }
    let find = |packs: &BTreeMap<String, PackSettings>| {
        ruleset::builtin_packs(packs)
            .into_iter()
            .find(|p| p.name_any() == o.name)
            .map(|p| Own::Write(Box::new(p)))
    };
    let wanted = find(&settings.packs);
    if settings.source == PackSource::External {
        // Installed before the packs came from elsewhere; they stay in force.
        return wanted.or_else(|| find(&BTreeMap::new()));
    }
    Some(wanted.unwrap_or(Own::Delete))
}

/// Writes one of the built-in packs into `namespace`.
pub(crate) async fn write_pack(
    client: &Client,
    namespace: &str,
    pack: &FastWafRuleSet,
) -> Result<FastWafRuleSet, kube::Error> {
    let api: Api<FastWafRuleSet> = Api::namespaced(client.clone(), namespace);
    let mut body = pack.clone();
    body.metadata.namespace = Some(namespace.to_owned());
    let params = PatchParams::apply(FIELD_MANAGER).force();
    let written = api
        .patch(&pack.name_any(), &params, &Patch::Apply(&body))
        .await?;
    tracing::info!(rule_set = %written.name_any(), version = ?written.spec.version, "built-in CVE rule pack installed");
    Ok(written)
}

/// Everything the wait needs.
pub(crate) struct Conversion<'a> {
    pub client: &'a Client,
    /// The kinds that are looked through.
    pub kinds: &'a [Stored],
    /// Release namespace.
    pub namespace: &'a str,
    pub packs: &'a CvePackSettings,
    pub lease: &'a str,
    /// Looks at the lease and never takes it.
    pub leader: Elector<SystemClock>,
    pub readiness: &'a Readiness,
    pub told: Told,
}

impl Conversion<'_> {
    /// Waits until no object is in the format of 0.4. False when `shutdown` came first.
    pub(crate) async fn wait(mut self, shutdown: &CancellationToken) -> bool {
        loop {
            let why = match self.look().await {
                Ok(None) => return true,
                Ok(Some(why)) => why,
                Err(e) => format!("looking for objects of 0.4: {e}"),
            };
            self.readiness.set(Some(&why));
            self.told.say(&why).await;
            tokio::select! {
                () = shutdown.cancelled() => return false,
                () = tokio::time::sleep(LOOK_AGAIN) => {}
            }
        }
    }

    /// Why to wait. Replaces the rule sets of FastWAF itself as soon as no other controller leads.
    async fn look(&mut self) -> Result<Option<String>, kube::Error> {
        let mut left = unconverted::unconverted(self.client, self.kinds).await?;
        if left.is_empty() {
            return Ok(None);
        }
        let leases: Api<Lease> = Api::namespaced(self.client.clone(), self.namespace);
        let lease = leases.get_opt(self.lease).await?;
        let other = match self.leader.plan(lease.as_ref().map(record_of).as_ref()) {
            Plan::Wait { holder } => Some(holder),
            Plan::Create(_) | Plan::Update(_) => None,
        };
        if other.is_none() {
            let mut people = Vec::new();
            for o in left {
                match own_pack(&o, self.namespace, self.packs) {
                    None => people.push(o),
                    Some(own) => self.replace(&o, own).await?,
                }
            }
            if people.is_empty() {
                return Ok(None);
            }
            left = people;
        }
        let mut why = unconverted::message(&left);
        if let Some(holder) = other {
            why = format!("another controller still leads ({holder}); {why}");
        }
        Ok(Some(why))
    }

    async fn replace(&self, o: &Unconverted, own: Own) -> Result<(), kube::Error> {
        match own {
            Own::Write(pack) => write_pack(self.client, self.namespace, &pack)
                .await
                .map(|_| ()),
            Own::Delete => {
                let api: Api<FastWafRuleSet> = Api::namespaced(self.client.clone(), self.namespace);
                match api.delete(&o.name, &DeleteParams::default()).await {
                    Err(kube::Error::Api(e)) if e.code == 404 => Ok(()),
                    done => done.map(|_| {
                        tracing::info!(rule_set = %o.name, "deleted a CVE rule pack that is no longer installed");
                    }),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::Json;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{Method, StatusCode, Uri};
    use kube::runtime::events::Reporter;
    use serde_json::{Value, json};

    use crate::leader::ElectionTiming;

    use super::*;

    fn old(kind: &str, namespace: &str, name: &str, managed_by: Option<&str>) -> Unconverted {
        Unconverted {
            kind: kind.into(),
            namespace: namespace.into(),
            name: name.into(),
            at: "spec.type".into(),
            managed_by: managed_by.map(str::to_owned),
        }
    }

    #[test]
    fn only_rule_sets_that_fastwaf_installed_are_replaced() {
        let mut settings = CvePackSettings::default();
        let mine = Some(ruleset::MANAGED_BY);
        let ask = |s: &CvePackSettings, o: &Unconverted| match own_pack(o, "fastwaf-system", s) {
            Some(Own::Write(new)) => {
                assert_eq!(new.name_any(), o.name);
                assert!(new.is_default_pack());
                "write"
            }
            Some(Own::Delete) => "delete",
            None => "leave",
        };
        let pack = |ns: &str, by| old(ruleset::KIND, ns, "strapi", by);
        let strapi = pack("fastwaf-system", mine);
        assert_eq!(ask(&settings, &strapi), "write");
        for foreign in [
            pack("shop", mine),
            pack("fastwaf-system", None),
            pack("fastwaf-system", Some("Helm")),
            old("FastWafPolicy", "fastwaf-system", "strapi", mine),
        ] {
            assert_eq!(ask(&settings, &foreign), "leave", "{foreign}");
        }

        let gone = old(ruleset::KIND, "fastwaf-system", "gone", mine);
        assert_eq!(ask(&settings, &gone), "delete");
        let off = PackSettings {
            enabled: false,
            ..PackSettings::default()
        };
        settings.packs.insert("strapi".into(), off);
        assert_eq!(ask(&settings, &strapi), "delete");

        settings.source = PackSource::External;
        assert_eq!(ask(&settings, &strapi), "write");
        assert_eq!(ask(&settings, &gone), "leave", "a person decides");
    }

    const SYSTEM: &str = "fastwaf-system";
    const LEASE: &str = "fastwaf-controller";

    /// What the API server holds, by path, and the Events it got.
    #[derive(Default)]
    struct Server {
        objects: BTreeMap<String, Value>,
        notes: Vec<String>,
    }

    fn rule_set_path(namespace: &str, name: &str) -> String {
        format!(
            "/apis/{}/namespaces/{namespace}/fastwafrulesets/{name}",
            crate::crd::API_VERSION
        )
    }

    fn lease_path() -> String {
        format!("/apis/coordination.k8s.io/v1/namespaces/{SYSTEM}/leases/{LEASE}")
    }

    fn list_of(objects: &BTreeMap<String, Value>, plural: &str) -> Value {
        let items = objects.iter().filter(|(path, _)| path.contains(plural));
        let items: Vec<_> = items.map(|(_, o)| o.clone()).collect();
        json!({ "metadata": {}, "items": items })
    }

    async fn answer(
        State(server): State<Arc<Mutex<Server>>>,
        method: Method,
        uri: Uri,
        body: Bytes,
    ) -> (StatusCode, Json<Value>) {
        let mut server = server.lock().unwrap();
        let path = uri.path().to_owned();
        let sent = || serde_json::from_slice::<Value>(&body).unwrap();
        let answer = match method.as_str() {
            "GET" => match server.objects.get(&path) {
                Some(o) => Some(o.clone()),
                None if path.contains("/leases/") => None,
                None => Some(list_of(&server.objects, path.rsplit('/').next().unwrap())),
            },
            "PATCH" => {
                server.objects.insert(path, sent());
                Some(sent())
            }
            "DELETE" => server.objects.remove(&path),
            _ => {
                let note = sent()["note"].as_str().unwrap_or_default().to_owned();
                server.notes.push(note);
                Some(sent())
            }
        };
        let missing = json!({"kind": "Status", "status": "Failure", "reason": "NotFound",
                             "message": "not found", "code": 404});
        match answer {
            Some(o) => (StatusCode::OK, Json(o)),
            None => (StatusCode::NOT_FOUND, Json(missing)),
        }
    }

    async fn client(server: &Arc<Mutex<Server>>) -> Client {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new()
            .fallback(answer)
            .with_state(Arc::clone(server));
        tokio::spawn(async move { axum::serve(listener, app).await });
        let config = kube::Config::new(format!("http://{address}").parse().unwrap());
        Client::try_from(config).unwrap()
    }

    /// A rule set as 0.4 stored it.
    fn old_pack(namespace: &str, name: &str) -> Value {
        json!({
            "apiVersion": crate::crd::API_VERSION,
            "kind": ruleset::KIND,
            "metadata": {"namespace": namespace, "name": name, "labels": {
                "app.kubernetes.io/managed-by": ruleset::MANAGED_BY,
                ruleset::LABEL_DEFAULT_PACK: "true",
            }},
            "spec": {"type": "virtualPatches", "action": "block", "rules": []},
        })
    }

    struct Waiting {
        readiness: Arc<Readiness>,
        stop: CancellationToken,
        task: tokio::task::JoinHandle<bool>,
    }

    async fn start(server: &Arc<Mutex<Server>>) -> Waiting {
        let client = client(server).await;
        let readiness = Arc::new(Readiness::new(None));
        let stop = CancellationToken::new();
        let (shown, end) = (Arc::clone(&readiness), stop.clone());
        let task = tokio::spawn(async move {
            let kinds: Vec<Stored> = crate::crds()
                .iter()
                .filter_map(|(_, c)| Stored::from_crd(&serde_json::to_value(c).unwrap()))
                .collect();
            let timing = ElectionTiming {
                lease_duration: Duration::from_secs(15),
                renew_deadline: Duration::from_secs(10),
                retry_period: Duration::from_secs(2),
            };
            let reporter = Reporter {
                controller: FIELD_MANAGER.into(),
                instance: None,
            };
            let conversion = Conversion {
                client: &client,
                kinds: &kinds,
                namespace: SYSTEM,
                packs: &CvePackSettings::default(),
                lease: LEASE,
                leader: Elector::new("me", timing, SystemClock::default()),
                readiness: &shown,
                told: Told::new(Recorder::new(client.clone(), reporter), SYSTEM, "me"),
            };
            conversion.wait(&end).await
        });
        Waiting {
            readiness,
            stop,
            task,
        }
    }

    async fn problem_with(readiness: &Readiness, text: &str) -> String {
        for _ in 0..200 {
            let problem = readiness.problem().unwrap_or_default();
            if problem.contains(text) {
                return problem;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("never said {text:?}, but {:?}", readiness.problem());
    }

    #[tokio::test]
    async fn installed_rule_sets_are_replaced_and_the_others_wait_for_a_person() {
        let server = Arc::new(Mutex::new(Server::default()));
        let (mine, theirs) = (
            rule_set_path(SYSTEM, "strapi"),
            rule_set_path("shop", "strapi"),
        );
        {
            let mut s = server.lock().unwrap();
            s.objects.insert(mine.clone(), old_pack(SYSTEM, "strapi"));
            s.objects.insert(theirs.clone(), old_pack("shop", "strapi"));
        }
        let w = start(&server).await;
        let why = problem_with(&w.readiness, "shop/strapi").await;
        assert!(!why.contains(SYSTEM), "{why}");
        assert!(why.contains("Stop every controller of 0.4 first"), "{why}");
        {
            let mut s = server.lock().unwrap();
            assert_eq!(s.objects[&theirs], old_pack("shop", "strapi"));
            let new: FastWafRuleSet = serde_json::from_value(s.objects[&mine].clone()).unwrap();
            assert!(new.is_default_pack() && ruleset::is_managed(&new));
            let mut converted = s.objects[&mine].clone();
            converted["metadata"]["namespace"] = "shop".into();
            s.objects.insert(theirs, converted);
        }
        let done = tokio::time::timeout(Duration::from_secs(20), w.task).await;
        assert!(done.unwrap().unwrap());
        let notes = &server.lock().unwrap().notes;
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("shop/strapi"), "{notes:?}");
    }

    #[tokio::test]
    async fn nothing_is_written_while_another_controller_leads() {
        let server = Arc::new(Mutex::new(Server::default()));
        let mine = rule_set_path(SYSTEM, "strapi");
        {
            let mut s = server.lock().unwrap();
            s.objects.insert(mine.clone(), old_pack(SYSTEM, "strapi"));
            let lease = json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"namespace": SYSTEM, "name": LEASE},
                "spec": {"holderIdentity": "old-controller", "leaseDurationSeconds": 15},
            });
            s.objects.insert(lease_path(), lease);
        }
        let w = start(&server).await;
        problem_with(
            &w.readiness,
            "another controller still leads (old-controller)",
        )
        .await;
        assert_eq!(
            server.lock().unwrap().objects[&mine],
            old_pack(SYSTEM, "strapi")
        );
        w.stop.cancel();
        assert!(!w.task.await.unwrap());
    }
}
