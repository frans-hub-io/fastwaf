//! Leader election with a `coordination.k8s.io/v1` Lease (ADR-30, §5.1 epoch).
//!
//! kube 5.1 has no leader-election helper, so this module implements the client-go algorithm:
//!
//! - Expiry is judged by local observation, not by the holder's clock: a follower remembers when
//!   it last saw the Lease record change and may take it over once `leaseDurationSeconds` have
//!   passed since then without a change (clock skew between replicas does not matter).
//! - Every write carries the Lease's `resourceVersion`, so two candidates cannot both win.
//! - The leader renews every retry period and considers itself leader only until
//!   `last successful renew start + renewSeconds`; `renewSeconds < leaseSeconds` leaves a margin
//!   in which nobody leads, so two leaders never overlap.
//! - Each acquisition (including re-acquisition by the same process after stepping down)
//!   increments `leaseTransitions`. The snapshot epoch (§5.1) must survive a deleted Lease
//!   (§14), so the leader keeps a high-water mark in ConfigMap [`STATE_CONFIG_MAP`]: on each
//!   acquisition the epoch is `max(leaseTransitions, stored + 1)` ([`next_epoch`]), stored with a
//!   `resourceVersion` precondition before the candidate considers itself leader
//!   ([`EpochStore`]). A new leader's manifests therefore always outrank the previous leader's,
//!   even after the Lease was deleted and recreated with `leaseTransitions: 0`.
//! - On shutdown the leader releases the Lease (empty holder, 1 s duration) so a standby takes
//!   over at once.
//!
//! [`Elector`] is the pure state machine (tested with a fake clock); [`run`] drives it against
//! the API server and publishes [`LeaderStatus`] on a watch channel.

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::api::core::v1::ConfigMap;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta};
use kube::api::{Api, PostParams};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// ConfigMap (controller namespace) holding the controller's persisted state: the epoch
/// high-water mark (§14).
pub const STATE_CONFIG_MAP: &str = "fastwaf-controller-state";
/// Key of the epoch high-water mark in [`STATE_CONFIG_MAP`].
pub const EPOCH_KEY: &str = "epoch";

/// The epoch of a new leadership: `max(leaseTransitions, stored + 1)`, or `leaseTransitions`
/// when nothing is stored yet.
pub fn next_epoch(lease_transitions: u64, stored: Option<u64>) -> u64 {
    match stored {
        Some(s) => lease_transitions.max(s.saturating_add(1)),
        None => lease_transitions,
    }
}

/// Stores the epoch high-water mark in [`STATE_CONFIG_MAP`] (§14).
#[derive(Clone)]
pub struct EpochStore {
    api: Api<ConfigMap>,
    name: String,
}

impl EpochStore {
    /// A store over the ConfigMap `name` (normally [`STATE_CONFIG_MAP`]) of `api`'s namespace.
    pub fn new(api: Api<ConfigMap>, name: impl Into<String>) -> Self {
        EpochStore {
            api,
            name: name.into(),
        }
    }

    /// Reads the stored mark, computes [`next_epoch`] and stores it atomically (create, or
    /// replace with the read `resourceVersion`; a conflict re-reads). Returns the new epoch.
    pub async fn advance(&self, lease_transitions: u64) -> Result<u64, kube::Error> {
        let mut tries = 0u32;
        loop {
            tries += 1;
            match self.api.get_opt(&self.name).await? {
                None => {
                    let epoch = next_epoch(lease_transitions, None);
                    let cm = ConfigMap {
                        metadata: ObjectMeta {
                            name: Some(self.name.clone()),
                            labels: Some(
                                [(
                                    "app.kubernetes.io/managed-by".to_owned(),
                                    "fastwaf".to_owned(),
                                )]
                                .into(),
                            ),
                            ..ObjectMeta::default()
                        },
                        data: Some([(EPOCH_KEY.to_owned(), epoch.to_string())].into()),
                        ..ConfigMap::default()
                    };
                    match self.api.create(&PostParams::default(), &cm).await {
                        Ok(_) => return Ok(epoch),
                        Err(kube::Error::Api(e)) if e.code == 409 && tries < 5 => {}
                        Err(e) => return Err(e),
                    }
                }
                Some(mut cm) => {
                    let stored = cm
                        .data
                        .as_ref()
                        .and_then(|d| d.get(EPOCH_KEY))
                        .and_then(|v| v.trim().parse::<u64>().ok());
                    let epoch = next_epoch(lease_transitions, stored);
                    cm.data
                        .get_or_insert_with(Default::default)
                        .insert(EPOCH_KEY.to_owned(), epoch.to_string());
                    match self
                        .api
                        .replace(&self.name, &PostParams::default(), &cm)
                        .await
                    {
                        Ok(_) => return Ok(epoch),
                        Err(kube::Error::Api(e)) if e.code == 409 && tries < 5 => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }
}

/// Time source (monotonic + wall clock), replaceable in tests.
pub trait Clock: Send + Sync + 'static {
    /// Monotonic time since an arbitrary origin.
    fn mono(&self) -> Duration;
    /// Wall-clock time (written into the Lease for humans; never used to judge expiry).
    fn wall(&self) -> DateTime<Utc>;
}

/// The system clock.
#[derive(Debug, Clone)]
pub struct SystemClock {
    origin: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        SystemClock {
            origin: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn mono(&self) -> Duration {
        self.origin.elapsed()
    }

    fn wall(&self) -> DateTime<Utc> {
        crate::now()
    }
}

/// The parts of a Lease spec the algorithm reads and writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseRecord {
    /// `holderIdentity` (`None` or empty = released).
    pub holder: Option<String>,
    /// `leaseDurationSeconds`.
    pub lease_duration_seconds: i32,
    /// `acquireTime`.
    pub acquire_time: Option<DateTime<Utc>>,
    /// `renewTime`.
    pub renew_time: Option<DateTime<Utc>>,
    /// `leaseTransitions`.
    pub lease_transitions: i32,
}

/// What to write next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    /// No Lease exists: create it holding it.
    Create(LeaseRecord),
    /// Replace the Lease (renew or take over) with this record.
    Update(LeaseRecord),
    /// Someone else holds a live Lease.
    Wait {
        /// The holder.
        holder: String,
    },
}

/// Leadership as published to the controller.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaderStatus {
    /// This instance leads.
    pub leading: bool,
    /// Epoch of the current leadership (`leaseTransitions` at acquisition).
    pub epoch: u64,
    /// Current holder as last observed.
    pub holder: Option<String>,
}

/// Leader-election timing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElectionTiming {
    /// `leaseDurationSeconds`: how long followers wait after the last observed change.
    pub lease_duration: Duration,
    /// How long the leader keeps leading after the start of its last successful renew.
    pub renew_deadline: Duration,
    /// Time between attempts.
    pub retry_period: Duration,
}

/// The election state machine of one candidate.
pub struct Elector<C: Clock> {
    identity: String,
    timing: ElectionTiming,
    clock: C,
    observed: Option<(LeaseRecord, Duration)>,
    last_renew: Option<Duration>,
    epoch: u64,
}

impl<C: Clock> Elector<C> {
    /// A candidate with a unique identity (`<pod>_<random>`).
    pub fn new(identity: impl Into<String>, timing: ElectionTiming, clock: C) -> Self {
        Elector {
            identity: identity.into(),
            timing,
            clock,
            observed: None,
            last_renew: None,
            epoch: 0,
        }
    }

    /// This candidate's identity.
    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// The clock.
    pub fn clock(&self) -> &C {
        &self.clock
    }

    /// True while the last successful renew started less than `renew_deadline` ago.
    pub fn is_leader(&self) -> bool {
        self.last_renew
            .is_some_and(|t| self.clock.mono() < t + self.timing.renew_deadline)
    }

    /// Epoch of the current (or last) leadership.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The current status.
    pub fn status(&self) -> LeaderStatus {
        LeaderStatus {
            leading: self.is_leader(),
            epoch: self.epoch,
            holder: self.observed.as_ref().and_then(|(r, _)| r.holder.clone()),
        }
    }

    fn observe(&mut self, current: &LeaseRecord) {
        let now = self.clock.mono();
        match &self.observed {
            Some((rec, _)) if rec == current => {}
            _ => self.observed = Some((current.clone(), now)),
        }
    }

    fn duration_secs(&self) -> i32 {
        i32::try_from(self.timing.lease_duration.as_secs().max(1)).unwrap_or(i32::MAX)
    }

    /// Decides the next write from a fresh read of the Lease (`None` = not found).
    pub fn plan(&mut self, current: Option<&LeaseRecord>) -> Plan {
        let now_wall = self.clock.wall();
        let Some(current) = current else {
            return Plan::Create(LeaseRecord {
                holder: Some(self.identity.clone()),
                lease_duration_seconds: self.duration_secs(),
                acquire_time: Some(now_wall),
                renew_time: Some(now_wall),
                lease_transitions: 0,
            });
        };
        self.observe(current);
        let holder = current.holder.clone().filter(|h| !h.is_empty());
        let ours = holder.as_deref() == Some(self.identity.as_str());
        if ours && self.is_leader() {
            return Plan::Update(LeaseRecord {
                renew_time: Some(now_wall),
                lease_duration_seconds: self.duration_secs(),
                ..current.clone()
            });
        }
        let observed_at = self.observed.as_ref().map(|(_, t)| *t).unwrap_or_default();
        let held_for =
            Duration::from_secs(u64::try_from(current.lease_duration_seconds.max(1)).unwrap_or(1));
        let expired = self.clock.mono() >= observed_at + held_for;
        match holder {
            Some(h) if !ours && !expired => Plan::Wait { holder: h },
            _ => Plan::Update(LeaseRecord {
                holder: Some(self.identity.clone()),
                lease_duration_seconds: self.duration_secs(),
                acquire_time: Some(now_wall),
                renew_time: Some(now_wall),
                lease_transitions: current.lease_transitions.saturating_add(1),
            }),
        }
    }

    /// The write of `written`, started at monotonic time `started`, succeeded and acquired the
    /// Lease with the given epoch (from [`EpochStore::advance`]).
    pub fn succeeded_with_epoch(&mut self, written: &LeaseRecord, started: Duration, epoch: u64) {
        self.succeeded(written, started);
        self.epoch = epoch;
    }

    /// The write of `written`, started at monotonic time `started`, succeeded.
    pub fn succeeded(&mut self, written: &LeaseRecord, started: Duration) {
        if !self.is_leader() {
            self.epoch = u64::try_from(written.lease_transitions).unwrap_or(0);
        }
        self.last_renew = Some(started);
        let now = self.clock.mono();
        self.observed = Some((written.clone(), now));
    }

    /// A write failed (conflict or API error): leadership lapses at the renew deadline.
    pub fn failed(&mut self) {}

    /// Stops leading at once (shutdown) and returns the release record when holding `current`.
    pub fn release(&mut self, current: &LeaseRecord) -> Option<LeaseRecord> {
        let was = self.is_leader();
        self.last_renew = None;
        let ours = current.holder.as_deref() == Some(self.identity.as_str());
        (was && ours).then(|| LeaseRecord {
            holder: None,
            lease_duration_seconds: 1,
            renew_time: Some(self.clock.wall()),
            ..current.clone()
        })
    }

    /// When the leader must have renewed by (monotonic), if leading.
    pub fn deadline(&self) -> Option<Duration> {
        self.last_renew.map(|t| t + self.timing.renew_deadline)
    }
}

fn to_micro(t: DateTime<Utc>) -> Option<MicroTime> {
    k8s_openapi::jiff::Timestamp::from_microsecond(t.timestamp_micros())
        .ok()
        .map(MicroTime)
}

fn from_micro(t: &MicroTime) -> Option<DateTime<Utc>> {
    DateTime::<Utc>::from_timestamp_micros(t.0.as_microsecond())
}

/// Reads the record from a Lease.
pub fn record_of(lease: &Lease) -> LeaseRecord {
    let spec = lease.spec.clone().unwrap_or_default();
    LeaseRecord {
        holder: spec.holder_identity,
        lease_duration_seconds: spec.lease_duration_seconds.unwrap_or(0),
        acquire_time: spec.acquire_time.as_ref().and_then(from_micro),
        renew_time: spec.renew_time.as_ref().and_then(from_micro),
        lease_transitions: spec.lease_transitions.unwrap_or(0),
    }
}

fn spec_of(rec: &LeaseRecord, base: Option<LeaseSpec>) -> LeaseSpec {
    LeaseSpec {
        holder_identity: rec.holder.clone(),
        lease_duration_seconds: Some(rec.lease_duration_seconds),
        acquire_time: rec.acquire_time.and_then(to_micro),
        renew_time: rec.renew_time.and_then(to_micro),
        lease_transitions: Some(rec.lease_transitions),
        ..base.unwrap_or_default()
    }
}

/// A unique candidate identity: `<pod name>_<16 hex>`.
pub fn identity_for(pod_name: &str) -> String {
    let mut b = [0u8; 8];
    if getrandom::fill(&mut b).is_err() {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        b = (n as u64).to_le_bytes();
    }
    format!("{pod_name}_{}", hex::encode(b))
}

/// Runs the election until `shutdown`, publishing [`LeaderStatus`] changes. Releases the Lease
/// on shutdown when leading.
pub async fn run<C: Clock>(
    api: Api<Lease>,
    name: String,
    epochs: Option<EpochStore>,
    mut elector: Elector<C>,
    status: watch::Sender<LeaderStatus>,
    shutdown: CancellationToken,
    on_change: Arc<dyn Fn(&LeaderStatus) + Send + Sync>,
) {
    let retry = elector.timing.retry_period;
    loop {
        let started = elector.clock().mono();
        let attempt = tokio::time::timeout(
            elector.timing.renew_deadline,
            attempt(&api, &name, epochs.as_ref(), &mut elector, started),
        )
        .await;
        if attempt.is_err() {
            elector.failed();
            tracing::warn!(lease = %name, "leader election request timed out");
        }
        publish(&status, elector.status(), &on_change);
        let wake = match elector.deadline() {
            Some(d) if elector.is_leader() => {
                let now = elector.clock().mono();
                retry.min(d.saturating_sub(now))
            }
            _ => retry,
        };
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep(wake.max(Duration::from_millis(10))) => {}
        }
        publish(&status, elector.status(), &on_change);
    }
    if let Ok(Some(lease)) = api.get_opt(&name).await {
        let rec = record_of(&lease);
        if let Some(release) = elector.release(&rec) {
            let mut updated = lease.clone();
            updated.spec = Some(spec_of(&release, lease.spec.clone()));
            match api.replace(&name, &PostParams::default(), &updated).await {
                Ok(_) => tracing::info!(lease = %name, "released the leader lease"),
                Err(e) => {
                    tracing::warn!(lease = %name, error = %e, "could not release the leader lease")
                }
            }
        }
    } else {
        elector.last_renew = None;
    }
    publish(&status, elector.status(), &on_change);
}

fn publish(
    tx: &watch::Sender<LeaderStatus>,
    next: LeaderStatus,
    on_change: &Arc<dyn Fn(&LeaderStatus) + Send + Sync>,
) {
    let changed = tx.send_if_modified(|cur| {
        if *cur != next {
            *cur = next.clone();
            true
        } else {
            false
        }
    });
    if changed {
        on_change(&next);
    }
}

async fn attempt<C: Clock>(
    api: &Api<Lease>,
    name: &str,
    epochs: Option<&EpochStore>,
    elector: &mut Elector<C>,
    started: Duration,
) {
    let acquiring = !elector.is_leader();
    let current = match api.get_opt(name).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(lease = %name, error = %e, "reading the leader lease failed");
            elector.failed();
            return;
        }
    };
    let plan = elector.plan(current.as_ref().map(record_of).as_ref());
    let result = match (&plan, current) {
        (Plan::Wait { .. }, _) => return,
        (Plan::Create(rec), _) => {
            let lease = Lease {
                metadata: ObjectMeta {
                    name: Some(name.to_owned()),
                    ..ObjectMeta::default()
                },
                spec: Some(spec_of(rec, None)),
            };
            api.create(&PostParams::default(), &lease)
                .await
                .map(|_| rec.clone())
        }
        (Plan::Update(rec), Some(mut lease)) => {
            lease.spec = Some(spec_of(rec, lease.spec.clone()));
            api.replace(name, &PostParams::default(), &lease)
                .await
                .map(|_| rec.clone())
        }
        (Plan::Update(_), None) => return,
    };
    match result {
        Ok(rec) if acquiring && epochs.is_some() => {
            let lt = u64::try_from(rec.lease_transitions).unwrap_or(0);
            match epochs.map(|s| s.advance(lt)) {
                Some(f) => match f.await {
                    Ok(epoch) => elector.succeeded_with_epoch(&rec, started, epoch),
                    Err(e) => {
                        tracing::warn!(lease = %name, error = %e, "storing the epoch high-water mark failed; not leading");
                        elector.failed();
                    }
                },
                None => elector.succeeded(&rec, started),
            }
        }
        Ok(rec) => elector.succeeded(&rec, started),
        Err(e) => {
            tracing::debug!(lease = %name, error = %e, "leader lease write lost");
            elector.failed();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Clone, Default)]
    struct FakeClock(Arc<Mutex<Duration>>);

    impl FakeClock {
        fn advance(&self, d: Duration) {
            *self.0.lock().unwrap() += d;
        }
    }

    impl Clock for FakeClock {
        fn mono(&self) -> Duration {
            *self.0.lock().unwrap()
        }

        fn wall(&self) -> DateTime<Utc> {
            DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap()
                + chrono::Duration::from_std(self.mono()).unwrap()
        }
    }

    fn timing() -> ElectionTiming {
        ElectionTiming {
            lease_duration: Duration::from_secs(15),
            renew_deadline: Duration::from_secs(10),
            retry_period: Duration::from_secs(2),
        }
    }

    /// A Lease store with resourceVersion semantics: a write based on a stale read loses.
    #[derive(Default)]
    struct Store {
        rec: Option<LeaseRecord>,
        version: u64,
    }

    impl Store {
        fn read(&self) -> (Option<LeaseRecord>, u64) {
            (self.rec.clone(), self.version)
        }

        fn write(&mut self, plan: &Plan, read_version: u64) -> Option<LeaseRecord> {
            if read_version != self.version {
                return None;
            }
            let rec = match plan {
                Plan::Create(r) if self.rec.is_none() => r.clone(),
                Plan::Update(r) if self.rec.is_some() => r.clone(),
                _ => return None,
            };
            self.rec = Some(rec.clone());
            self.version += 1;
            Some(rec)
        }
    }

    fn step(e: &mut Elector<FakeClock>, store: &mut Store) {
        let (rec, v) = store.read();
        let started = e.clock().mono();
        let plan = e.plan(rec.as_ref());
        if matches!(plan, Plan::Wait { .. }) {
            return;
        }
        match store.write(&plan, v) {
            Some(r) => e.succeeded(&r, started),
            None => e.failed(),
        }
    }

    #[test]
    fn first_candidate_creates_and_leads_with_epoch_zero() {
        let clock = FakeClock::default();
        let mut a = Elector::new("a", timing(), clock.clone());
        let mut store = Store::default();
        step(&mut a, &mut store);
        assert!(a.is_leader());
        assert_eq!(a.epoch(), 0);
        assert_eq!(store.rec.as_ref().unwrap().holder.as_deref(), Some("a"));
    }

    #[test]
    fn follower_waits_while_leader_renews() {
        let clock = FakeClock::default();
        let mut a = Elector::new("a", timing(), clock.clone());
        let mut b = Elector::new("b", timing(), clock.clone());
        let mut store = Store::default();
        step(&mut a, &mut store);
        for _ in 0..30 {
            clock.advance(Duration::from_secs(2));
            step(&mut a, &mut store);
            step(&mut b, &mut store);
            assert!(a.is_leader());
            assert!(!b.is_leader());
        }
        assert_eq!(store.rec.as_ref().unwrap().lease_transitions, 0);
    }

    #[test]
    fn follower_steals_after_expiry_and_epoch_increases() {
        let clock = FakeClock::default();
        let mut a = Elector::new("a", timing(), clock.clone());
        let mut b = Elector::new("b", timing(), clock.clone());
        let mut store = Store::default();
        step(&mut a, &mut store);
        step(&mut b, &mut store);
        let mut t = 0;
        loop {
            clock.advance(Duration::from_secs(1));
            t += 1;
            step(&mut b, &mut store);
            if t < 10 {
                assert!(a.is_leader(), "a leads until its renew deadline");
            } else {
                assert!(!a.is_leader(), "a stopped at its renew deadline (t={t})");
            }
            if b.is_leader() {
                break;
            }
            assert!(t < 15, "b must not take over before the lease duration");
        }
        assert_eq!(
            t, 15,
            "b takes over exactly when the observed lease expires"
        );
        assert_eq!(b.epoch(), 1);
        assert!(!a.is_leader(), "never two leaders");
        step(&mut a, &mut store);
        assert!(!a.is_leader());
        assert_eq!(store.rec.as_ref().unwrap().holder.as_deref(), Some("b"));
    }

    #[test]
    fn lost_renewal_steps_down_at_the_deadline() {
        let clock = FakeClock::default();
        let mut a = Elector::new("a", timing(), clock.clone());
        let mut store = Store::default();
        step(&mut a, &mut store);
        clock.advance(Duration::from_secs(9));
        assert!(a.is_leader());
        clock.advance(Duration::from_secs(1));
        assert!(!a.is_leader());
    }

    #[test]
    fn concurrent_takeover_has_one_winner() {
        let clock = FakeClock::default();
        let mut a = Elector::new("a", timing(), clock.clone());
        let mut b = Elector::new("b", timing(), clock.clone());
        let mut c = Elector::new("c", timing(), clock.clone());
        let mut store = Store::default();
        step(&mut a, &mut store);
        step(&mut b, &mut store);
        step(&mut c, &mut store);
        clock.advance(Duration::from_secs(16));
        let (rec, v) = store.read();
        let pb = b.plan(rec.as_ref());
        let pc = c.plan(rec.as_ref());
        let started = clock.mono();
        let wb = store.write(&pb, v);
        let wc = store.write(&pc, v);
        assert!(wb.is_some() ^ wc.is_some());
        if let Some(r) = wb {
            b.succeeded(&r, started);
        }
        if let Some(r) = wc {
            c.succeeded(&r, started);
        }
        assert!(b.is_leader() ^ c.is_leader());
    }

    #[test]
    fn release_hands_over_immediately_with_a_new_epoch() {
        let clock = FakeClock::default();
        let mut a = Elector::new("a", timing(), clock.clone());
        let mut b = Elector::new("b", timing(), clock.clone());
        let mut store = Store::default();
        step(&mut a, &mut store);
        step(&mut b, &mut store);
        let (rec, v) = store.read();
        let release = a.release(rec.as_ref().unwrap()).unwrap();
        assert!(!a.is_leader());
        assert!(store.write(&Plan::Update(release), v).is_some());
        clock.advance(Duration::from_secs(1));
        step(&mut b, &mut store);
        assert!(b.is_leader());
        assert_eq!(b.epoch(), 1);
    }

    #[test]
    fn reacquiring_after_stepping_down_takes_a_new_epoch() {
        let clock = FakeClock::default();
        let mut a = Elector::new("a", timing(), clock.clone());
        let mut store = Store::default();
        step(&mut a, &mut store);
        clock.advance(Duration::from_secs(11));
        assert!(!a.is_leader());
        step(&mut a, &mut store);
        assert!(a.is_leader());
        assert_eq!(a.epoch(), 1);
        clock.advance(Duration::from_secs(2));
        step(&mut a, &mut store);
        assert_eq!(a.epoch(), 1, "renewals keep the epoch");
    }

    #[test]
    fn epoch_high_water_mark() {
        assert_eq!(next_epoch(0, None), 0);
        assert_eq!(next_epoch(3, None), 3);
        assert_eq!(next_epoch(0, Some(7)), 8, "a deleted Lease restarts at 0");
        assert_eq!(next_epoch(9, Some(7)), 9);
        assert_eq!(next_epoch(8, Some(7)), 8);
        assert_eq!(next_epoch(u64::MAX, Some(u64::MAX)), u64::MAX);
    }

    #[test]
    fn identities_are_unique() {
        assert_ne!(identity_for("p"), identity_for("p"));
        assert!(identity_for("pod").starts_with("pod_"));
    }
}
