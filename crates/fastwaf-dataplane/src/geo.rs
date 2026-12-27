//! Country and network of client addresses, from databases in the MMDB format that the operator
//! mounts. Both are read into memory and read again when the file changes. Without a database,
//! or with one that does not load, addresses have no country or network; policies decide what
//! that means.

use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use fastwaf_core::{ClientGeo, Country};
use serde::{Deserialize, Serialize};

use crate::metrics::Metrics;

/// Largest database file.
const MAX_BYTES: u64 = 512 * 1024 * 1024;

/// `geo`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct GeoConfig {
    /// Database with the country of an address.
    pub country_database: Option<PathBuf>,
    /// Database with the autonomous system number of an address; may be the same file.
    pub network_database: Option<PathBuf>,
    /// How often the files are checked for a change.
    pub reload_seconds: u64,
}

impl Default for GeoConfig {
    fn default() -> Self {
        GeoConfig {
            country_database: None,
            network_database: None,
            reload_seconds: 60,
        }
    }
}

type Reader = maxminddb::Reader<Vec<u8>>;

/// The fields of the common databases that name a country.
#[derive(Deserialize)]
struct CountryRecord {
    country: Option<CountryField>,
    country_code: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CountryField {
    Object { iso_code: Option<String> },
    Text(String),
}

/// The fields of the common databases that name an autonomous system.
#[derive(Deserialize)]
struct NetworkRecord {
    autonomous_system_number: Option<u32>,
    asn: Option<AsnField>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AsnField {
    Number(u32),
    Text(String),
}

/// One file and what is loaded from it.
#[derive(Default)]
struct Database {
    path: Option<PathBuf>,
    reader: ArcSwapOption<Reader>,
}

/// Answers that are kept; a power of two.
const KEPT: usize = 4096;

/// The last answers, one per slot, so that a client with many requests does not have its
/// record decoded for each of them.
struct Recent {
    slots: Box<[Mutex<Option<Answer>>]>,
    hasher: RandomState,
    /// Counts the loads of databases: an answer of an earlier one is not used.
    load: AtomicU64,
}

#[derive(Clone, Copy)]
struct Answer {
    ip: IpAddr,
    load: u64,
    geo: ClientGeo,
}

impl Default for Recent {
    fn default() -> Self {
        Recent {
            slots: (0..KEPT).map(|_| Mutex::default()).collect(),
            hasher: RandomState::new(),
            load: AtomicU64::new(0),
        }
    }
}

impl Recent {
    fn get(&self, ip: IpAddr, find: impl FnOnce() -> ClientGeo) -> ClientGeo {
        // Before the databases are read: an answer that a load overtakes is then an old one.
        let load = self.load.load(Ordering::Acquire);
        let at = usize::try_from(self.hasher.hash_one(ip) % KEPT as u64).unwrap_or(0);
        let slot = &self.slots[at];
        let kept = *slot.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(a) = kept.filter(|a| a.ip == ip && a.load == load) {
            return a.geo;
        }
        let geo = find();
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(Answer { ip, load, geo });
        geo
    }

    fn forget(&self) {
        self.load.fetch_add(1, Ordering::Release);
    }
}

/// The loaded databases.
#[derive(Default)]
pub struct GeoDatabases {
    country: Database,
    network: Database,
    recent: Recent,
}

impl std::fmt::Debug for GeoDatabases {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeoDatabases")
            .field("country", &self.country.path)
            .field("network", &self.network.path)
            .finish_non_exhaustive()
    }
}

/// Changes when the file is replaced, also through a symbolic link of a volume.
type Stamp = Option<(PathBuf, u64, Option<SystemTime>)>;

fn stamp(path: &Path) -> Stamp {
    let real = std::fs::canonicalize(path).ok()?;
    let m = std::fs::metadata(&real).ok()?;
    Some((real, m.len(), m.modified().ok()))
}

fn read(path: &Path) -> Result<Reader, String> {
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if size > MAX_BYTES {
        return Err(format!("the file has {size} bytes, more than {MAX_BYTES}"));
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    Reader::from_source(bytes).map_err(|e| e.to_string())
}

impl Database {
    fn load(&self, name: &'static str, metrics: &Metrics) {
        let Some(path) = &self.path else { return };
        match read(path) {
            Ok(r) => {
                let built = r
                    .metadata()
                    .build_time()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .and_then(|d| i64::try_from(d.as_secs()).ok());
                tracing::info!(
                    database = name,
                    kind = r.metadata().database_type.as_str(),
                    built,
                    "loaded an address database"
                );
                metrics.geo_database(name, built.unwrap_or(1));
                self.reader.store(Some(Arc::new(r)));
            }
            Err(error) => {
                let kept = self.reader.load().is_some();
                if !kept {
                    metrics.geo_database(name, 0);
                }
                tracing::error!(database = name, path = %path.display(), error, kept, "an address database does not load");
            }
        }
    }
}

impl GeoDatabases {
    /// Loads the databases of `cfg` and, inside a tokio runtime, follows their changes until
    /// the value is dropped.
    pub fn start(cfg: &GeoConfig, metrics: Arc<Metrics>) -> Arc<Self> {
        let database = |path: &Option<PathBuf>| Database {
            path: path.clone(),
            reader: ArcSwapOption::empty(),
        };
        let this = Arc::new(GeoDatabases {
            country: database(&cfg.country_database),
            network: database(&cfg.network_database),
            recent: Recent::default(),
        });
        let seen = this.stamps();
        this.load([true, true], &metrics);
        if this.enabled()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let every = Duration::from_secs(cfg.reload_seconds.max(1));
            runtime.spawn(follow(Arc::downgrade(&this), metrics, every, seen));
        }
        this
    }

    fn enabled(&self) -> bool {
        self.country.path.is_some() || self.network.path.is_some()
    }

    fn stamps(&self) -> [Stamp; 2] {
        [&self.country, &self.network].map(|d| d.path.as_deref().and_then(stamp))
    }

    fn load(&self, [country, network]: [bool; 2], metrics: &Metrics) {
        if country {
            self.country.load("country", metrics);
        }
        if network {
            self.network.load("network", metrics);
        }
        self.recent.forget();
    }

    /// Country and network of an address.
    pub fn lookup(&self, ip: Option<IpAddr>) -> ClientGeo {
        let Some(ip) = ip.filter(|_| self.enabled()).map(|ip| ip.to_canonical()) else {
            return ClientGeo::default();
        };
        self.recent.get(ip, || self.find(ip))
    }

    fn find(&self, ip: IpAddr) -> ClientGeo {
        ClientGeo {
            country: self.country.reader.load().as_deref().and_then(|r| {
                let r: CountryRecord = r.lookup(ip).ok()?.decode().ok()??;
                let code = match r.country {
                    Some(CountryField::Object { iso_code: Some(c) }) => Some(c),
                    Some(CountryField::Text(c)) if c.len() == 2 => Some(c),
                    _ => r.country_code,
                };
                code?.parse::<Country>().ok()
            }),
            asn: self.network.reader.load().as_deref().and_then(|r| {
                let r: NetworkRecord = r.lookup(ip).ok()?.decode().ok()??;
                r.autonomous_system_number.or(match r.asn {
                    Some(AsnField::Number(n)) => Some(n),
                    Some(AsnField::Text(t)) => {
                        t.strip_prefix("AS").unwrap_or(&t).parse::<u32>().ok()
                    }
                    None => None,
                })
            }),
        }
    }
}

async fn follow(
    databases: Weak<GeoDatabases>,
    metrics: Arc<Metrics>,
    every: Duration,
    mut seen: [Stamp; 2],
) {
    loop {
        tokio::time::sleep(every).await;
        let Some(this) = databases.upgrade() else {
            return;
        };
        let metrics = Arc::clone(&metrics);
        let before = seen.clone();
        // Reading and checking a large file takes a while.
        let checked = tokio::task::spawn_blocking(move || {
            let now = this.stamps();
            this.load([now[0] != before[0], now[1] != before[1]], &metrics);
            now
        });
        match checked.await {
            Ok(now) => seen = now,
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastwaf_testkit::mmdb::{Value, database};

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("fastwaf-geo-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn text(v: &str) -> Value {
        Value::Text(v.into())
    }

    fn map(fields: &[(&str, Value)]) -> Value {
        Value::Map(
            fields
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect(),
        )
    }

    fn at(db: &GeoDatabases, ip: &str) -> (Option<String>, Option<u32>) {
        let g = db.lookup(ip.parse().ok());
        (g.country.map(|c| c.to_string()), g.asn)
    }

    #[test]
    fn the_layouts_of_the_common_databases_are_read() {
        let dir = Dir::new("layouts");
        let path = dir.0.join("all.mmdb");
        std::fs::write(
            &path,
            database(&[
                (
                    "198.51.100.0/24",
                    map(&[
                        ("country", map(&[("iso_code", text("UA"))])),
                        ("autonomous_system_number", Value::Number(64496)),
                    ]),
                ),
                (
                    "203.0.113.0/25",
                    map(&[("country_code", text("PL")), ("asn", text("AS64500"))]),
                ),
                (
                    "2001:db8::/32",
                    map(&[("country", text("DE")), ("asn", Value::Number(64511))]),
                ),
                (
                    "192.0.2.0/24",
                    map(&[("country", text("Nowhere")), ("asn", text("none"))]),
                ),
            ]),
        )
        .unwrap();
        let r = read(&path).unwrap_or_else(|e| panic!("{e}"));
        r.verify().unwrap_or_else(|e| panic!("{e}"));
        let db = GeoDatabases::start(
            &GeoConfig {
                country_database: Some(path.clone()),
                network_database: Some(path),
                ..GeoConfig::default()
            },
            Arc::new(Metrics::new("community")),
        );
        assert_eq!(at(&db, "198.51.100.9"), (Some("UA".into()), Some(64496)));
        assert_eq!(
            at(&db, "::ffff:198.51.100.9"),
            (Some("UA".into()), Some(64496))
        );
        assert_eq!(at(&db, "203.0.113.1"), (Some("PL".into()), Some(64500)));
        assert_eq!(at(&db, "203.0.113.200"), (None, None));
        assert_eq!(at(&db, "2001:db8::1"), (Some("DE".into()), Some(64511)));
        assert_eq!(at(&db, "192.0.2.1"), (None, None));
        assert_eq!(db.lookup(None), ClientGeo::default());
    }

    #[test]
    fn an_answer_is_kept_until_the_next_load() {
        let recent = Recent::default();
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        let of = |asn| ClientGeo {
            country: None,
            asn: Some(asn),
        };
        assert_eq!(recent.get(ip, || of(1)).asn, Some(1));
        assert_eq!(recent.get(ip, || of(2)).asn, Some(1));
        recent.forget();
        // A load during the search makes its answer an old one.
        let overtaken = recent.get(ip, || {
            recent.forget();
            of(3)
        });
        assert_eq!(overtaken.asn, Some(3));
        assert_eq!(recent.get(ip, || of(4)).asn, Some(4));
        // Addresses that share a slot do not get each other's answer.
        for n in 0..20_000_u32 {
            let ip = IpAddr::from(n.to_be_bytes());
            assert_eq!(recent.get(ip, || of(n)).asn, Some(n));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_changed_file_is_loaded_and_a_broken_one_is_not() {
        let dir = Dir::new("reload");
        let path = dir.0.join("country.mmdb");
        let write = |code: &str| {
            let new = dir.0.join("new");
            std::fs::write(
                &new,
                database(&[("198.51.100.0/24", map(&[("country_code", text(code))]))]),
            )
            .unwrap();
            std::fs::rename(new, &path).unwrap();
        };
        let db = GeoDatabases::start(
            &GeoConfig {
                country_database: Some(path.clone()),
                ..GeoConfig::default()
            },
            Arc::new(Metrics::new("community")),
        );
        let country = || at(&db, "198.51.100.1").0;
        assert_eq!(country(), None);
        write("UA");
        wait(|| country().as_deref() == Some("UA")).await;
        std::fs::write(&path, b"half a file").unwrap();
        tokio::time::sleep(Duration::from_secs(150)).await;
        assert_eq!(country().as_deref(), Some("UA"));
        write("PL");
        wait(|| country().as_deref() == Some("PL")).await;
    }

    async fn wait(done: impl Fn() -> bool) {
        for _ in 0..100 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        panic!("the change was not loaded");
    }
}
