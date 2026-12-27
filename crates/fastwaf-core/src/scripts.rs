//! The scripts of the pages that `pageScripts` watches, as the answers of the backend carried
//! them. The list is bounded and lives in the memory of the process.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use serde::{Deserialize, Serialize};

/// Scripts of one page entry.
const PER_PAGE: usize = 128;
/// Scripts of a process.
const ROOM: usize = 4096;

/// A script on the pages of one entry of a policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageScript {
    /// The policy, the most specific one of the route.
    pub policy: String,
    /// Entry of `pageScripts.pages` that has the page.
    pub page: String,
    /// The address without its query, or `sha256-...` of an inline script.
    pub source: String,
    /// Name of the entry of `pageScripts.scripts` that allows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The page names the hash of the script, so the browser refuses a changed one.
    #[serde(default)]
    pub integrity: bool,
    /// Pages that had it.
    pub pages: u64,
    /// First time, Unix milliseconds.
    pub first_seen_ms: u64,
    /// Last time, Unix milliseconds.
    pub last_seen_ms: u64,
}

/// Scripts as JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptListing {
    /// Scripts by policy, page and source.
    pub scripts: Vec<PageScript>,
    /// Scripts that were not recorded because there was no room.
    #[serde(default)]
    pub dropped: u64,
}

/// The scripts of a process or of several.
#[derive(Clone, Debug, Default)]
pub struct Scripts {
    seen: BTreeMap<(String, String), BTreeMap<String, PageScript>>,
    used: usize,
    dropped: u64,
}

impl Scripts {
    /// Adds a script. What the newest page says about its name and integrity stays.
    pub fn record(&mut self, s: PageScript) {
        let key = (s.policy.clone(), s.page.clone());
        if let Some(old) = self.seen.get_mut(&key).and_then(|p| p.get_mut(&s.source)) {
            if s.last_seen_ms >= old.last_seen_ms {
                old.name = s.name;
                old.integrity = s.integrity;
                old.last_seen_ms = s.last_seen_ms;
            }
            old.first_seen_ms = old.first_seen_ms.min(s.first_seen_ms);
            old.pages = old.pages.saturating_add(s.pages);
            return;
        }
        let page = self.seen.entry(key).or_default();
        if self.used >= ROOM || page.len() >= PER_PAGE {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.used += 1;
        page.insert(s.source.clone(), s);
    }

    /// Adds the scripts of another process.
    pub fn extend(&mut self, l: ScriptListing) {
        self.dropped = self.dropped.saturating_add(l.dropped);
        for s in l.scripts {
            self.record(s);
        }
    }

    /// Everything that was recorded.
    pub fn listing(&self) -> ScriptListing {
        ScriptListing {
            scripts: self
                .seen
                .values()
                .flat_map(|p| p.values().cloned())
                .collect(),
            dropped: self.dropped,
        }
    }
}

fn process() -> &'static Mutex<Scripts> {
    static S: OnceLock<Mutex<Scripts>> = OnceLock::new();
    S.get_or_init(Mutex::default)
}

/// Adds the scripts of a page to those of this process.
pub fn record(all: Vec<PageScript>) {
    let mut scripts = process().lock().unwrap_or_else(PoisonError::into_inner);
    for s in all {
        scripts.record(s);
    }
}

/// The scripts of this process.
pub fn listing() -> ScriptListing {
    process()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .listing()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn script(source: &str, at: u64, name: Option<&str>) -> PageScript {
        PageScript {
            policy: "shop/checkout".into(),
            page: "/checkout".into(),
            source: source.into(),
            name: name.map(str::to_owned),
            pages: 1,
            first_seen_ms: at,
            last_seen_ms: at,
            ..PageScript::default()
        }
    }

    #[test]
    fn scripts_are_counted_once_and_bounded() {
        let mut s = Scripts::default();
        s.record(script("https://a.example/x.js", 5, None));
        s.record(script("https://a.example/x.js", 9, Some("a")));
        s.record(script("https://a.example/x.js", 7, None));
        let l = s.listing();
        let one = &l.scripts[0];
        assert_eq!((one.pages, one.name.as_deref()), (3, Some("a")));
        assert_eq!((one.first_seen_ms, one.last_seen_ms), (5, 9));
        for i in 0..PER_PAGE + 5 {
            s.record(script(&format!("sha256-{i}"), 1, None));
        }
        let l = s.listing();
        assert_eq!((l.scripts.len(), l.dropped), (PER_PAGE, 6));
        let mut both = Scripts::default();
        both.extend(l.clone());
        both.extend(l);
        assert_eq!(both.listing().scripts[0].pages, 6);
        assert_eq!(both.listing().dropped, 12);
    }
}
