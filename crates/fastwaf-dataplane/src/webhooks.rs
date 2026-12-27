//! Shared secrets of webhook senders, from mounted Secrets.
//!
//! The directory has one directory per Secret with one file per key, as Kubernetes mounts them.
//! They are read again on a timer, so a new secret works without a restart.

use std::collections::HashMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use fastwaf_core::SecretValues;
use serde::{Deserialize, Serialize};

/// Largest value of a key.
const MAX_VALUE: u64 = 4096;
/// Most keys of all Secrets.
const MAX_KEYS: usize = 4096;

/// `webhooks`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct WebhooksConfig {
    /// Directory with the mounted Secrets; none without webhooks.
    pub directory: Option<PathBuf>,
    /// How often they are read again.
    pub reload_seconds: u64,
}

impl Default for WebhooksConfig {
    fn default() -> Self {
        WebhooksConfig {
            directory: None,
            reload_seconds: 30,
        }
    }
}

type Values = HashMap<String, HashMap<String, Arc<[u8]>>>;

/// The secrets as they were read last.
pub struct WebhookSecrets {
    values: ArcSwap<Values>,
}

impl SecretValues for WebhookSecrets {
    fn get(&self, secret: &str, key: &str) -> Option<Arc<[u8]>> {
        self.values.load().get(secret)?.get(key).cloned()
    }
}

/// Names of the entries of `dir`, without those that Kubernetes keeps for itself.
fn names(dir: &Path) -> std::io::Result<Vec<String>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir)? {
        if let Ok(name) = e?.file_name().into_string()
            && !name.starts_with("..")
        {
            out.push(name);
        }
    }
    Ok(out)
}

fn value(path: &Path) -> std::io::Result<Arc<[u8]>> {
    let mut bytes = Vec::new();
    let file = std::fs::File::open(path)?;
    file.take(MAX_VALUE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_VALUE {
        return Err(std::io::Error::other(format!(
            "more than {MAX_VALUE} bytes"
        )));
    }
    Ok(bytes.into())
}

fn read(dir: &Path) -> std::io::Result<Values> {
    let (mut out, mut count) = (Values::new(), 0);
    for secret in names(dir)? {
        let at = dir.join(&secret);
        let keys = match names(&at) {
            Ok(k) => k,
            Err(error) => {
                tracing::warn!(secret, %error, "webhook secret not read");
                continue;
            }
        };
        let mut values = HashMap::new();
        for key in keys {
            count += 1;
            if count > MAX_KEYS {
                return Err(std::io::Error::other(format!("more than {MAX_KEYS} keys")));
            }
            match value(&at.join(&key)) {
                Ok(v) => {
                    values.insert(key, v);
                }
                Err(error) => tracing::warn!(secret, key, %error, "webhook secret not read"),
            }
        }
        out.insert(secret, values);
    }
    Ok(out)
}

impl WebhookSecrets {
    /// Reads the secrets of `cfg` and, inside a tokio runtime, follows their changes until the
    /// value is dropped.
    pub fn start(cfg: &WebhooksConfig) -> Arc<Self> {
        let this = Arc::new(WebhookSecrets {
            values: ArcSwap::default(),
        });
        if let Some(dir) = &cfg.directory {
            this.load(dir);
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let every = Duration::from_secs(cfg.reload_seconds.max(1));
                runtime.spawn(follow(Arc::downgrade(&this), dir.clone(), every));
            }
        }
        this
    }

    /// Keeps what was there when the directory cannot be read.
    fn load(&self, dir: &Path) {
        match read(dir) {
            Ok(v) => self.values.store(Arc::new(v)),
            Err(error) => tracing::error!(%error, "webhook secrets not read"),
        }
    }
}

async fn follow(secrets: Weak<WebhookSecrets>, dir: PathBuf, every: Duration) {
    loop {
        tokio::time::sleep(every).await;
        let Some(this) = secrets.upgrade() else {
            return;
        };
        let dir = dir.clone();
        let read = tokio::task::spawn_blocking(move || this.load(&dir));
        if read.await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn secrets_are_read_as_kubernetes_mounts_them_and_followed() {
        let dir = std::env::temp_dir().join(format!("fastwaf-webhooks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let secret = dir.join("shop-webhooks");
        std::fs::create_dir_all(secret.join("..data")).unwrap();
        std::fs::write(secret.join("..data/stripe"), "one").unwrap();
        std::os::unix::fs::symlink("..data/stripe", secret.join("stripe")).unwrap();
        std::fs::write(secret.join("large"), vec![b'x'; 5000]).unwrap();
        let s = WebhookSecrets::start(&WebhooksConfig {
            directory: Some(dir.clone()),
            reload_seconds: 1,
        });
        let get = |key: &str| s.get("shop-webhooks", key).map(|v| v.to_vec());
        assert_eq!(get("stripe").as_deref(), Some(&b"one"[..]));
        assert_eq!(get("large"), None);
        assert_eq!(get("..data"), None);
        assert!(s.get("other", "stripe").is_none());

        std::fs::write(secret.join("..data/stripe"), "two").unwrap();
        for _ in 0..100 {
            if get("stripe").as_deref() == Some(b"two") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(get("stripe").as_deref(), Some(&b"two"[..]));
        std::fs::remove_dir_all(&dir).unwrap();
        s.load(&dir);
        assert!(get("stripe").is_some(), "kept");
    }
}
