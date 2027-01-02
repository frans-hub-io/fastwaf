//! What the client of the rule feed (`fastwaf feed sync`) saved after its last check.

use chrono::{DateTime, Utc};
use k8s_openapi::api::core::v1::ConfigMap;
use serde::Deserialize;

/// ConfigMap with the state of the client, in the release namespace.
pub const FEED_STATE_CONFIG_MAP: &str = "fastwaf-feed-state";
/// Its key.
pub const FEED_STATE_KEY: &str = "state.json";

/// The part of the state that the controller reports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FeedReport {
    /// The last check without a problem.
    pub succeeded_at: Option<DateTime<Utc>>,
    /// Problems of the last check.
    pub problems: Vec<String>,
}

impl FeedReport {
    /// Reads the ConfigMap; empty before the first check.
    pub fn of(cm: &ConfigMap) -> Self {
        let text = cm.data.as_ref().and_then(|d| d.get(FEED_STATE_KEY));
        match text.map(|t| serde_json::from_str(t)) {
            None => FeedReport::default(),
            Some(Ok(r)) => r,
            Some(Err(e)) => FeedReport {
                succeeded_at: None,
                problems: vec![format!("the saved state is not readable: {e}")],
            },
        }
    }

    /// Time of the last check without a problem as seconds since 1970; 0 when there was none.
    pub fn last_success(&self) -> i64 {
        self.succeeded_at.map_or(0, |t| t.timestamp())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn saved(text: &str) -> FeedReport {
        FeedReport::of(&ConfigMap {
            data: Some(BTreeMap::from([(FEED_STATE_KEY.into(), text.into())])),
            ..ConfigMap::default()
        })
    }

    #[test]
    fn reads_the_saved_state() {
        assert_eq!(FeedReport::of(&ConfigMap::default()), FeedReport::default());
        assert_eq!(FeedReport::default().last_success(), 0);
        let r = saved(r#"{"sequence":7,"succeededAt":"1970-01-01T00:01:00Z","problems":["x"]}"#);
        assert_eq!((r.last_success(), r.problems.len()), (60, 1));
        assert_eq!(saved("no json").problems.len(), 1);
    }
}
