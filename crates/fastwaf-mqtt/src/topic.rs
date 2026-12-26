//! Topic names and topic filters (MQTT 3.1.1 §4.7, MQTT 5 §4.7 and §4.8.2).

use crate::error::MqttError;
use crate::types::Limits;

fn check_size(s: &str, limits: &Limits) -> Result<(), MqttError> {
    if s.len() > usize::from(limits.max_topic_len) {
        return Err(MqttError::Limit("topic length"));
    }
    let levels = s.bytes().filter(|b| *b == b'/').count() + 1;
    if levels > usize::from(limits.max_topic_levels) {
        return Err(MqttError::Limit("topic levels"));
    }
    Ok(())
}

/// Checks a non-empty Topic Name: no wildcard characters [MQTT-3.3.2-2], within the caps.
pub(crate) fn check_name(s: &str, limits: &Limits) -> Result<(), MqttError> {
    if s.is_empty() {
        return Err(MqttError::Protocol("empty topic name [MQTT-4.7.3-1]"));
    }
    if s.contains(['+', '#']) {
        return Err(MqttError::Protocol(
            "wildcard in a topic name [MQTT-3.3.2-2]",
        ));
    }
    check_size(s, limits)
}

/// Checks the levels of a Topic Filter: `#` alone in the last level [MQTT-4.7.1-1] (v3.1.1
/// [MQTT-4.7.1-2]), `+` alone in its level [MQTT-4.7.1-2] (v3.1.1 [MQTT-4.7.1-3]).
fn check_levels(s: &str) -> Result<(), MqttError> {
    if s.is_empty() {
        return Err(MqttError::Malformed("empty topic filter [MQTT-4.7.3-1]"));
    }
    let mut levels = s.split('/').peekable();
    while let Some(level) = levels.next() {
        if level.contains('#') && (level != "#" || levels.peek().is_some()) {
            return Err(MqttError::Malformed("'#' not alone in the last level"));
        }
        if level.contains('+') && level != "+" {
            return Err(MqttError::Malformed("'+' not alone in its level"));
        }
    }
    Ok(())
}

/// Checks a Topic Filter, including the Shared Subscription form `$share/{ShareName}/{filter}`
/// (v5 §4.8.2: the ShareName is at least one character and has no `/`, `+` or `#`
/// [MQTT-4.8.2-1], [MQTT-4.8.2-2]). The shared form is checked in both versions, because
/// brokers (Mosquitto among them) accept it from MQTT 3.1.1 clients too.
pub(crate) fn check_filter(s: &str, limits: &Limits) -> Result<(), MqttError> {
    check_size(s, limits)?;
    if let Some(rest) = s.strip_prefix("$share/") {
        let Some((name, filter)) = rest.split_once('/') else {
            return Err(MqttError::Malformed(
                "shared subscription without a topic filter",
            ));
        };
        if name.is_empty() || name.contains(['+', '#']) {
            return Err(MqttError::Malformed("invalid share name"));
        }
        return check_levels(filter);
    }
    check_levels(s)
}

/// True for a Shared Subscription filter (`$share/...`).
pub(crate) fn is_shared(s: &str) -> bool {
    s.starts_with("$share/")
}

/// The filter that selects the messages: a Shared Subscription `$share/{ShareName}/{filter}`
/// selects what `{filter}` selects (v5 §4.8.2), and so does the `$queue/{filter}` form some
/// brokers accept. Policy is judged on this filter, so a share prefix cannot step around a
/// deny rule.
pub fn effective_filter(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix("$share/") {
        return rest.split_once('/').map_or(rest, |(_, f)| f);
    }
    s.strip_prefix("$queue/").unwrap_or(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mqtt_4_7_filters() {
        let l = Limits::default();
        for ok in [
            "#",
            "+",
            "a/#",
            "a/+/b",
            "+/+",
            "/",
            "a//b",
            "$SYS/#",
            "$share/g/a/#",
            "$share/g/#",
        ] {
            assert!(check_filter(ok, &l).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "a#",
            "a/#/b",
            "a/b#",
            "a+",
            "+a/b",
            "#/a",
            "$share/g",
            "$share//a",
            "$share/+/a",
            "$share/g/",
            "$share/g/a#",
        ] {
            assert!(check_filter(bad, &l).is_err(), "{bad}");
        }
        assert!(check_filter("$share/g/", &l).is_err());
    }

    #[test]
    fn mqtt_3_3_2_2_names_have_no_wildcards() {
        let l = Limits::default();
        assert!(check_name("a/b", &l).is_ok());
        assert!(check_name("a/+", &l).is_err());
        assert!(check_name("#", &l).is_err());
        assert!(check_name("", &l).is_err());
    }

    #[test]
    fn caps() {
        let l = Limits {
            max_topic_len: 8,
            max_topic_levels: 3,
            ..Limits::default()
        };
        assert!(check_name("a/b/c", &l).is_ok());
        assert_eq!(
            check_name("a/b/c/d", &l),
            Err(MqttError::Limit("topic levels"))
        );
        assert_eq!(
            check_name("abcdefghi", &l),
            Err(MqttError::Limit("topic length"))
        );
    }

    #[test]
    fn v5_4_8_2_effective_filter() {
        assert_eq!(effective_filter("$share/g/secret/#"), "secret/#");
        assert_eq!(effective_filter("$queue/secret/#"), "secret/#");
        assert_eq!(effective_filter("a/b"), "a/b");
        assert!(is_shared("$share/g/a"));
    }
}
