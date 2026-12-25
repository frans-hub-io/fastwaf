//! ADR-19: one glue object for several targets whose effective policies differ.

use fastwaf_ir::BodyMode;

use crate::types::GlueSettings;

impl GlueSettings {
    /// The strictest union of the settings of every route rule a glue object covers (ADR-19).
    /// The data plane still applies each rule's own effective policy; the union only makes sure
    /// the gateway sends enough and never fails open for a rule that must fail closed:
    ///
    /// | Field | Union |
    /// |---|---|
    /// | `fail_open` | open only if every rule is open |
    /// | `message_timeout` | longest |
    /// | `body_mode` | `BufferedPartial` if any rule buffers (inspect before forwarding), else `Streamed` |
    /// | `max_body_bytes`, `max_response_body_bytes` | largest |
    /// | `request_body`, `response_headers`, `response_body` | any |
    /// | `shadow` | only if every rule is shadow (otherwise inline monitor where shadow rules are) |
    ///
    /// `None` for an empty input.
    pub fn strictest_union<'a, I>(settings: I) -> Option<GlueSettings>
    where
        I: IntoIterator<Item = &'a GlueSettings>,
    {
        let mut it = settings.into_iter();
        let mut acc = it.next()?.clone();
        for s in it {
            acc.fail_open &= s.fail_open;
            acc.message_timeout = acc.message_timeout.max(s.message_timeout);
            if s.body_mode == BodyMode::BufferedPartial {
                acc.body_mode = BodyMode::BufferedPartial;
            }
            acc.max_body_bytes = acc.max_body_bytes.max(s.max_body_bytes);
            acc.max_response_body_bytes =
                acc.max_response_body_bytes.max(s.max_response_body_bytes);
            acc.request_body |= s.request_body;
            acc.response_headers |= s.response_headers;
            acc.response_body |= s.response_body;
            acc.shadow &= s.shadow;
        }
        Some(acc)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn union_is_strictest() {
        let a = GlueSettings {
            fail_open: true,
            message_timeout: Duration::from_millis(100),
            body_mode: BodyMode::Streamed,
            max_body_bytes: 1024,
            request_body: false,
            response_headers: false,
            response_body: false,
            max_response_body_bytes: 0,
            shadow: true,
        };
        let b = GlueSettings {
            fail_open: false,
            message_timeout: Duration::from_millis(300),
            body_mode: BodyMode::BufferedPartial,
            max_body_bytes: 4096,
            request_body: true,
            response_headers: true,
            response_body: false,
            max_response_body_bytes: 0,
            shadow: false,
        };
        let u = GlueSettings::strictest_union([&a, &b]).unwrap();
        assert!(!u.fail_open);
        assert_eq!(u.message_timeout, Duration::from_millis(300));
        assert_eq!(u.body_mode, BodyMode::BufferedPartial);
        assert_eq!(u.max_body_bytes, 4096);
        assert!(u.request_body);
        assert!(u.response_headers);
        assert!(!u.response_body);
        assert!(!u.shadow);
        assert_eq!(GlueSettings::strictest_union([&b, &a]).unwrap(), u);
    }

    #[test]
    fn union_keeps_open_and_shadow_when_all_agree() {
        let a = GlueSettings {
            fail_open: true,
            shadow: true,
            body_mode: BodyMode::Streamed,
            request_body: false,
            ..GlueSettings::default()
        };
        let u = GlueSettings::strictest_union([&a, &a.clone()]).unwrap();
        assert!(u.fail_open);
        assert!(u.shadow);
        assert_eq!(u.body_mode, BodyMode::Streamed);
        assert!(!u.request_body);
        assert!(GlueSettings::strictest_union(std::iter::empty()).is_none());
    }
}
