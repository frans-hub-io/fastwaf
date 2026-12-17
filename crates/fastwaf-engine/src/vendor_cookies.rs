//! Well-known third-party vendor cookies whose values signature rules do not inspect unless
//! `signatures.inspectVendorCookies` is set or the matched operation declares the cookie.
//!
//! These cookies are written and read by a vendor's script or edge service (bot managers,
//! analytics, consent strings), not by the protected application. Their values are opaque,
//! vendor-formatted blobs that look like shell or SQL syntax to CRS rules: the Akamai Bot
//! Manager sensor cookie `_abck` carries `~-1~` separators that CRS rule 932270 (Unix shell
//! expression) reads as tilde expansion, and Mixpanel stores URL-encoded JSON that rule 942550
//! (JSON-based SQL injection) matches. Only the values are skipped: cookie names, the raw
//! `Cookie` header for rules that read every header, OpenAPI validation and virtual patches
//! are unchanged.
//!
//! A name matches an entry exactly (cookie names are case-sensitive), or, for an entry with one
//! `*`, when it starts with the part before the `*` and ends with the part after it.

/// The built-in list: name pattern and the vendor that sets it.
pub const VENDOR_COOKIES: [(&str, &str); 9] = [
    ("_abck", "Akamai Bot Manager"),
    ("ak_bmsc", "Akamai Bot Manager"),
    ("bm_sz", "Akamai Bot Manager"),
    ("bm_sv", "Akamai Bot Manager"),
    ("bm_mi", "Akamai Bot Manager"),
    ("mp_*_mixpanel", "Mixpanel"),
    ("usprivacy", "IAB US Privacy string"),
    ("anj", "Xandr (AppNexus)"),
    ("_parsely_*", "Parse.ly"),
];

/// True when `name` is on the built-in vendor cookie list.
pub fn is_vendor_cookie(name: &[u8]) -> bool {
    VENDOR_COOKIES.iter().any(|(pattern, _)| {
        let p = pattern.as_bytes();
        match pattern.find('*') {
            None => name == p,
            Some(i) => {
                let (prefix, suffix) = (&p[..i], &p[i + 1..]);
                name.len() >= prefix.len() + suffix.len()
                    && name.starts_with(prefix)
                    && name.ends_with(suffix)
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for n in [
            "_abck",
            "bm_sz",
            "ak_bmsc",
            "mp_0123456789abcdef_mixpanel",
            "mp__mixpanel",
            "usprivacy",
            "anj",
            "_parsely_slot_click",
            "_parsely_visitor",
        ] {
            assert!(is_vendor_cookie(n.as_bytes()), "{n}");
        }
        for n in [
            "_ABCK",
            "_abck2",
            "x_abck",
            "session",
            "JSESSIONID",
            "mp_mixpanel",
            "mp_x_mixpanel_",
            "_parsely",
            "us_privacy",
            "",
        ] {
            assert!(!is_vendor_cookie(n.as_bytes()), "{n}");
        }
    }
}
