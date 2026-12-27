//! The JA4 fingerprint of a TLS client.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

const LEN: usize = 36;

/// A JA4 fingerprint, such as `t13d1516h2_8daaf6152771_e5627efa2ab1`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Ja4([u8; LEN]);

impl Ja4 {
    /// The fingerprint as text.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl FromStr for Ja4 {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex = |b: &[u8]| b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
        <[u8; LEN]>::try_from(s.as_bytes())
            .ok()
            .filter(|b| {
                b[..10].iter().all(u8::is_ascii_alphanumeric)
                    && b[10] == b'_'
                    && hex(&b[11..23])
                    && b[23] == b'_'
                    && hex(&b[24..])
            })
            .map(Ja4)
            .ok_or_else(|| {
                format!(
                    "{:?} is not a JA4 fingerprint",
                    s.chars().take(LEN).collect::<String>()
                )
            })
    }
}

impl TryFrom<String> for Ja4 {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<Ja4> for String {
    fn from(j: Ja4) -> String {
        j.as_str().to_owned()
    }
}

impl fmt::Display for Ja4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for Ja4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ja4({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_whole_fingerprints_parse() {
        let text = "t13d1516h2_8daaf6152771_e5627efa2ab1";
        let j: Ja4 = text.parse().unwrap();
        assert_eq!(j.to_string(), text);
        assert_eq!(serde_json::to_string(&j).unwrap(), format!("{text:?}"));
        for bad in [
            "",
            "t13d1516h2",
            "t13d1516h2_8DAAF6152771_e5627efa2ab1",
            "t13d1516h2-8daaf6152771-e5627efa2ab1",
            "t13d1516h2_8daaf6152771_e5627efa2ab1a",
        ] {
            assert!(bad.parse::<Ja4>().is_err(), "{bad}");
        }
    }
}
