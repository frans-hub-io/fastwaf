//! Country and network of a client address, looked up by the data plane in databases the
//! operator supplies.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A two-letter country code (ISO 3166-1), upper case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Country([u8; 2]);

impl Country {
    /// `ZZ`: an address the database has no country for, such as a private one.
    pub const UNKNOWN: Country = Country(*b"ZZ");

    /// The code.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("ZZ")
    }
}

impl FromStr for Country {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match *s.as_bytes() {
            [a, b] if a.is_ascii_uppercase() && b.is_ascii_uppercase() => Ok(Country([a, b])),
            _ => Err(format!(
                "{:?} is not a two-letter country code in upper case",
                s.chars().take(16).collect::<String>()
            )),
        }
    }
}

impl TryFrom<String> for Country {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<Country> for String {
    fn from(c: Country) -> String {
        c.as_str().to_owned()
    }
}

impl fmt::Display for Country {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a client address belongs. Empty without a database or an entry in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClientGeo {
    /// Country.
    pub country: Option<Country>,
    /// Number of the autonomous system that announces the address.
    pub asn: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn country_codes_are_two_upper_case_letters() {
        let c: Country = "UA".parse().unwrap();
        assert_eq!(serde_json::to_string(&c).unwrap(), "\"UA\"");
        assert_eq!(serde_json::from_str::<Country>("\"UA\"").unwrap(), c);
        for bad in ["", "U", "ua", "UKR", "U1", "\u{404}"] {
            assert!(bad.parse::<Country>().is_err(), "{bad}");
        }
    }
}
