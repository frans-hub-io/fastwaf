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

/// Conditions on the place of a client; it must meet all of them, and an empty list is none. A
/// client without a known country has `ZZ`, one without a known network 0. The lists are sorted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaceConditions {
    /// In one of these countries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub countries: Vec<Country>,
    /// In none of these countries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_countries: Vec<Country>,
    /// In one of these autonomous systems.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asns: Vec<u32>,
    /// In none of these autonomous systems.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_asns: Vec<u32>,
}

impl PlaceConditions {
    /// The conditions with sorted lists; an error names what is wrong with them.
    pub fn new(
        countries: &[String],
        not_countries: &[String],
        mut asns: Vec<u32>,
        mut not_asns: Vec<u32>,
    ) -> Result<Self, String> {
        let codes = |list: &[String]| -> Result<Vec<Country>, String> {
            let mut out = list
                .iter()
                .map(|c| c.parse())
                .collect::<Result<Vec<_>, _>>()?;
            out.sort_unstable();
            Ok(out)
        };
        asns.sort_unstable();
        not_asns.sort_unstable();
        let c = PlaceConditions {
            countries: codes(countries)?,
            not_countries: codes(not_countries)?,
            asns,
            not_asns,
        };
        if !c.usable() {
            return Err("there is no condition".to_owned());
        }
        Ok(c)
    }

    /// Whether there is a condition and every list is sorted.
    pub fn usable(&self) -> bool {
        let empty = self.countries.is_empty()
            && self.not_countries.is_empty()
            && self.asns.is_empty()
            && self.not_asns.is_empty();
        !empty
            && self.countries.is_sorted()
            && self.not_countries.is_sorted()
            && self.asns.is_sorted()
            && self.not_asns.is_sorted()
    }

    /// Whether a client at `place` meets the conditions.
    pub fn matches(&self, place: ClientGeo) -> bool {
        fn one_of<T: Ord>(list: &[T], v: &T) -> bool {
            list.is_empty() || list.binary_search(v).is_ok()
        }
        let country = place.country.unwrap_or(Country::UNKNOWN);
        let asn = place.asn.unwrap_or(0);
        one_of(&self.countries, &country)
            && one_of(&self.asns, &asn)
            && self.not_countries.binary_search(&country).is_err()
            && self.not_asns.binary_search(&asn).is_err()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditions_match_all_together_and_know_unknown_places() {
        let of = |c: &[&str], nc: &[&str], a: &[u32], na: &[u32]| {
            let own = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
            PlaceConditions::new(&own(c), &own(nc), a.to_vec(), na.to_vec())
        };
        let at = |c: &str, asn| ClientGeo {
            country: c.parse().ok(),
            asn,
        };
        let home = of(&[], &["ZZ", "UA"], &[], &[]).unwrap();
        assert!(home.matches(at("PL", None)));
        assert!(!home.matches(at("UA", None)) && !home.matches(ClientGeo::default()));
        let hosting = of(&["UA"], &[], &[64500, 64496], &[]).unwrap();
        assert!(hosting.matches(at("UA", Some(64496))));
        assert!(!hosting.matches(at("UA", None)) && !hosting.matches(at("PL", Some(64496))));
        assert!(of(&[], &[], &[], &[0]).unwrap().matches(at("PL", Some(1))));
        assert!(of(&[], &[], &[], &[]).is_err() && of(&["ua"], &[], &[], &[]).is_err());
        assert_eq!(
            serde_json::to_string(&home).unwrap(),
            r#"{"notCountries":["UA","ZZ"]}"#
        );
    }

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
