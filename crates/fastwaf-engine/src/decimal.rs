//! Exact decimal numbers for schema checks (ADR-04: no floats).
//!
//! JSON numbers are kept as text in the IR and in the request; bounds, `multipleOf`, `enum`
//! and `uniqueItems` compare them exactly, so `1`, `1.0` and `10e-1` are equal and
//! `0.30000000000000001` is greater than `0.3`.

use std::cmp::Ordering;

/// Largest absolute exponent kept; larger exponents saturate (numbers are already bounded by
/// the configured number length, so only exponents written with many digits saturate).
const EXP_LIMIT: i64 = 1 << 60;

/// A normalized decimal: `(-1)^neg × digits × 10^exp`, `digits` without leading or trailing
/// zeros; zero has empty `digits`, `exp == 0` and `neg == false`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Decimal {
    neg: bool,
    digits: Box<[u8]>,
    exp: i64,
}

impl Decimal {
    /// Parses a JSON number (`-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`).
    pub fn parse(text: &str) -> Option<Self> {
        if !fastwaf_ir::is_lexical_number(text) {
            return None;
        }
        let b = text.as_bytes();
        let mut i = 0;
        let neg = b.first() == Some(&b'-');
        if neg {
            i += 1;
        }
        let mut digits: Vec<u8> = Vec::with_capacity(b.len());
        while let Some(&c) = b.get(i) {
            if c.is_ascii_digit() {
                digits.push(c - b'0');
                i += 1;
            } else {
                break;
            }
        }
        let mut frac_len: i64 = 0;
        if b.get(i) == Some(&b'.') {
            i += 1;
            while let Some(&c) = b.get(i) {
                if c.is_ascii_digit() {
                    digits.push(c - b'0');
                    frac_len += 1;
                    i += 1;
                } else {
                    break;
                }
            }
        }
        let mut exp: i64 = 0;
        if matches!(b.get(i), Some(b'e' | b'E')) {
            i += 1;
            let mut eneg = false;
            match b.get(i) {
                Some(b'-') => {
                    eneg = true;
                    i += 1;
                }
                Some(b'+') => i += 1,
                _ => {}
            }
            while let Some(&c) = b.get(i) {
                exp = exp
                    .saturating_mul(10)
                    .saturating_add(i64::from(c - b'0'))
                    .min(EXP_LIMIT);
                i += 1;
            }
            if eneg {
                exp = -exp;
            }
        }
        Some(Self::from_parts(neg, digits, exp.saturating_sub(frac_len)))
    }

    fn from_parts(neg: bool, mut digits: Vec<u8>, mut exp: i64) -> Self {
        let lead = digits.iter().take_while(|d| **d == 0).count();
        digits.drain(..lead);
        while digits.last() == Some(&0) {
            digits.pop();
            exp = exp.saturating_add(1);
        }
        if digits.is_empty() {
            return Decimal {
                neg: false,
                digits: Box::new([]),
                exp: 0,
            };
        }
        Decimal {
            neg,
            digits: digits.into_boxed_slice(),
            exp: exp.clamp(-EXP_LIMIT, EXP_LIMIT),
        }
    }

    /// True for zero.
    pub fn is_zero(&self) -> bool {
        self.digits.is_empty()
    }

    /// True when the value has no fractional part (JSON Schema `integer`).
    pub fn is_integer(&self) -> bool {
        self.is_zero() || self.exp >= 0
    }

    /// True for values below zero.
    pub fn is_negative(&self) -> bool {
        self.neg
    }

    /// Number of significant digits.
    pub fn significant_digits(&self) -> usize {
        self.digits.len()
    }

    /// Approximate size in bytes, used for capture budgets.
    pub fn weight(&self) -> usize {
        self.digits.len() + 9
    }

    fn cmp_magnitude(&self, other: &Self) -> Ordering {
        match (self.is_zero(), other.is_zero()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        let adj_a = self.exp.saturating_add(self.digits.len() as i64);
        let adj_b = other.exp.saturating_add(other.digits.len() as i64);
        if adj_a != adj_b {
            return adj_a.cmp(&adj_b);
        }
        for i in 0..self.digits.len().max(other.digits.len()) {
            let a = self.digits.get(i).copied().unwrap_or(0);
            let b = other.digits.get(i).copied().unwrap_or(0);
            if a != b {
                return a.cmp(&b);
            }
        }
        Ordering::Equal
    }

    /// True when `self` is a multiple of `m` (`m > 0`, at most
    /// [`Decimal::MAX_MULTIPLE_DIGITS`] significant digits; otherwise false).
    pub fn is_multiple_of(&self, m: &Decimal) -> bool {
        if self.is_zero() {
            return true;
        }
        if m.is_zero() || m.neg || m.digits.len() > Self::MAX_MULTIPLE_DIGITS {
            return false;
        }
        if self.exp < m.exp {
            return false;
        }
        let b = digits_to_u128(&m.digits);
        let mut r: u128 = 0;
        for d in self.digits.iter() {
            r = (r * 10 + u128::from(*d)) % b;
        }
        let k = self.exp.saturating_sub(m.exp);
        let scale = pow_mod(10 % b, k as u64, b);
        mul_mod(r, scale, b) == 0
    }

    /// Largest number of significant digits of a `multipleOf` value.
    pub const MAX_MULTIPLE_DIGITS: usize = 36;
}

impl PartialOrd for Decimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Decimal {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.neg, other.neg) {
            (false, true) => Ordering::Greater,
            (true, false) => Ordering::Less,
            (false, false) => self.cmp_magnitude(other),
            (true, true) => other.cmp_magnitude(self),
        }
    }
}

fn digits_to_u128(d: &[u8]) -> u128 {
    d.iter().fold(0_u128, |acc, x| acc * 10 + u128::from(*x))
}

fn mul_mod(a: u128, b: u128, m: u128) -> u128 {
    if m <= 1 {
        return 0;
    }
    let mut result: u128 = 0;
    let a = a % m;
    for bit in (0..128).rev() {
        result = (result << 1) % m;
        if (b >> bit) & 1 == 1 {
            result = (result + a) % m;
        }
    }
    result
}

fn pow_mod(mut base: u128, mut exp: u64, m: u128) -> u128 {
    if m <= 1 {
        return 0;
    }
    let mut result: u128 = 1;
    while exp > 0 {
        if exp & 1 == 1 {
            result = mul_mod(result, base, m);
        }
        base = mul_mod(base, base, m);
        exp >>= 1;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Decimal {
        Decimal::parse(s).unwrap()
    }

    #[test]
    fn equality_and_order() {
        assert_eq!(d("1"), d("1.0"));
        assert_eq!(d("1"), d("10e-1"));
        assert_eq!(d("0"), d("-0.0"));
        assert_eq!(d("100"), d("1e2"));
        assert!(d("0.30000000000000001") > d("0.3"));
        assert!(d("-2") < d("-1.5"));
        assert!(d("-0.001") < d("0"));
        assert!(d("12") > d("9.99"));
        assert!(d("1e400") > d("9e399"));
        assert!(Decimal::parse("01").is_none());
    }

    #[test]
    fn integers() {
        assert!(d("1.0").is_integer());
        assert!(d("1e3").is_integer());
        assert!(!d("1.5").is_integer());
        assert!(!d("15e-1").is_integer());
        assert!(d("150e-1").is_integer());
    }

    #[test]
    fn multiple_of() {
        assert!(d("10").is_multiple_of(&d("5")));
        assert!(!d("11").is_multiple_of(&d("5")));
        assert!(d("1.5").is_multiple_of(&d("0.5")));
        assert!(!d("1.55").is_multiple_of(&d("0.5")));
        assert!(d("0.3").is_multiple_of(&d("0.1")));
        assert!(!d("1e30").is_multiple_of(&d("7")));
        assert!(d("1e30").is_multiple_of(&d("2.5e3")));
        assert!(d("7e1000000000").is_multiple_of(&d("7")));
        assert!(!d("1e1000000000").is_multiple_of(&d("3")));
        assert!(d("-9").is_multiple_of(&d("3")));
    }
}
