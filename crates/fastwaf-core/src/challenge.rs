//! Keys that sign browser challenges.

use std::fmt;

/// The keys of the installation, the one that signs first. Every pod needs the same ones, or a
/// client that solved the challenge of one pod is asked again by the next.
#[derive(Clone, PartialEq, Eq)]
pub struct ChallengeKeys(Vec<Vec<u8>>);

impl ChallengeKeys {
    /// Shortest key in bytes.
    pub const MIN: usize = 32;
    /// Most keys at once.
    pub const MAX_KEYS: usize = 4;

    /// Keys from a file with one per line.
    pub fn from_lines(text: &[u8]) -> Result<Self, String> {
        let keys: Vec<Vec<u8>> = text
            .split(|b| *b == b'\n')
            .map(|l| l.trim_ascii().to_vec())
            .filter(|l| !l.is_empty())
            .collect();
        if keys.is_empty() || keys.len() > Self::MAX_KEYS {
            return Err(format!("needs 1 to {} keys, one per line", Self::MAX_KEYS));
        }
        if keys.iter().any(|k| k.len() < Self::MIN) {
            return Err(format!("a key has fewer than {} bytes", Self::MIN));
        }
        Ok(ChallengeKeys(keys))
    }

    /// One key of this process alone.
    pub fn of_process(key: [u8; 32]) -> Self {
        ChallengeKeys(vec![key.to_vec()])
    }

    /// The keys, the one that signs first.
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.0.iter().map(Vec::as_slice)
    }
}

impl fmt::Debug for ChallengeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChallengeKeys({})", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_come_one_per_line_and_are_not_printed() {
        let (a, b) = ("a".repeat(32), "b".repeat(40));
        let k = ChallengeKeys::from_lines(format!("{a}\r\n\n{b}\n").as_bytes()).unwrap();
        assert_eq!(k.iter().collect::<Vec<_>>(), [a.as_bytes(), b.as_bytes()]);
        assert_eq!(format!("{k:?}"), "ChallengeKeys(2)");
        for bad in ["", "\n", "short", &format!("{a}\n").repeat(5)] {
            assert!(ChallengeKeys::from_lines(bad.as_bytes()).is_err());
        }
    }
}
