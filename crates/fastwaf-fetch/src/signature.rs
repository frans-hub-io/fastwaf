//! Signature verification with a public key (PEM `PUBLIC KEY`, SubjectPublicKeyInfo):
//! ECDSA P-256 with SHA-256 (ASN.1 DER or fixed 64-byte signatures, as `cosign sign-blob`,
//! `cosign sign` and `openssl dgst -sha256 -sign` write them) or Ed25519. Fully offline.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey,
};
use base64::Engine as _;
use sha2::Digest as _;

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// Largest detached signature file read.
pub const MAX_SIGNATURE_BYTES: u64 = 16 * 1024;

/// Key algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// ECDSA over P-256 with SHA-256.
    EcdsaP256,
    /// Ed25519.
    Ed25519,
}

/// A parsed public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    kind: KeyKind,
    raw: Vec<u8>,
    id: String,
}

fn tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), &'static str> {
    let (&tag, rest) = input.split_first().ok_or("truncated DER")?;
    let (&first, rest) = rest.split_first().ok_or("truncated DER")?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 2 || rest.len() < n {
            return Err("bad DER length");
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |a, b| (a << 8) | usize::from(*b));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return Err("truncated DER");
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

fn pem_body(pem: &[u8]) -> Result<Vec<u8>, &'static str> {
    let text = std::str::from_utf8(pem).map_err(|_| "not UTF-8 PEM")?;
    let begin = "-----BEGIN PUBLIC KEY-----";
    let end = "-----END PUBLIC KEY-----";
    let start = text.find(begin).ok_or("no PUBLIC KEY block")? + begin.len();
    let stop = text[start..]
        .find(end)
        .ok_or("unterminated PUBLIC KEY block")?
        + start;
    let b64: String = text[start..stop]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| "bad base64 in PEM")
}

impl PublicKey {
    /// Parses a PEM `PUBLIC KEY` (P-256 or Ed25519).
    pub fn from_pem(pem: &[u8]) -> Result<Self, String> {
        let der = pem_body(pem)?;
        Self::from_spki(&der).map_err(str::to_owned)
    }

    /// Parses a DER SubjectPublicKeyInfo.
    pub fn from_spki(der: &[u8]) -> Result<Self, &'static str> {
        let (tag, spki, _) = tlv(der)?;
        if tag != 0x30 {
            return Err("not a SubjectPublicKeyInfo");
        }
        let (tag, alg, rest) = tlv(spki)?;
        if tag != 0x30 {
            return Err("not a SubjectPublicKeyInfo");
        }
        let (tag, bits, _) = tlv(rest)?;
        if tag != 0x03 || bits.first() != Some(&0) {
            return Err("bad key bit string");
        }
        let raw = bits[1..].to_vec();
        let (tag, oid, params) = tlv(alg)?;
        if tag != 0x06 {
            return Err("bad algorithm identifier");
        }
        let kind = if oid == OID_EC_PUBLIC_KEY {
            let (tag, curve, _) = tlv(params)?;
            if tag != 0x06 || curve != OID_P256 {
                return Err("only the P-256 curve is supported for ECDSA keys");
            }
            if raw.len() != 65 || raw[0] != 4 {
                return Err("P-256 key must be an uncompressed point");
            }
            KeyKind::EcdsaP256
        } else if oid == OID_ED25519 {
            if raw.len() != 32 {
                return Err("bad Ed25519 key length");
            }
            KeyKind::Ed25519
        } else {
            return Err("unsupported key type (ECDSA P-256 or Ed25519)");
        };
        let label = match kind {
            KeyKind::EcdsaP256 => "ecdsa-p256",
            KeyKind::Ed25519 => "ed25519",
        };
        let id = format!("{label} sha256:{}", hex::encode(sha2::Sha256::digest(der)));
        Ok(PublicKey { kind, raw, id })
    }

    /// `ecdsa-p256 sha256:<digest of the DER key>` (`status.openapi[].verifiedBy`).
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Verifies `signature` (raw bytes, or base64 text of them) over `message`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), String> {
        let candidates = decode_signature(signature);
        let ok = candidates.iter().any(|sig| match self.kind {
            KeyKind::EcdsaP256 => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &self.raw)
                    .verify(message, sig)
                    .is_ok()
                    || (sig.len() == 64
                        && UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &self.raw)
                            .verify(message, sig)
                            .is_ok())
            }
            KeyKind::Ed25519 => UnparsedPublicKey::new(&ED25519, &self.raw)
                .verify(message, sig)
                .is_ok(),
        });
        if ok {
            Ok(())
        } else {
            Err(format!("signature does not verify with {}", self.id))
        }
    }
}

/// The byte strings a signature file may stand for: its base64 decoding (cosign writes
/// base64) and the raw bytes.
fn decode_signature(sig: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let text: Vec<u8> = sig
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    for engine in [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(b) = engine.decode(&text) {
            out.push(b);
            break;
        }
    }
    out.push(sig.to_vec());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_keys() {
        assert!(PublicKey::from_pem(b"nothing").is_err());
        assert!(
            PublicKey::from_pem(b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----")
                .is_err()
        );
        assert!(PublicKey::from_spki(&[0x30, 0x05, 0x30]).is_err());
    }

    #[test]
    fn ed25519_round_trip() {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        use aws_lc_rs::signature::KeyPair as _;
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(kp.public_key().as_ref());
        let key = PublicKey::from_spki(&spki).unwrap();
        assert!(key.id().starts_with("ed25519 sha256:"));
        let sig = kp.sign(b"openapi: 3.1.0");
        assert!(key.verify(b"openapi: 3.1.0", sig.as_ref()).is_ok());
        let b64 = base64::engine::general_purpose::STANDARD.encode(sig.as_ref());
        assert!(
            key.verify(b"openapi: 3.1.0", format!("{b64}\n").as_bytes())
                .is_ok()
        );
        assert!(key.verify(b"openapi: 3.1.1", sig.as_ref()).is_err());
    }

    #[test]
    fn ecdsa_round_trip() {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let alg = &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
        let pkcs8 = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let kp = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref()).unwrap();
        use aws_lc_rs::signature::KeyPair as _;
        let mut spki = vec![
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];
        spki.extend_from_slice(kp.public_key().as_ref());
        let key = PublicKey::from_spki(&spki).unwrap();
        let sig = kp.sign(&rng, b"doc").unwrap();
        assert!(key.verify(b"doc", sig.as_ref()).is_ok());
        assert!(key.verify(b"other", sig.as_ref()).is_err());
    }
}
