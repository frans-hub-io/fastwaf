//! Signs feeds with keys made for the tests.

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fastwaf_rule_feed::format::Feed;

/// DER of an Ed25519 public key up to the key itself.
const SPKI: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

pub fn key(n: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[n; 32]).unwrap()
}

pub fn public_pem(key: &Ed25519KeyPair) -> String {
    let der = [&SPKI[..], key.public_key().as_ref()].concat();
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        STANDARD.encode(der)
    )
}

/// The document and its signature.
pub fn sign(feed: &Feed, key: &Ed25519KeyPair) -> (Vec<u8>, Vec<u8>) {
    let document = serde_json::to_vec(feed).unwrap();
    let signature = STANDARD.encode(key.sign(&document));
    (document, signature.into_bytes())
}
