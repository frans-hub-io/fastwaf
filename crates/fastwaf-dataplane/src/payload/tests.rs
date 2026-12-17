use fastwaf_core::{FindingKind, Location, MatchMeta};

use super::*;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// HPKE base-mode open (test only): the recipient side of [`seal_with`].
fn open(
    sk_r: &[u8],
    pk_r: &[u8],
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
    aead: u16,
) -> Option<Vec<u8>> {
    let sk = PrivateKey::from_private_key(&ECDH_P256, sk_r).ok()?;
    let dh = agreement::agree(&sk, UnparsedPublicKey::new(&ECDH_P256, enc), (), |s| {
        Ok(s.to_vec())
    })
    .ok()?;
    let mut kem_context = enc.to_vec();
    kem_context.extend_from_slice(pk_r);
    let (_, key, nonce) = key_schedule(&dh, &kem_context, info, aead);
    let alg = if aead == AEAD_AES_128_GCM {
        &AES_128_GCM
    } else {
        &AES_256_GCM
    };
    let k = LessSafeKey::new(UnboundKey::new(alg, &key).ok()?);
    let mut buf = ct.to_vec();
    let pt = k
        .open_in_place(
            Nonce::try_assume_unique_for_key(&nonce).ok()?,
            Aad::from(aad),
            &mut buf,
        )
        .ok()?;
    Some(pt.to_vec())
}

const A31_INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
const A31_PKEM: &str = "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4";
const A31_SKEM: &str = "4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb";
const A31_PKRM: &str = "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0";
const A31_SKRM: &str = "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2";
const A31_SHARED: &str = "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8";
const A31_KEY: &str = "868c066ef58aae6dc589b6cfdd18f97e";
const A31_NONCE: &str = "4e0bc5018beba4bf004cca59";
const A31_PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
const A31_AAD: &str = "436f756e742d30";
const A31_CT: &str =
    "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434";

#[test]
fn rfc9180_a31_vectors() {
    let sk = PrivateKey::from_private_key(&ECDH_P256, &hex(A31_SKEM)).unwrap();
    let (sealed, shared, key, nonce) = seal_with(
        &sk,
        &hex(A31_PKRM),
        &hex(A31_INFO),
        &hex(A31_AAD),
        &hex(A31_PT),
        AEAD_AES_128_GCM,
    )
    .unwrap();
    assert_eq!(to_hex(&sealed.enc), A31_PKEM);
    assert_eq!(to_hex(&shared), A31_SHARED);
    assert_eq!(to_hex(&key), A31_KEY);
    assert_eq!(to_hex(&nonce), A31_NONCE);
    assert_eq!(to_hex(&sealed.ct), A31_CT);
    let pt = open(
        &hex(A31_SKRM),
        &hex(A31_PKRM),
        &hex(A31_PKEM),
        &hex(A31_INFO),
        &hex(A31_AAD),
        &hex(A31_CT),
        AEAD_AES_128_GCM,
    );
    assert_eq!(pt.map(|p| to_hex(&p)).as_deref(), Some(A31_PT));
    assert!(
        open(
            &hex(A31_SKRM),
            &hex(A31_PKRM),
            &hex(A31_PKEM),
            &hex(A31_INFO),
            b"Count-1",
            &hex(A31_CT),
            AEAD_AES_128_GCM,
        )
        .is_none()
    );
}

fn recipient() -> (Vec<u8>, RecipientKey) {
    let sk = PrivateKey::from_private_key(&ECDH_P256, &hex(A31_SKRM)).unwrap();
    let pk = sk.compute_public_key().unwrap().as_ref().to_vec();
    (
        hex(A31_SKRM),
        RecipientKey {
            kid: key_id(&pk),
            point: pk,
        },
    )
}

fn snippet() -> Snippet {
    Snippet::cut(
        b"great product 1' OR '1'='1 -- thanks for all",
        14,
        12,
        64,
        false,
    )
}

#[test]
fn envelopes_open_with_the_right_aad_only() {
    let (sk, key) = recipient();
    let aad = associated_data("req-1", 1_765_000_000_123, 0, "942100", &key.kid);
    let e = seal_snippet(&key, &snippet(), &aad, 0).unwrap();
    assert_eq!((e.v, e.suite, e.finding), (1, SUITE, 0));
    let enc = b64_decode(&e.enc).unwrap();
    let ct = b64_decode(&e.ct).unwrap();
    assert_eq!(enc.len(), 65);
    assert!(ct.len() <= HEADER + 256 + 16);
    let info = format!("fastwaf.payload.v1 {}", key.kid);
    let pt = open(
        &sk,
        &key.point,
        &enc,
        info.as_bytes(),
        &aad,
        &ct,
        AEAD_AES_256_GCM,
    )
    .unwrap();
    assert_eq!(pt[0], 1);
    let start = usize::from(u16::from_be_bytes([pt[2], pt[3]]));
    let len = usize::from(u16::from_be_bytes([pt[4], pt[5]]));
    let data = &pt[HEADER..];
    assert_eq!(&data[start..start + len], b"1' OR '1'='1");
    for (rid, idx, rule) in [
        ("req-2", 0, "942100"),
        ("req-1", 1, "942100"),
        ("req-1", 0, "941100"),
    ] {
        let other = associated_data(rid, 1_765_000_000_123, idx, rule, &key.kid);
        assert!(
            open(
                &sk,
                &key.point,
                &enc,
                info.as_bytes(),
                &other,
                &ct,
                AEAD_AES_256_GCM
            )
            .is_none()
        );
    }
    let shifted = associated_data("req-1", 1_765_000_000_124, 0, "942100", &key.kid);
    assert!(
        open(
            &sk,
            &key.point,
            &enc,
            info.as_bytes(),
            &shifted,
            &ct,
            AEAD_AES_256_GCM
        )
        .is_none()
    );
}

/// A policy that opted in with the defaults.
const POLICY: PolicyCapture<'static> = PolicyCapture {
    digest: "sha256:p",
    key_id: None,
    max_snippets: 4,
    never_fields: &[],
};

fn cfg(points: &[&RecipientKey]) -> PayloadCaptureConfig {
    PayloadCaptureConfig {
        enabled: true,
        keys: points
            .iter()
            .map(|k| RecipientKeyConfig {
                public_key: b64url(&k.point),
                label: "test".into(),
            })
            .collect(),
        ..PayloadCaptureConfig::default()
    }
}

fn finding(field: &str, score: u32, with_snippet: bool) -> Finding {
    let mut f = Finding::new(FindingKind::Signature, Location::Body, score);
    f.rule = Some("942100".into());
    f.field = Some(field.into());
    f.match_meta = Some(Box::new(MatchMeta {
        variable: "body.freeText".into(),
        offset: Some(14),
        length: Some(12),
        snippet: with_snippet.then(|| Box::new(snippet())),
        ..MatchMeta::default()
    }));
    f
}

#[test]
fn validation_refuses_bad_keys_and_bounds() {
    let (_, key) = recipient();
    assert!(
        PayloadCaptureConfig::default()
            .validate()
            .unwrap()
            .is_empty()
    );
    assert!(
        PayloadCapturer::new(&PayloadCaptureConfig::default())
            .unwrap()
            .is_none()
    );
    let mut c = cfg(&[&key, &key]);
    assert!(c.validate().unwrap_err().contains("duplicate"));
    c = cfg(&[]);
    assert!(c.validate().is_err());
    c = cfg(&[&key]);
    c.keys[0].public_key = b64url(&[4u8; 65]);
    assert!(c.validate().unwrap_err().contains("not a point"));
    c = cfg(&[&key]);
    c.max_bytes = 512;
    assert!(c.validate().is_err());
    c = cfg(&[&key]);
    c.active_key = "0000000000000000".into();
    assert!(c.validate().is_err());
    c.active_key = key.kid.clone();
    assert_eq!(c.validate().unwrap()[0].kid, key.kid);
}

#[test]
fn the_policy_picks_the_key_and_adds_never_fields() {
    let (_, key) = recipient();
    let cap = PayloadCapturer::new(&cfg(&[&key])).unwrap().unwrap();
    let id = RequestId::generate();
    assert!(cap.has_key(None) && cap.has_key(Some(&key.kid)));
    assert!(!cap.has_key(Some("ffffffffffffffff")));
    let other = PolicyCapture {
        key_id: Some("ffffffffffffffff"),
        ..POLICY
    };
    let mut f = vec![finding("/comment", 5, true)];
    let (p, r) = cap.capture(&mut f, false, &id, 1, None, &other);
    assert_eq!((p.state, p.reason), ("not_captured", Some("no_key")));
    assert_eq!(r, vec![CaptureResult::NoKey]);
    assert!(
        f.iter()
            .all(|x| x.match_meta.as_ref().unwrap().snippet.is_none()),
        "no plaintext stays in the findings"
    );
    let fields = vec!["^/comm".to_owned()];
    let never = PolicyCapture {
        never_fields: &fields,
        ..POLICY
    };
    let mut f = vec![finding("/comment", 5, true)];
    let (p, _) = cap.capture(&mut f, false, &id, 1, None, &never);
    assert_eq!(p.reason, Some("never_field"));
    let named = PolicyCapture {
        key_id: Some(&key.kid),
        ..POLICY
    };
    let mut f = vec![finding("/comment", 5, true)];
    let (p, _) = cap.capture(&mut f, false, &id, 1, None, &named);
    assert_eq!(p.state, "captured");
}

/// Fable review E4: a long list of ordinary patterns used to make the joined pattern exceed its
/// size limit, and the whole policy list was then ignored silently.
#[test]
fn long_never_field_lists_are_not_dropped() {
    let (_, key) = recipient();
    let cap = PayloadCapturer::new(&cfg(&[&key])).unwrap().unwrap();
    let id = RequestId::generate();
    let mut fields = vec!["^ssn$".to_owned(), "^email$".to_owned()];
    fields.extend((0..30).map(|i| format!("custom{i}_\\w+")));
    let never = PolicyCapture {
        digest: "sha256:long-list",
        never_fields: &fields,
        ..POLICY
    };
    for field in ["ssn", "EMAIL", "custom29_x"] {
        let mut f = vec![finding(field, 5, true)];
        let (p, r) = cap.capture(&mut f, false, &id, 1, None, &never);
        assert_eq!(
            (p.state, p.reason),
            ("not_captured", Some("never_field")),
            "{field}"
        );
        assert_eq!(r, vec![CaptureResult::NeverField]);
    }
    let mut f = vec![finding("comment", 5, true)];
    let (p, _) = cap.capture(&mut f, false, &id, 1, None, &never);
    assert_eq!(p.state, "captured");
}

/// A pattern the data plane cannot compile makes the policy capture nothing (fail closed).
#[test]
fn an_uncompilable_never_field_captures_nothing() {
    let (_, key) = recipient();
    let cap = PayloadCapturer::new(&cfg(&[&key])).unwrap().unwrap();
    let id = RequestId::generate();
    let fields = vec!["^ssn$".to_owned(), "k{500}".to_owned()];
    let never = PolicyCapture {
        digest: "sha256:too-big",
        never_fields: &fields,
        ..POLICY
    };
    let mut f = vec![finding("comment", 5, true)];
    let (p, r) = cap.capture(&mut f, false, &id, 1, None, &never);
    assert_eq!((p.state, p.reason), ("not_captured", Some("never_field")));
    assert_eq!(r, vec![CaptureResult::NeverField]);
    assert!(f[0].match_meta.as_ref().unwrap().snippet.is_none());
}

#[test]
fn capture_takes_snippets_out_and_applies_the_rules() {
    let (sk, key) = recipient();
    let cap = PayloadCapturer::new(&cfg(&[&key])).unwrap().unwrap();
    let id = RequestId::generate();
    let mut f = vec![finding("/comment", 5, true), finding("/password", 5, true)];
    let (p, r) = cap.capture(&mut f, true, &id, 1, None, &POLICY);
    assert_eq!(
        (p.state, p.reason),
        ("not_captured", Some("allow_decision"))
    );
    assert!(r.is_empty());
    assert!(
        f.iter()
            .all(|x| x.match_meta.as_ref().unwrap().snippet.is_none())
    );

    let mut f = vec![finding("/password", 5, true)];
    let (p, _) = cap.capture(&mut f, false, &id, 1, None, &POLICY);
    assert_eq!(p.reason, Some("never_field"));
    let mut f = vec![finding("/comment", 5, false)];
    let (p, _) = cap.capture(&mut f, false, &id, 1, None, &POLICY);
    assert_eq!(p.reason, Some("no_location"));

    let mut f = vec![finding("/password", 9, true), finding("/comment", 5, true)];
    let at = 1_765_000_000_123;
    let (p, r) = cap.capture(
        &mut f,
        false,
        &id,
        at,
        Some("203.0.113.9".parse().unwrap()),
        &POLICY,
    );
    assert_eq!((p.state, p.count), ("captured", 1));
    assert_eq!(r, vec![CaptureResult::Sealed]);
    let e = &p.envelopes[0];
    assert_eq!(e.finding, 1);
    let aad = associated_data(id.as_str(), at, 1, "942100", &key.kid);
    let info = format!("fastwaf.payload.v1 {}", key.kid);
    assert!(
        open(
            &sk,
            &key.point,
            &b64_decode(&e.enc).unwrap(),
            info.as_bytes(),
            &aad,
            &b64_decode(&e.ct).unwrap(),
            AEAD_AES_256_GCM
        )
        .is_some()
    );
    let json = serde_json::to_string(&f).unwrap();
    assert!(!json.contains("OR '1'"), "{json}");
    assert!(!format!("{:?}", snippet()).contains("OR"));
}

#[test]
fn caps_hold_under_a_flood() {
    let (_, key) = recipient();
    let mut c = cfg(&[&key]);
    c.per_pod_per_second = 1;
    c.per_pod_burst = 3;
    let cap = PayloadCapturer::new(&c).unwrap().unwrap();
    let id = RequestId::generate();
    let mut sealed = 0;
    let mut capped = 0;
    for i in 0..200u32 {
        let ip: IpAddr = format!("198.51.{}.{}", i % 250, i % 7).parse().unwrap();
        let mut f = vec![finding("/q", 5, true)];
        let (p, _) = cap.capture(&mut f, false, &id, 1, Some(ip), &POLICY);
        match p.state {
            "captured" => sealed += 1,
            _ => {
                assert_eq!(p.reason, Some("rate_capped"));
                capped += 1;
            }
        }
    }
    assert_eq!(sealed, 3, "burst bound");
    assert_eq!(capped, 197);

    let c = cfg(&[&key]);
    let cap = PayloadCapturer::new(&c).unwrap().unwrap();
    let one: IpAddr = "203.0.113.1".parse().unwrap();
    let same: IpAddr = "203.0.113.200".parse().unwrap();
    let other: IpAddr = "2001:db8:1::1".parse().unwrap();
    let mut got = Vec::new();
    for ip in [one, same, other, one] {
        let mut f = vec![finding("/q", 5, true)];
        got.push(
            cap.capture(&mut f, false, &id, 1, Some(ip), &POLICY)
                .0
                .state,
        );
    }
    assert_eq!(
        got,
        vec!["captured", "not_captured", "captured", "not_captured"]
    );
}

/// Writes an envelope sealed for the console's demo key, for the browser-side test
/// (`FASTWAF_PAYLOAD_FIXTURE=<path>`).
#[test]
fn console_fixture() {
    let Ok(path) = std::env::var("FASTWAF_PAYLOAD_FIXTURE") else {
        return;
    };
    let point = b64_decode(
        "BEihKLjuqUbmAdV2P9urk29-zdYcmNqFP2IfsdWlqdb6uOzOg7jw1pkuYUoRkoW9BNOMpm8268vyDoSNs0CWRFA",
    )
    .unwrap();
    let key = RecipientKey {
        kid: key_id(&point),
        point,
    };
    assert_eq!(key.kid, "bbbfaab2fefa93bf");
    let request_id = "k3vq7m2h5xw4n6p7r2t5y7z3ab";
    let at = 1_765_000_000_123_i64;
    let aad = associated_data(request_id, at, 0, "942100", &key.kid);
    let e = seal_snippet(&key, &snippet(), &aad, 0).unwrap();
    let doc = serde_json::json!({"requestId": request_id, "atUnixMs": at, "rule": "942100", "envelope": e});
    std::fs::write(path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
}
