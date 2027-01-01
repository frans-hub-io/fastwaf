//! What a download sends.

use std::collections::BTreeSet;

use fastwaf_rule_feed::config::Source;
use fastwaf_rule_feed::sync::download;
use fastwaf_testkit::https::{Request, Response, serve};
use serde_json::json;
use sha2::Digest as _;

const DOCUMENT: &[u8] = b"{\"document\":1}";
const SIGNATURE: &[u8] = b"c2lnbmF0dXJl";

fn digest(b: &[u8]) -> String {
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(b)))
}

fn source(name: &str, ca: &str) -> Source {
    let file = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("{name}-{}.pem", std::process::id()));
    std::fs::write(&file, ca).unwrap();
    Source {
        ca_file: Some(file),
        allowed_cidrs: vec!["127.0.0.0/8".into()],
        ..Source::default()
    }
}

/// Every header of every request is one of these, and `User-Agent` says nothing but the product.
fn carries_nothing_else(requests: &[Request]) {
    let known = BTreeSet::from(["host", "accept", "user-agent", "authorization"]);
    for r in requests {
        let names: BTreeSet<&str> = r.headers.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.is_subset(&known), "{r:?}");
        assert_eq!(r.header("user-agent"), Some("fastwaf"), "{r:?}");
    }
}

#[tokio::test]
async fn an_artifact_is_fetched_without_anything_that_names_the_cluster() {
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": [
            {"mediaType": "application/json", "digest": digest(DOCUMENT), "size": DOCUMENT.len(),
             "annotations": {"org.opencontainers.image.title": "feed.json"}},
            {"mediaType": "text/plain", "digest": digest(SIGNATURE), "size": SIGNATURE.len(),
             "annotations": {"org.opencontainers.image.title": "feed.json.sig"}},
        ],
    })
    .to_string();
    let srv = serve(move |addr, r| {
        if r.target.starts_with("/token") {
            return Response::ok(r#"{"token":"anonymous"}"#);
        }
        if r.header("authorization") != Some("Bearer anonymous") {
            return Response::status(401).with(
                "www-authenticate",
                &format!("Bearer realm=\"https://{addr}/token\",service=\"registry\",scope=\"repository:team/feed:pull\""),
            );
        }
        match r.target.strip_prefix("/v2/team/feed/") {
            Some("manifests/stable") => Response::ok(manifest.clone())
                .with("content-type", "application/vnd.oci.image.manifest.v1+json"),
            Some(b) if b.ends_with(&digest(DOCUMENT)) => Response::ok(DOCUMENT),
            Some(b) if b.ends_with(&digest(SIGNATURE)) => Response::ok(SIGNATURE),
            _ => Response::status(404),
        }
    })
    .await;
    let mut s = source("oci", &srv.ca_pem);
    s.oci = Some(format!("{}/team/feed:stable", srv.addr));
    let got = download(&s).await.unwrap();
    assert_eq!(got, (DOCUMENT.to_vec(), SIGNATURE.to_vec()));
    let seen = srv.requests();
    carries_nothing_else(&seen);
    let targets: BTreeSet<String> = seen.into_iter().map(|r| r.target).collect();
    let expected = BTreeSet::from([
        "/v2/team/feed/manifests/stable".to_owned(),
        "/token?service=registry&scope=repository%3Ateam%2Ffeed%3Apull".to_owned(),
        format!("/v2/team/feed/blobs/{}", digest(DOCUMENT)),
        format!("/v2/team/feed/blobs/{}", digest(SIGNATURE)),
    ]);
    assert_eq!(targets, expected);
}

#[tokio::test]
async fn a_file_is_fetched_the_same_way_and_a_failure_says_why() {
    let srv = serve(|_, r| match r.target.as_str() {
        "/feed.json" => Response::ok(DOCUMENT),
        "/feed.json.sig" => Response::ok(SIGNATURE),
        _ => Response::status(404),
    })
    .await;
    let mut s = source("url", &srv.ca_pem);
    s.url = Some(format!("https://{}/feed.json", srv.addr));
    download(&s).await.unwrap();
    carries_nothing_else(&srv.requests());
    s.allowed_cidrs.clear();
    let e = download(&s).await.unwrap_err().to_string();
    assert!(e.contains("allowedCIDRs"), "{e}");
}
