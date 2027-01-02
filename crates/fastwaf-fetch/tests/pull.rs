//! Plain downloads: one HTTPS file and the titled layers of an OCI artifact, with credentials.

use fastwaf_controller::config::RemoteSourceSettings;
use fastwaf_fetch::auth::Credentials;
use fastwaf_fetch::net::NetPolicy;
use fastwaf_fetch::pull;
use fastwaf_fetch::reqwest::Url;
use fastwaf_testkit::https::{Response, serve};
use serde_json::json;
use sha2::Digest as _;

fn digest(b: &[u8]) -> String {
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(b)))
}

#[tokio::test]
async fn files_and_titled_layers_are_fetched_with_credentials() {
    let (doc, sig) = (b"document".to_vec(), b"signature".to_vec());
    let layer = |b: &[u8], title: &str| {
        json!({"mediaType": "application/json", "digest": digest(b), "size": b.len(),
            "annotations": {"org.opencontainers.image.title": title}})
    };
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": [layer(&sig, "feed.json.sig"), layer(&doc, "feed.json")],
    }))
    .unwrap();
    let wanted = manifest.clone();
    let srv = serve(move |_, r| {
        if r.header("authorization") != Some("Basic dXNlcjpzZWNyZXQ=") {
            return Response::status(401);
        }
        let p = r.target.as_str();
        if p == "/feed.json" || p.ends_with(&digest(&doc)) {
            Response::ok(doc.clone())
        } else if p.ends_with(&digest(&sig)) {
            Response::ok(sig.clone())
        } else if p == "/v2/team/feed/manifests/stable" {
            Response::ok(manifest.clone())
        } else {
            Response::status(404)
        }
    })
    .await;
    let net = |allowed: &[&str]| {
        NetPolicy::new(&RemoteSourceSettings {
            allowed_cidrs: allowed.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        })
        .unwrap()
    };
    let creds = || {
        Some(Credentials::Basic {
            username: "user".into(),
            password: "secret".into(),
        })
    };
    let ca = Some(srv.ca_pem.as_bytes());
    let url = Url::parse(&format!("https://{}/feed.json", srv.addr)).unwrap();
    let local = net(&["127.0.0.1/32"]);
    let client = local.client(ca).unwrap();
    let get = async |c: Option<Credentials>, max| {
        pull::https(&client, &local, &url, c.as_ref(), max).await
    };
    assert_eq!(get(creds(), 100).await.unwrap(), b"document");
    assert!(get(creds(), 3).await.is_err(), "larger than allowed");
    assert!(get(None, 100).await.is_err());

    let reference = format!("127.0.0.1:{}/team/feed:stable", srv.addr.port());
    let titles = [("feed.json", 100), ("feed.json.sig", 100)];
    let (d, files) = pull::oci(&local, &reference, creds(), ca, &titles)
        .await
        .unwrap();
    assert_eq!(d, digest(&wanted));
    assert_eq!(files, [b"document".to_vec(), b"signature".to_vec()]);
    let missing = pull::oci(&local, &reference, creds(), ca, &[("other", 100)]).await;
    assert!(missing.is_err());
    let public_only = pull::oci(&net(&[]), &reference, creds(), ca, &titles).await;
    assert!(public_only.is_err(), "private addresses need allowedCIDRs");
}
