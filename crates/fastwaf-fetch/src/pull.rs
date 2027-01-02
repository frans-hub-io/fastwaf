//! Plain downloads of files whose signature the caller checks.

use fastwaf_controller::plugin::SourceError;
use reqwest::Client;
use url::Url;

use crate::auth::Credentials;
use crate::net::{NetPolicy, shown, status_error};
pub use crate::oci::files as oci;

/// One HTTPS `GET` of at most `max` bytes.
pub async fn https(
    client: &Client,
    net: &NetPolicy,
    url: &Url,
    creds: Option<&Credentials>,
    max: u64,
) -> Result<Vec<u8>, SourceError> {
    net.check_url(url)?;
    let what = shown(url);
    let mut req = client.get(url.clone());
    if let Some(c) = creds {
        req = c.apply(req);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| net.transport_error(&what, e))?;
    if !resp.status().is_success() {
        return Err(status_error(&what, resp.status()));
    }
    net.read_capped(&what, resp, max).await
}
