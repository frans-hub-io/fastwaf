//! Credentials of a download and where they may be sent.

/// Credentials for a request.
#[derive(Clone, PartialEq, Eq)]
pub enum Credentials {
    /// `Authorization: Bearer`.
    Bearer(String),
    /// `Authorization: Basic`.
    Basic {
        /// User.
        username: String,
        /// Password or access token.
        password: String,
    },
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Credentials::Bearer(_) => f.write_str("Bearer(..)"),
            Credentials::Basic { username, .. } => write!(f, "Basic({username}, ..)"),
        }
    }
}

impl Credentials {
    /// Adds the `Authorization` header.
    pub fn apply(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match self {
            Credentials::Bearer(t) => req.bearer_auth(t),
            Credentials::Basic { username, password } => req.basic_auth(username, Some(password)),
        }
    }
}

/// Scheme, host and port that may receive credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    scheme: String,
    host: String,
    port: Option<u16>,
}

impl Origin {
    /// Parses one entry of a list of origins; `None` when it is not `host`, `host:port` or
    /// `http(s)://host[:port]` (no path, no user).
    pub fn parse(entry: &str) -> Option<Origin> {
        let entry = entry.trim();
        if entry.is_empty() {
            return None;
        }
        let text = if entry.contains("://") {
            entry.to_owned()
        } else {
            format!("https://{entry}")
        };
        let u = url::Url::parse(&text).ok()?;
        if !matches!(u.scheme(), "http" | "https")
            || !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
            || !matches!(u.path(), "" | "/")
            || text.trim_end_matches('/').ends_with(':')
        {
            return None;
        }
        Origin::of(&u)
    }

    /// The origin of `url`.
    pub fn of(url: &url::Url) -> Option<Origin> {
        Some(Origin {
            scheme: url.scheme().to_owned(),
            host: url.host_str()?.to_ascii_lowercase(),
            port: url.port_or_known_default(),
        })
    }
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.port {
            Some(p) => write!(f, "{}://{}:{p}", self.scheme, self.host),
            None => write!(f, "{}://{}", self.scheme, self.host),
        }
    }
}

/// Credentials with the origins they may be sent to.
#[derive(Clone, Debug)]
pub struct Scoped {
    creds: Credentials,
    origins: Vec<Origin>,
    /// The CA bundle that came with the credentials.
    pub ca: Option<Vec<u8>>,
}

impl Scoped {
    /// Credentials for `origins`, with the CA bundle that came with them.
    pub fn new(creds: Credentials, origins: Vec<Origin>, ca: Option<Vec<u8>>) -> Self {
        Scoped { creds, origins, ca }
    }

    /// Credentials for the origin of `url` only.
    pub fn only_for(creds: Credentials, url: &url::Url) -> Self {
        Scoped {
            creds,
            origins: Origin::of(url).into_iter().collect(),
            ca: None,
        }
    }

    /// The credentials when `url` (scheme, host and port) may receive them.
    pub fn for_url(&self, url: &url::Url) -> Option<&Credentials> {
        let o = Origin::of(url)?;
        self.origins.contains(&o).then_some(&self.creds)
    }
}
