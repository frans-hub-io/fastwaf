//! The scripts of pages (`page-scripts`): each one a page carries must be on the list of the
//! policy.
//!
//! The scanner does not parse HTML. Every `<script` counts, also in a comment, a text field or an
//! attribute, so no disagreement with a browser about where such a part ends hides a script.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fastwaf_core::path_pattern::PathPattern;
use fastwaf_core::scripts::{self, PageScript};
use fastwaf_core::{
    CompileError, CompiledResponseProcessor, Feature, Finding, FindingKind, InspectError, Location,
    PluginContext, Reason, ResponseHead, ResponseNeeds, ResponseOutput, ResponseProcessor,
    ResponseSession, TxView,
};
use fastwaf_engine::normalize::MediaType;
use fastwaf_ir::plugins::{PageScriptsIr, ids};
use sha2::{Digest as _, Sha256};
use url::Url;

use super::invalid;
use crate::guard::patterns;

/// Findings of one page.
const MAX_FINDINGS: usize = 16;
/// Scripts of one page that are told apart.
const MAX_SCRIPTS: usize = 256;
/// Longest attribute that is read.
const MAX_VALUE: usize = 4096;
/// Longest address in a finding and in the list.
const MAX_SOURCE: usize = 512;
/// What stands for a script whose address or place cannot be read.
const UNREADABLE: &str = "unreadable";
/// Different `<base>` addresses of a page that are kept.
const MAX_BASES: usize = 8;

/// The `page-scripts` plugin.
pub struct PageScripts;

enum Place {
    /// The start of an address.
    Prefix(String),
    Exact(String),
    /// The same on the host of the page.
    OwnPrefix(String),
    OwnExact(String),
}

struct Entry {
    name: String,
    place: Option<Place>,
    hashes: Vec<[u8; 32]>,
}

struct Compiled {
    ir: PageScriptsIr,
    pages: Vec<PathPattern>,
    scope: String,
    entries: Vec<Entry>,
}

struct Processor(Arc<Compiled>);

impl ResponseProcessor for PageScripts {
    fn id(&self) -> &'static str {
        ids::PAGE_SCRIPTS
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(
        &self,
        cx: &PluginContext<'_>,
    ) -> Result<Box<dyn CompiledResponseProcessor>, CompileError> {
        let bad = |m: String| invalid(format!("{}: {m}", ids::PAGE_SCRIPTS));
        let ir: PageScriptsIr =
            serde_json::from_value(cx.config().clone()).map_err(|e| bad(e.to_string()))?;
        if ir.pages.is_empty() {
            return Err(bad("needs pages".into()));
        }
        let mut entries = Vec::with_capacity(ir.scripts.len());
        for s in &ir.scripts {
            let place = match &s.url {
                Some(u) => Some(place(u).ok_or_else(|| {
                    bad(format!("{}: not an https address or a path: {u}", s.name))
                })?),
                None => None,
            };
            let hash = |h: &String| {
                STANDARD
                    .decode(h)
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or_else(|| bad(format!("{}: not a SHA-256 in base64", s.name)))
            };
            let hashes = s.sha256.iter().map(hash).collect::<Result<Vec<_>, _>>()?;
            if place.is_some() != hashes.is_empty() {
                return Err(bad(format!("{}: needs either url or sha256", s.name)));
            }
            entries.push(Entry {
                name: s.name.clone(),
                place,
                hashes,
            });
        }
        Ok(Box::new(Processor(Arc::new(Compiled {
            pages: patterns(&ir.pages).map_err(bad)?,
            ir,
            scope: cx.scope.to_owned(),
            entries,
        }))))
    }
}

/// Reads the `url` of an entry.
fn place(text: &str) -> Option<Place> {
    let (text, prefix) = match text.strip_suffix('*') {
        Some(t) => (t, true),
        None => (text, false),
    };
    if text.starts_with('/') && !text.starts_with("//") {
        let page = Url::parse("https://page.invalid/").ok()?;
        let u = page.join(text).ok()?;
        let path = u.as_str().strip_prefix("https://page.invalid")?.to_owned();
        return Some(if prefix {
            Place::OwnPrefix(path)
        } else {
            Place::OwnExact(path)
        });
    }
    let u = Url::parse(text).ok()?;
    let plain = u.username().is_empty() && u.password().is_none() && u.fragment().is_none();
    if u.scheme() != "https" || !plain {
        return None;
    }
    let u = u.as_str().to_owned();
    Some(if prefix {
        Place::Prefix(u)
    } else {
        Place::Exact(u)
    })
}

impl Place {
    fn covers(&self, u: &Url, page: &Url) -> bool {
        let own = || {
            (u.host_str() == page.host_str()
                && u.port_or_known_default() == page.port_or_known_default())
            .then(|| &u[url::Position::BeforePath..])
        };
        match self {
            Place::Prefix(p) => u.as_str().starts_with(p.as_str()),
            Place::Exact(p) => u.as_str() == p,
            Place::OwnPrefix(p) => own().is_some_and(|s| s.starts_with(p.as_str())),
            Place::OwnExact(p) => own() == Some(p.as_str()),
        }
    }
}

impl CompiledResponseProcessor for Processor {
    fn needs(&self) -> ResponseNeeds {
        ResponseNeeds {
            body: true,
            edits: false,
        }
    }

    fn chooses_media(&self) -> bool {
        true
    }

    fn begin(&self) -> Box<dyn ResponseSession> {
        Box::new(Session {
            policy: Arc::clone(&self.0),
            page: None,
            entry: String::new(),
            bases: Vec::new(),
            scanner: Scanner::default(),
            prefixed: None,
            first: Some(Vec::new()),
            escapes: false,
            wide: false,
            seen: BTreeSet::new(),
            reported: BTreeSet::new(),
        })
    }
}

struct Session {
    policy: Arc<Compiled>,
    page: Option<Url>,
    /// The entry of `pages` that has the page.
    entry: String,
    /// A `<base>` may be in a comment, so all of them count.
    bases: Vec<Url>,
    scanner: Scanner,
    /// For XML.
    prefixed: Option<Prefixed>,
    /// The first bytes, until there are enough to know a byte order mark.
    first: Option<Vec<u8>>,
    /// The page may choose an encoding with escape sequences itself.
    escapes: bool,
    /// Not a superset of ASCII.
    wide: bool,
    seen: BTreeSet<String>,
    reported: BTreeSet<String>,
}

/// One script of a page after its address was resolved.
struct Judged {
    source: String,
    name: Option<String>,
    integrity: bool,
    rule: Option<&'static str>,
}

impl Session {
    fn page(&self) -> Option<&Url> {
        self.page.as_ref()
    }

    fn external(&self, src: &[u8], integrity: bool) -> Judged {
        let refused = |source: &str| Judged {
            source: source.to_owned(),
            name: None,
            integrity,
            rule: Some("page-scripts.unlisted"),
        };
        let (Some(page), Some(src)) = (self.page(), address(src)) else {
            return refused(UNREADABLE);
        };
        // An address must be fine with each base and without one.
        let mut name = None;
        let mut shown = String::new();
        let mut foreign = false;
        for base in std::iter::once(page).chain(&self.bases) {
            let Ok(mut u) = base.join(&src) else {
                return refused(UNREADABLE);
            };
            u.set_fragment(None);
            shown = source(&u);
            foreign |= u.host_str() != page.host_str();
            let entry = self
                .policy
                .entries
                .iter()
                .find(|e| e.place.as_ref().is_some_and(|p| p.covers(&u, page)));
            match entry {
                Some(e) => name = Some(e.name.clone()),
                None => return refused(&shown),
            }
        }
        let open = self.policy.ir.require_integrity && foreign && !integrity;
        Judged {
            source: shown,
            name,
            integrity,
            rule: open.then_some("page-scripts.integrity"),
        }
    }

    fn inline(&self, hash: [u8; 32]) -> Judged {
        let entry = self
            .policy
            .entries
            .iter()
            .find(|e| e.hashes.contains(&hash));
        Judged {
            source: format!("sha256-{}", STANDARD.encode(hash)),
            name: entry.map(|e| e.name.clone()),
            integrity: false,
            rule: entry.is_none().then_some("page-scripts.unlisted"),
        }
    }

    fn judge(
        &mut self,
        found: Vec<Found>,
        stop: &dyn Fn() -> bool,
        out: &mut ResponseOutput,
    ) -> Result<(), InspectError> {
        let mut all = Vec::new();
        for (i, f) in found.into_iter().enumerate() {
            if i > 0 && i.is_multiple_of(16) && stop() {
                return Err(InspectError::BudgetExceeded);
            }
            match f {
                Found::Base(href) => {
                    let page = self.page();
                    let base = page.zip(address(&href)).and_then(|(p, h)| p.join(&h).ok());
                    match base {
                        Some(b) if self.bases.contains(&b) => {}
                        Some(b) if self.bases.len() < MAX_BASES => self.bases.push(b),
                        _ => all.push(Judged {
                            source: UNREADABLE.to_owned(),
                            name: None,
                            integrity: false,
                            rule: Some("page-scripts.unlisted"),
                        }),
                    }
                }
                Found::External { src, integrity } => all.push(self.external(&src, integrity)),
                Found::Inline(hash) => all.push(self.inline(hash)),
                Found::Unreadable => all.push(Judged {
                    source: UNREADABLE.to_owned(),
                    name: None,
                    integrity: false,
                    rule: Some("page-scripts.unlisted"),
                }),
            }
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let mut record = Vec::new();
        for j in all {
            if let Some(rule) = j.rule {
                self.report(rule, &j.source, out);
            }
            if self.seen.len() < MAX_SCRIPTS && self.seen.insert(j.source.clone()) {
                record.push(PageScript {
                    policy: self.policy.scope.clone(),
                    page: self.entry.clone(),
                    source: j.source,
                    name: j.name,
                    integrity: j.integrity,
                    pages: 1,
                    first_seen_ms: now,
                    last_seen_ms: now,
                });
            }
        }
        if !record.is_empty() {
            scripts::record(record);
        }
        Ok(())
    }

    fn report(&mut self, rule: &str, source: &str, out: &mut ResponseOutput) {
        if self.policy.ir.block {
            out.deny(Reason::ResponseViolation, "response.scripts");
        }
        if self.reported.len() >= MAX_FINDINGS || !self.reported.insert(source.to_owned()) {
            return;
        }
        let mut f = Finding::new(FindingKind::Detector, Location::ResponseBody, 0);
        f.rule = Some(rule.to_owned());
        f.family = Some("page-scripts".to_owned());
        f.field = Some(source.to_owned());
        out.finding(f);
    }
}

/// An address as findings and the list show it: without a query or a user, which may hold data.
fn source(u: &Url) -> String {
    if !matches!(u.scheme(), "https" | "http") {
        return format!("{}:", u.scheme());
    }
    let host = &u[url::Position::BeforeHost..url::Position::AfterPath];
    let mut s = format!("{}://{host}", u.scheme());
    let mut end = s.len().min(MAX_SOURCE);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s
}

/// The text of an attribute with an address. `None` when it holds character references other
/// than `&amp;`, or is no text.
fn address(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let text = text.replace("&amp;", "&");
    for (i, _) in text.match_indices('&') {
        let rest = &text[i + 1..];
        let name = rest
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(rest.len());
        if rest.starts_with('#') || rest[name..].starts_with(';') {
            return None;
        }
    }
    Some(text)
}

impl ResponseSession for Session {
    fn on_headers(
        &mut self,
        head: &ResponseHead<'_>,
        tx: &TxView<'_>,
        _out: &mut ResponseOutput,
    ) -> Result<bool, InspectError> {
        let Some(entry) = self.policy.pages.iter().position(|p| p.restricts(tx)) else {
            return Ok(false);
        };
        self.entry.clone_from(&self.policy.ir.pages[entry]);
        // With several lines a browser may take another one than the first.
        let media: Vec<_> = head
            .headers
            .get_all(b"content-type")
            .map(MediaType::parse)
            .collect();
        let xml = |m: &MediaType| m.sub == "xhtml+xml";
        let html = |m: &Result<MediaType, _>| match m {
            // A browser guesses the type of the last ones.
            Ok(m) => {
                xml(m)
                    || matches!(
                        (m.main.as_str(), m.sub.as_str()),
                        ("text", "html") | ("*", "*") | ("application" | "unknown", "unknown")
                    )
            }
            Err(_) => true,
        };
        if !media.is_empty() && !media.iter().any(html) {
            return Ok(false);
        }
        if media.iter().flatten().any(xml) {
            self.prefixed = Some(Prefixed::default());
        }
        let charsets = || media.iter().flatten().filter_map(|m| m.charset.as_deref());
        self.wide = charsets().any(|c| !like_ascii(c));
        self.escapes = media.is_empty()
            || media
                .iter()
                .any(|m| m.as_ref().map_or(true, |m| m.charset.is_none()));
        let host = String::from_utf8_lossy(tx.authority);
        let path = String::from_utf8_lossy(tx.path);
        self.page = Url::parse(&format!("https://{host}/"))
            .and_then(|u| u.join(&path))
            .ok();
        Ok(true)
    }

    fn on_body(
        &mut self,
        window: &[u8],
        end: bool,
        tx: &TxView<'_>,
        out: &mut ResponseOutput,
    ) -> Result<(), InspectError> {
        self.on_body_until(window, end, tx, &|| false, out)
    }

    fn on_body_until(
        &mut self,
        window: &[u8],
        end: bool,
        _tx: &TxView<'_>,
        stop: &dyn Fn() -> bool,
        out: &mut ResponseOutput,
    ) -> Result<(), InspectError> {
        let mut found = Vec::new();
        if let Some(first) = &mut self.first {
            first.extend(window.iter().take(4 - first.len()));
            let mark = first.starts_with(b"\xff\xfe") || first.starts_with(b"\xfe\xff");
            let wide = self.wide || mark || self.prefixed.is_some() && first.contains(&0);
            if wide && !first.is_empty() {
                found.push(Found::Unreadable);
            }
            if wide || first.len() == 4 {
                self.first = None;
            }
        }
        if self.escapes && window.contains(&0x1b) {
            self.escapes = false;
            found.push(Found::Unreadable);
        }
        if let Some(p) = &mut self.prefixed
            && p.feed(window)
        {
            found.push(Found::Unreadable);
        }
        self.scanner.feed(window, &mut found);
        if end {
            self.scanner.finish(&mut found);
        }
        if !found.is_empty() {
            self.judge(found, stop, out)?;
        }
        Ok(())
    }
}

/// Whether a page in this encoding has its tags as ASCII bytes.
fn like_ascii(charset: &str) -> bool {
    const NAMES: [&str; 26] = [
        "utf-8",
        "utf8",
        "us-ascii",
        "ascii",
        "latin1",
        "l1",
        "koi8-r",
        "koi8-u",
        "koi8",
        "gbk",
        "gb2312",
        "gb18030",
        "x-gbk",
        "big5",
        "big5-hkscs",
        "euc-jp",
        "euc-kr",
        "shift_jis",
        "shift-jis",
        "sjis",
        "x-sjis",
        "macintosh",
        "tis-620",
        "ibm866",
        "cp866",
        "ks_c_5601-1987",
    ];
    const FAMILIES: [&str; 6] = [
        "windows-",
        "iso-8859-",
        "iso8859-",
        "iso_8859-",
        "cp125",
        "x-cp125",
    ];
    let c = charset.trim();
    NAMES.contains(&c) || FAMILIES.iter().any(|f| c.starts_with(f))
}

/// Finds what [`Scanner`] cannot know in XML: tags with a namespace prefix and entities, which
/// can hold more tags.
#[derive(Default)]
struct Prefixed {
    /// The name of a tag, or its part after the prefix.
    name: Option<Vec<u8>>,
    prefix: bool,
}

impl Prefixed {
    /// True when `data` completes such a tag.
    fn feed(&mut self, data: &[u8]) -> bool {
        let mut found = false;
        for &b in data {
            if b == b'<' {
                *self = Prefixed {
                    name: Some(Vec::new()),
                    prefix: false,
                };
                continue;
            }
            let Some(n) = &mut self.name else {
                continue;
            };
            if ends_name(b) {
                found |= n == b"!entity" || self.prefix && (n == b"script" || n == b"base");
                self.name = None;
            } else if b == b':' {
                n.clear();
                self.prefix = true;
            } else if n.len() < 8 {
                n.push(b.to_ascii_lowercase());
            }
        }
        found
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Found {
    External {
        src: Vec<u8>,
        integrity: bool,
    },
    /// The hash as browsers compute it for a content security policy.
    Inline([u8; 32]),
    Base(Vec<u8>),
    Unreadable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    BeforeName,
    Name,
    AfterName,
    BeforeValue,
    Quoted(u8),
    Unquoted,
}

/// The start tag of a `script` or `base` element.
struct Tag {
    script: bool,
    at: At,
    name: Vec<u8>,
    value: Vec<u8>,
    attributes: Vec<(Vec<u8>, Vec<u8>)>,
    /// Something no page needs: a `<` in the tag, or too much text.
    odd: bool,
}

struct Content {
    /// Runs as it is written here, so it counts as a whole.
    inline: bool,
    /// May be text instead, so tags in it count too.
    nested: bool,
    hash: Sha256,
    /// A tag that may start here, in lower case, and as it is written.
    tail: Vec<u8>,
    raw: Vec<u8>,
    blank: bool,
    cr: bool,
}

enum State {
    Search { name: Option<Vec<u8>> },
    Tag(Box<Tag>),
    Content(Box<Content>),
}

struct Scanner(State);

impl Default for Scanner {
    fn default() -> Self {
        Scanner(State::Search { name: None })
    }
}

/// Ends the name of a tag.
fn ends_name(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0c' | b'/' | b'>')
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0c')
}

impl Tag {
    fn new(script: bool) -> Self {
        Tag {
            script,
            at: At::BeforeName,
            name: Vec::new(),
            value: Vec::new(),
            attributes: Vec::new(),
            odd: false,
        }
    }

    fn end_attribute(&mut self) {
        let name = std::mem::take(&mut self.name);
        let value = std::mem::take(&mut self.value);
        let used: [&[u8]; 5] = [b"src", b"href", b"xlink:href", b"type", b"integrity"];
        if used.contains(&name.as_slice()) && self.get(&name).is_none() {
            self.attributes.push((name, value));
        }
    }

    fn get(&self, name: &[u8]) -> Option<&[u8]> {
        let found = self.attributes.iter().find(|(n, _)| n == name);
        found.map(|(_, v)| v.as_slice())
    }

    /// Takes a byte; true when the tag ends.
    fn push(&mut self, b: u8) -> bool {
        self.odd |= b == b'<';
        match self.at {
            At::BeforeName if is_space(b) || b == b'/' => {}
            At::Name | At::AfterName if b == b'/' => {
                self.end_attribute();
                self.at = At::BeforeName;
            }
            At::BeforeName | At::Name | At::AfterName | At::BeforeValue | At::Unquoted
                if b == b'>' =>
            {
                self.end_attribute();
                return true;
            }
            At::Name if is_space(b) => self.at = At::AfterName,
            At::Name | At::AfterName if b == b'=' => self.at = At::BeforeValue,
            At::AfterName | At::BeforeValue if is_space(b) => {}
            At::BeforeName | At::AfterName => {
                if self.at == At::AfterName {
                    self.end_attribute();
                }
                self.name.push(b.to_ascii_lowercase());
                self.at = At::Name;
            }
            At::Name => {
                // No name that matters is longer.
                if self.name.len() < 32 {
                    self.name.push(b.to_ascii_lowercase());
                }
            }
            At::BeforeValue if matches!(b, b'"' | b'\'') => self.at = At::Quoted(b),
            At::Quoted(q) if b == q => {
                self.end_attribute();
                self.at = At::BeforeName;
            }
            At::Unquoted if is_space(b) => {
                self.end_attribute();
                self.at = At::BeforeName;
            }
            At::BeforeValue | At::Quoted(_) | At::Unquoted => {
                if self.at == At::BeforeValue {
                    self.at = At::Unquoted;
                }
                if self.value.len() < MAX_VALUE {
                    self.value.push(b);
                } else {
                    let name = self.name.as_slice();
                    self.odd |= matches!(name, b"src" | b"href" | b"xlink:href" | b"type");
                }
            }
        }
        false
    }

    /// False for a block of data, which a browser does not run.
    fn runs(&self) -> bool {
        let Some(t) = self.get(b"type") else {
            return true;
        };
        let t = String::from_utf8_lossy(t).trim().to_ascii_lowercase();
        if t.contains('&') || !t.contains('/') {
            return t != "speculationrules";
        }
        ["javascript", "ecmascript", "jscript", "livescript"]
            .iter()
            .any(|s| t.contains(s))
    }

    /// Reports the tag; the content of a script follows.
    fn finish(&self, found: &mut Vec<Found>) -> Option<Content> {
        if !self.script {
            if let Some(h) = self.get(b"href") {
                found.push(Found::Base(h.to_vec()));
            }
            return None;
        }
        let runs = self.runs();
        let src = self.get(b"src");
        // `href` is the address of a script in an SVG image.
        let links = [src, self.get(b"href"), self.get(b"xlink:href")];
        if runs && !self.odd {
            let integrity = self.get(b"integrity").is_some_and(|v| {
                [&b"sha256-"[..], b"sha384-", b"sha512-"]
                    .iter()
                    .any(|p| v.windows(p.len()).any(|w| w == *p))
            });
            found.extend(links.iter().flatten().map(|s| Found::External {
                src: s.to_vec(),
                integrity,
            }));
        }
        Some(Content {
            // In an SVG image `src` says nothing, and the content runs.
            inline: runs,
            nested: !runs || src.is_some(),
            hash: Sha256::new(),
            tail: Vec::new(),
            raw: Vec::new(),
            blank: true,
            cr: false,
        })
    }
}

impl Content {
    /// Adds text with the line ends of a parsed page.
    fn text(&mut self, bytes: &[u8]) {
        if !self.inline {
            return;
        }
        let mut from = 0;
        for (i, &b) in bytes.iter().enumerate() {
            self.blank &= is_space(b);
            let after_cr = std::mem::replace(&mut self.cr, b == b'\r');
            if b == b'\r' || (b == b'\n' && after_cr) {
                self.hash.update(&bytes[from..i]);
                if b == b'\r' {
                    self.hash.update(b"\n");
                }
                from = i + 1;
            }
        }
        self.hash.update(&bytes[from..]);
    }

    fn finish(self, found: &mut Vec<Found>) {
        if self.inline && !self.blank {
            found.push(Found::Inline(self.hash.finalize().into()));
        }
    }

    /// Text without a `<`, or one byte of what may be a tag. Returns the state after a tag that
    /// ends the content.
    fn push(&mut self, b: u8) -> Option<State> {
        if self.tail.is_empty() {
            if b == b'<' {
                self.tail.push(b);
                self.raw.push(b);
            } else {
                self.text(&[b]);
            }
            return None;
        }
        if ends_name(b) {
            match &self.tail[1..] {
                b"/script" => return Some(State::Search { name: None }),
                n @ (b"script" | b"base") if self.nested => {
                    // The caller gives the byte to the tag.
                    return Some(State::Tag(Box::new(Tag::new(n == b"script"))));
                }
                _ => {}
            }
        }
        self.tail.push(b.to_ascii_lowercase());
        self.raw.push(b);
        let name = &self.tail[1..];
        let open = b"/script".starts_with(name)
            || (self.nested && (b"script".starts_with(name) || b"base".starts_with(name)));
        if !open {
            let raw = std::mem::take(&mut self.raw);
            self.tail.clear();
            if b == b'<' {
                self.text(&raw[..raw.len() - 1]);
                self.tail.push(b);
                self.raw.push(b);
            } else {
                self.text(&raw);
            }
        }
        None
    }
}

impl Scanner {
    fn feed(&mut self, data: &[u8], found: &mut Vec<Found>) {
        let mut i = 0;
        while i < data.len() {
            let b = data[i];
            match &mut self.0 {
                State::Search { name: name @ None } => {
                    let Some(n) = data[i..].iter().position(|b| *b == b'<') else {
                        return;
                    };
                    i += n + 1;
                    *name = Some(Vec::new());
                }
                State::Search { name: Some(n) } => {
                    let script = n == b"script";
                    if ends_name(b) && (script || n == b"base") {
                        // The byte is part of the tag.
                        self.0 = State::Tag(Box::new(Tag::new(script)));
                        continue;
                    }
                    n.push(b.to_ascii_lowercase());
                    if !(b"script".starts_with(n) || b"base".starts_with(n)) {
                        // It may start another tag.
                        self.0 = State::Search { name: None };
                        continue;
                    }
                    i += 1;
                }
                State::Tag(tag) => {
                    i += 1;
                    let odd = tag.odd;
                    let ends = tag.push(b);
                    if tag.odd && !odd {
                        // At once: the tag may be in a comment and hide a script until its end.
                        found.push(Found::Unreadable);
                    }
                    if ends {
                        self.0 = match tag.finish(found) {
                            Some(c) => State::Content(Box::new(c)),
                            None => State::Search { name: None },
                        };
                    }
                }
                State::Content(c) => {
                    if c.tail.is_empty() {
                        let n = data[i..].iter().position(|b| *b == b'<');
                        let end = n.map_or(data.len(), |n| i + n);
                        c.text(&data[i..end]);
                        i = end;
                        if n.is_none() {
                            return;
                        }
                    }
                    let Some(next) = c.push(data[i]) else {
                        i += 1;
                        continue;
                    };
                    let old = std::mem::replace(&mut self.0, next);
                    if let State::Content(c) = old {
                        c.finish(found);
                    }
                }
            }
        }
    }

    /// The end of the page. A script that is not closed does not run in HTML, but does in an SVG
    /// image.
    fn finish(&mut self, found: &mut Vec<Found>) {
        if let State::Content(mut c) = std::mem::take(self).0 {
            let raw = std::mem::take(&mut c.raw);
            c.text(&raw);
            c.finish(found);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(page: &str) -> Vec<Found> {
        let mut whole = Vec::new();
        let mut s = Scanner::default();
        s.feed(page.as_bytes(), &mut whole);
        s.finish(&mut whole);
        let mut parts = Vec::new();
        let mut s = Scanner::default();
        for b in page.as_bytes() {
            s.feed(std::slice::from_ref(b), &mut parts);
        }
        s.finish(&mut parts);
        assert_eq!(whole, parts, "{page}");
        whole
    }

    fn ext(src: &str) -> Found {
        Found::External {
            src: src.into(),
            integrity: false,
        }
    }

    fn inline(text: &str) -> Found {
        Found::Inline(Sha256::digest(text).into())
    }

    #[test]
    fn scripts_are_found_as_a_browser_finds_them() {
        for (page, want) in [
            ("<p>a<b>scripts</b> <scripts> < script></p>", vec![]),
            ("<script src=/a.js></script>", vec![ext("/a.js")]),
            (
                "<SCRIPT\nasync SRC = '/a.js' src=/b.js />x</ScRiPt >",
                vec![ext("/a.js"), inline("x")],
            ),
            ("<script/src=\"/a.js\"defer></script>", vec![ext("/a.js")]),
            ("<<script src=/a.js>", vec![ext("/a.js")]),
            (
                "<script>a<b</scripts></script>",
                vec![inline("a<b</scripts>")],
            ),
            ("<script>a\r\nb\rc\n</script\n>", vec![inline("a\nb\nc\n")]),
            ("<script> \n</script>", vec![]),
            ("<script>x<</script>", vec![inline("x<")]),
            ("<script>x", vec![inline("x")]),
            ("<script type=\"application/ld+json\">{}</script>", vec![]),
            ("<script type=text/template src=/a.js></script>", vec![]),
            ("<script type=module>x</script>", vec![inline("x")]),
            (
                "<script type='text/javascript'>x</script>",
                vec![inline("x")],
            ),
            ("<script src>x</script>", vec![ext(""), inline("x")]),
            (
                "<svg><script src=/a.js>x()</script></svg>",
                vec![ext("/a.js"), inline("x()")],
            ),
            ("<script src=/a.js> \n</script>", vec![ext("/a.js")]),
            ("<svg><script href=/a.js />", vec![ext("/a.js")]),
            (
                "<base href='//x.example/'>",
                vec![Found::Base(b"//x.example/".to_vec())],
            ),
            (
                "<script src=/a.js integrity=sha384-abc>",
                vec![Found::External {
                    src: b"/a.js".to_vec(),
                    integrity: true,
                }],
            ),
        ] {
            assert_eq!(scan(page), want, "{page}");
        }
    }

    #[test]
    fn a_script_does_not_hide_behind_another_reading_of_the_page() {
        let evil = ext("//evil.example/x.js");
        for before in [
            "<!-- ",
            "<!-- <script type=text/plain> -->",
            "<!-- <script src=/a.js> --><b title='",
            "<style><!-- </style>",
            "<svg><style><!-- </style>",
            "<textarea>",
            "<![CDATA[ ",
            "<iframe srcdoc=\"",
        ] {
            let page = format!("{before}<script src=//evil.example/x.js></script>");
            assert!(scan(&page).contains(&evil), "{page}");
        }
        for before in [
            "<!-- <script> -->",
            "<!-- <script a=\" -->",
            "<!-- <base a=\" -->",
        ] {
            for after in ["", "<p a=\">"] {
                let page = format!("{before}<script src=//evil.example/x.js></script>{after}");
                let found = scan(&page);
                assert!(
                    matches!(found.as_slice(), [Found::Inline(_) | Found::Unreadable, ..]),
                    "{page}"
                );
            }
        }
    }

    /// Mixes of tokens in front of a script: it is found, or it is in a script that is reported.
    #[test]
    fn no_mix_of_tokens_hides_a_script() {
        const TOKENS: [&str; 24] = [
            "<script",
            "</script",
            ">",
            "/>",
            " ",
            "<",
            "\"",
            "'",
            "=",
            "<!--",
            "-->",
            "src=/a.js",
            "type=text/plain",
            "type=module",
            "a",
            "<style>",
            "</style>",
            "<base",
            "href=",
            "\r\n",
            "</",
            "<svg>",
            "x",
            "/",
        ];
        let mut n = 1u32;
        for _ in 0..20_000 {
            let mut page = String::new();
            for _ in 0..12 {
                // xorshift
                n ^= n << 13;
                n ^= n >> 17;
                n ^= n << 5;
                page.push_str(TOKENS[n as usize % TOKENS.len()]);
            }
            page.push_str("<script src=//evil.example/x.js></script>");
            let found = scan(&page);
            let reported = found.iter().any(|f| match f {
                Found::External { src, .. } => src.ends_with(b"//evil.example/x.js"),
                Found::Inline(_) | Found::Unreadable => true,
                Found::Base(_) => false,
            });
            assert!(reported, "{page}: {found:?}");
        }
    }
}
