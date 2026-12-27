//! Path normalization (contract §4.6, FW-R21, ADR-27).
//!
//! Steps, in order: split at the first `?`; decode `%XX` exactly once; split into segments at
//! literal `/` only (a decoded `%2F` is never a separator); remove dot segments (RFC 3986
//! §5.2.4) on the decoded segments; merge repeated `/`; keep case.
//!
//! Two forms come out. [`NormalizedPath::canonical`] is the routing form: valid UTF-8 where only
//! `%` (as `%25`), a decoded `/` (as `%2F`), control bytes and bytes of invalid UTF-8 sequences
//! stay percent-encoded, so it can be decoded again without ambiguity. [`NormalizedPath::decoded`]
//! is the fully decoded byte form for signatures (night 2).
//!
//! Some servers read a path differently: they strip `;` path parameters from each segment
//! before resolving dot segments, or treat `\` as a separator. A path with a `;` in a
//! segment, a backslash or an encoded slash is flagged ([`PathIssues::AMBIGUOUS`]), and
//! [`other_paths`] gives the paths as such servers would resolve them; static rules use all
//! (see [`crate::statics`]).

/// Problems found while normalizing. Bit set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PathIssues(u16);

impl PathIssues {
    /// `%` not followed by two hex digits.
    pub const INVALID_ESCAPE: PathIssues = PathIssues(1);
    /// A decoded `%` (from `%25`) followed by two hex digits.
    pub const DOUBLE_ENCODING: PathIssues = PathIssues(1 << 1);
    /// Overlong UTF-8 sequence (for example `%C0%AF`).
    pub const OVERLONG_UTF8: PathIssues = PathIssues(1 << 2);
    /// Other invalid UTF-8.
    pub const INVALID_UTF8: PathIssues = PathIssues(1 << 3);
    /// NUL byte (raw or `%00`).
    pub const NUL: PathIssues = PathIssues(1 << 4);
    /// Backslash (raw or `%5C`).
    pub const BACKSLASH: PathIssues = PathIssues(1 << 5);
    /// Encoded slash `%2F`.
    pub const ENCODED_SLASH: PathIssues = PathIssues(1 << 6);
    /// Dot segments were removed (informational).
    pub const DOT_SEGMENTS: PathIssues = PathIssues(1 << 7);
    /// Repeated slashes were merged (informational).
    pub const MERGED_SLASHES: PathIssues = PathIssues(1 << 8);
    /// A segment that is `.` or `..` followed by `;` path parameters (raw or `%3B`).
    pub const DOT_PARAMETER: PathIssues = PathIssues(1 << 9);
    /// A segment with a `;` (raw or `%3B`; informational, see [`PathIssues::AMBIGUOUS`]).
    pub const PATH_PARAMETER: PathIssues = PathIssues(1 << 10);

    /// Issues that are findings in every normalization mode (hard in strict mode).
    pub const ALWAYS: PathIssues = PathIssues(0b10_0001_1111);
    /// Issues that make the path resolve differently on some servers (`;` path parameters,
    /// backslash, encoded slash): a static `allow` rule never applies to such a path.
    pub const AMBIGUOUS: PathIssues = PathIssues(0b110_0110_0000);
    /// Issues after which the routing form differs from the path as sent in a way some servers
    /// do not follow: the [`PathIssues::AMBIGUOUS`] ones, removed dot segments (literal or
    /// percent-encoded) and merged slashes. A gateway that does not normalize the path the same
    /// way may route it to another handler, so static `allow` and `tag` rules and the matched
    /// operation's relaxations never apply to such a path.
    pub const UNRESOLVED: PathIssues = PathIssues(0b111_1110_0000);
    /// Issues that only count in strict normalization.
    pub const STRICT_ONLY: PathIssues = PathIssues(0b110_0000);

    /// True when no issue is set.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// True when any issue of `other` is set.
    pub fn intersects(self, other: PathIssues) -> bool {
        self.0 & other.0 != 0
    }

    /// True when every issue of `other` is set.
    pub fn contains(self, other: PathIssues) -> bool {
        self.0 & other.0 == other.0
    }

    /// Issues in either set.
    pub const fn union(self, other: PathIssues) -> PathIssues {
        PathIssues(self.0 | other.0)
    }

    /// Issues in both sets.
    pub fn and(self, other: PathIssues) -> PathIssues {
        PathIssues(self.0 & other.0)
    }

    fn insert(&mut self, other: PathIssues) {
        self.0 |= other.0;
    }

    /// Each set issue with its stable code, in bit order.
    pub fn codes(self) -> impl Iterator<Item = (PathIssues, &'static str)> {
        const ALL: [(PathIssues, &str); 11] = [
            (PathIssues::INVALID_ESCAPE, "path.invalidEscape"),
            (PathIssues::DOUBLE_ENCODING, "path.doubleEncoding"),
            (PathIssues::OVERLONG_UTF8, "path.overlongUtf8"),
            (PathIssues::INVALID_UTF8, "path.invalidUtf8"),
            (PathIssues::NUL, "path.nul"),
            (PathIssues::BACKSLASH, "path.backslash"),
            (PathIssues::ENCODED_SLASH, "path.encodedSlash"),
            (PathIssues::DOT_SEGMENTS, "path.dotSegments"),
            (PathIssues::MERGED_SLASHES, "path.mergedSlashes"),
            (PathIssues::DOT_PARAMETER, "path.dotSegmentParameter"),
            (PathIssues::PATH_PARAMETER, "path.parameter"),
        ];
        ALL.into_iter().filter(move |(f, _)| self.contains(*f))
    }
}

/// A normalized path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedPath {
    /// Routing form (see the module docs). Always starts with `/`.
    pub canonical: String,
    /// Fully decoded bytes (a decoded `%2F` is a `/` here).
    pub decoded: Vec<u8>,
    /// The path as sent, without what follows a literal `;` in a segment, then decoded. `None`
    /// without such a `;`.
    pub stripped: Option<Vec<u8>>,
    /// Problems found.
    pub issues: PathIssues,
}

/// Splits a raw `:path` at the first `?` into path and query.
pub fn split_path_query(raw: &[u8]) -> (&[u8], Option<&[u8]>) {
    match memchr::memchr(b'?', raw) {
        Some(i) => (&raw[..i], Some(&raw[i + 1..])),
        None => (raw, None),
    }
}

#[derive(Clone, Copy)]
struct Unit {
    byte: u8,
    decoded: bool,
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Normalizes the path part (without query) of a request target. The caller checks that it
/// starts with `/`; a path that does not is treated as if it did.
pub fn normalize_path(raw: &[u8]) -> NormalizedPath {
    let mut issues = PathIssues::default();
    let mut units: Vec<Unit> = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let b = raw[i];
        if b == b'%' {
            let h = raw.get(i + 1).copied().and_then(hex_val);
            let l = raw.get(i + 2).copied().and_then(hex_val);
            if let (Some(h), Some(l)) = (h, l) {
                let v = (h << 4) | l;
                if v == b'/' {
                    issues.insert(PathIssues::ENCODED_SLASH);
                }
                units.push(Unit {
                    byte: v,
                    decoded: true,
                });
                i += 3;
                continue;
            }
            issues.insert(PathIssues::INVALID_ESCAPE);
        }
        units.push(Unit {
            byte: b,
            decoded: false,
        });
        i += 1;
    }
    for (k, u) in units.iter().enumerate() {
        match u.byte {
            0 => issues.insert(PathIssues::NUL),
            b'\\' => issues.insert(PathIssues::BACKSLASH),
            b'%' if u.decoded => {
                let h = units.get(k + 1).is_some_and(|n| hex_val(n.byte).is_some());
                let l = units.get(k + 2).is_some_and(|n| hex_val(n.byte).is_some());
                if h && l {
                    issues.insert(PathIssues::DOUBLE_ENCODING);
                }
            }
            _ => {}
        }
    }

    let body: &[Unit] = match units.first() {
        Some(u) if u.byte == b'/' && !u.decoded => &units[1..],
        _ => &units[..],
    };
    let mut input: Vec<&[Unit]> = body.split(|u| u.byte == b'/' && !u.decoded).collect();
    if input.is_empty() {
        input.push(&[]);
    }
    let is_dot = |s: &[Unit]| s.len() == 1 && s[0].byte == b'.';
    let is_dotdot = |s: &[Unit]| s.len() == 2 && s[0].byte == b'.' && s[1].byte == b'.';
    for seg in &input {
        if let Some(semi) = seg.iter().position(|u| u.byte == b';') {
            issues.insert(PathIssues::PATH_PARAMETER);
            if is_dot(&seg[..semi]) || is_dotdot(&seg[..semi]) {
                issues.insert(PathIssues::DOT_PARAMETER);
            }
        }
    }
    let parameter = |u: &Unit| u.byte == b';' && !u.decoded;
    let stripped = body.iter().any(parameter).then(|| {
        let mut all = Vec::with_capacity(body.len() + 1);
        for seg in &input {
            all.push(b'/');
            all.extend(seg.iter().take_while(|u| !parameter(u)).map(|u| u.byte));
        }
        all
    });
    let mut out: Vec<&[Unit]> = Vec::with_capacity(input.len());
    let n = input.len();
    for (idx, seg) in input.iter().enumerate() {
        let last = idx + 1 == n;
        if is_dot(seg) {
            issues.insert(PathIssues::DOT_SEGMENTS);
            if last {
                out.push(&[]);
            }
        } else if is_dotdot(seg) {
            issues.insert(PathIssues::DOT_SEGMENTS);
            out.pop();
            if last {
                out.push(&[]);
            }
        } else {
            out.push(seg);
        }
    }
    let total = out.len();
    let mut merged: Vec<&[Unit]> = Vec::with_capacity(total);
    for (idx, seg) in out.into_iter().enumerate() {
        if seg.is_empty() && idx + 1 != total {
            issues.insert(PathIssues::MERGED_SLASHES);
            continue;
        }
        merged.push(seg);
    }
    let mut flat: Vec<Unit> = Vec::with_capacity(raw.len() + 1);
    for seg in &merged {
        flat.push(Unit {
            byte: b'/',
            decoded: false,
        });
        flat.extend_from_slice(seg);
    }
    if flat.is_empty() {
        flat.push(Unit {
            byte: b'/',
            decoded: false,
        });
    }
    let decoded: Vec<u8> = flat.iter().map(|u| u.byte).collect();
    let mut invalid = vec![false; decoded.len()];
    let mut pos = 0;
    while pos < decoded.len() {
        match std::str::from_utf8(&decoded[pos..]) {
            Ok(_) => break,
            Err(e) => {
                let start = pos + e.valid_up_to();
                let mut len = e.error_len().unwrap_or(decoded.len() - start);
                if is_overlong(&decoded[start..]) {
                    issues.insert(PathIssues::OVERLONG_UTF8);
                    let want = match decoded[start] {
                        0xC0 | 0xC1 => 2,
                        0xE0 => 3,
                        _ => 4,
                    };
                    let cont = decoded[start + 1..]
                        .iter()
                        .take(want - 1)
                        .take_while(|b| (0x80..=0xBF).contains(*b))
                        .count();
                    len = len.max(1 + cont);
                } else {
                    issues.insert(PathIssues::INVALID_UTF8);
                }
                for flag in invalid.iter_mut().skip(start).take(len.max(1)) {
                    *flag = true;
                }
                pos = start + len.max(1);
            }
        }
    }
    let mut canonical: Vec<u8> = Vec::with_capacity(decoded.len() + 8);
    for (k, u) in flat.iter().enumerate() {
        let b = u.byte;
        let encode = (b == b'/' && u.decoded)
            || b == b'%'
            || b < 0x20
            || b == 0x7f
            || invalid.get(k).copied().unwrap_or(false);
        if encode {
            push_pct(&mut canonical, b);
        } else {
            canonical.push(b);
        }
    }
    let canonical = String::from_utf8(canonical)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    NormalizedPath {
        canonical,
        decoded,
        stripped,
        issues,
    }
}

/// The other ways servers resolve the path when it has a [`PathIssues::AMBIGUOUS`] issue (in the
/// routing form of [`NormalizedPath::canonical`], merged slashes, case kept): they split at `\` and
/// at decoded `/` and strip `;` path parameters, some after decoding and some before.
pub fn other_paths(path: &NormalizedPath) -> Vec<String> {
    if !path.issues.intersects(PathIssues::AMBIGUOUS) {
        return Vec::new();
    }
    let mut out = vec![resolve(&path.decoded, true)];
    if let Some(s) = &path.stripped {
        let s = resolve(s, false);
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

fn resolve(decoded: &[u8], strip: bool) -> String {
    let mut out: Vec<&[u8]> = Vec::new();
    for seg in decoded.split(|b| *b == b'/' || *b == b'\\') {
        let seg = match seg.iter().position(|b| *b == b';') {
            Some(i) if strip => &seg[..i],
            _ => seg,
        };
        match seg {
            b"" | b"." => {}
            b".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let mut bytes: Vec<u8> = Vec::with_capacity(decoded.len() + 1);
    for seg in &out {
        bytes.push(b'/');
        bytes.extend_from_slice(seg);
    }
    if bytes.is_empty() || decoded.ends_with(b"/") {
        bytes.push(b'/');
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut canonical = Vec::with_capacity(text.len() + 8);
    for b in text.bytes() {
        if b == b'%' || b < 0x20 || b == 0x7f {
            push_pct(&mut canonical, b);
        } else {
            canonical.push(b);
        }
    }
    String::from_utf8_lossy(&canonical).into_owned()
}

fn push_pct(out: &mut Vec<u8>, b: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push(b'%');
    out.push(HEX[usize::from(b >> 4)]);
    out.push(HEX[usize::from(b & 15)]);
}

fn is_overlong(s: &[u8]) -> bool {
    match (s.first(), s.get(1)) {
        (Some(0xC0 | 0xC1), _) => true,
        (Some(0xE0), Some(n)) => (0x80..=0x9F).contains(n),
        (Some(0xF0), Some(n)) => (0x80..=0x8F).contains(n),
        _ => false,
    }
}

/// Decodes the escapes [`normalize_path`] leaves in the canonical form (used for path
/// parameter values). Returns the bytes; invalid escapes are kept literally.
pub fn decode_canonical(s: &str) -> Vec<u8> {
    let raw = s.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && let (Some(h), Some(l)) = (
                raw.get(i + 1).copied().and_then(hex_val),
                raw.get(i + 2).copied().and_then(hex_val),
            )
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}
