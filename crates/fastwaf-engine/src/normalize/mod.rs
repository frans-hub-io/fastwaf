//! Step 0 and step 3 of the pipeline: request-target normalization, query, cookies, protocol
//! checks, header limits and content-type parsing (contract §4.6, ADR-27, FW-R20..R22).

pub mod content_type;
pub mod path;
pub mod protocol;
pub mod query;

pub use content_type::{BodyKind, DEFAULT_ALLOWED_CONTENT_TYPES, InvalidContentType, MediaType};
pub use path::{
    NormalizedPath, PathIssues, alternate_path, decode_canonical, normalize_path, split_path_query,
};
pub use protocol::{
    Framing, HeaderLimitIssue, ProtocolIssue, check_header_limits, check_protocol, is_tchar,
};
pub use query::{Arg, Cookie, TooManyArgs, form_decode, parse_args, parse_cookies};
