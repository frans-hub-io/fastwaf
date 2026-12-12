//! Request model (contract §3.1).

use std::net::IpAddr;

use crate::ids::HeaderList;

/// The request line and headers as delivered by the adapter. Borrowed from the adapter message.
#[derive(Clone, Copy, Debug)]
pub struct RequestHead<'a> {
    /// Raw method.
    pub method: &'a [u8],
    /// Raw `:path` (ext_proc) or `X-Forwarded-Uri` / path suffix (forward-auth).
    pub path_and_query: &'a [u8],
    /// `:authority` or `host`.
    pub authority: &'a [u8],
    /// `:scheme`.
    pub scheme: &'a [u8],
    /// Headers without pseudo-headers.
    pub headers: &'a HeaderList,
    /// ext_proc `source.address`; forward-auth: last `X-Forwarded-For` hop.
    pub client_ip: Option<IpAddr>,
    /// `x-request-id` from the gateway, logged only (at most 128 bytes).
    pub gateway_request_id: Option<&'a [u8]>,
    /// W3C `traceparent`.
    pub trace_parent: Option<&'a [u8]>,
    /// The gateway ended the request stream with the headers: no body follows. ext_proc:
    /// `HttpHeaders.end_of_stream` of the request headers; forward-auth and ext_authz: true when
    /// the call carries no body bytes. Body presence comes only from this flag, never from
    /// `content-length` or `transfer-encoding` (HTTP/2 and HTTP/3 bodies need neither).
    pub end_of_stream: bool,
}

impl RequestHead<'_> {
    /// Largest `gateway_request_id` that is logged.
    pub const MAX_GATEWAY_REQUEST_ID_LEN: usize = 128;
}

/// Response status and headers.
#[derive(Clone, Copy, Debug)]
pub struct ResponseHead<'a> {
    /// HTTP status.
    pub status: u16,
    /// Response headers.
    pub headers: &'a HeaderList,
}

/// One delivered body chunk.
#[derive(Clone, Copy, Debug)]
pub struct BodyChunk<'a> {
    /// Chunk bytes.
    pub data: &'a [u8],
    /// The gateway saw the end of the body with this chunk.
    pub end_of_stream: bool,
    /// true when no further chunk will be delivered to FastWAF for this direction
    /// (ext_proc BUFFERED_PARTIAL: always true; STREAMED: equals end_of_stream; forward-auth: true)
    pub last_delivery: bool,
}
