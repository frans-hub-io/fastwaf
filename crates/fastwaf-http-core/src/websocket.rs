//! WebSocket messages between client and backend (RFC 6455).
//!
//! Without a [`WebSocketOptions`] filter and without an inspector that wants the messages, an
//! accepted WebSocket is a tunnel for bytes. Otherwise the proxy reads every frame and writes it
//! anew:
//!
//! - a frame or message over its limit, a reserved bit or opcode, a wrong mask, a wrong order of
//!   fragments, a malformed control or close frame and text that is not UTF-8 close the
//!   connection with 1009, 1002 or 1007;
//! - extensions are taken out of the handshake, so no message is compressed. A backend that
//!   chooses one all the same, or answers the handshake with a wrong `Sec-WebSocket-Accept`,
//!   gives 502;
//! - an inspected message is forwarded in one frame after its decision. Control frames are
//!   forwarded at once and are not inspected.

use std::io;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::{Buf, Bytes, BytesMut};
use http::HeaderMap;
use http::header::{SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::inspect::{Buffer, MemoryBudget, Session, ask};
use crate::response::OnFailure;
use crate::tunnel::until_quiet;

const READ: usize = 8 * 1024;
/// Fragments of one message.
const MAX_FRAGMENTS: u32 = 4096;
/// Time for a last close frame, and for the answer to a forwarded one.
const CLOSING: Duration = Duration::from_secs(1);
const CLOSE_ANSWER: Duration = Duration::from_secs(10);

/// Limits of the messages of a WebSocket, for both directions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WebSocketOptions {
    /// The longest payload of a frame.
    pub max_frame_bytes: usize,
    /// The longest message, all its fragments together.
    pub max_message_bytes: usize,
}

impl Default for WebSocketOptions {
    fn default() -> Self {
        WebSocketOptions {
            max_frame_bytes: 1024 * 1024,
            max_message_bytes: 1024 * 1024,
        }
    }
}

/// How the messages of a WebSocket are inspected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageInspection {
    /// What a failure of the hook means.
    pub on_failure: OnFailure,
    /// The longest message the hook wants to see. Where the rule sets no
    /// [`WebSocketOptions`], messages up to this size are accepted, and at least up to the
    /// default.
    pub max_message_bytes: usize,
}

/// A complete WebSocket message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSocketMessage {
    /// Sent by the client; otherwise by the backend.
    pub from_client: bool,
    /// A text message, which is valid UTF-8; otherwise a binary one.
    pub text: bool,
    /// The payload.
    pub data: Bytes,
}

/// The decision on a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageDecision {
    /// Forward it.
    Forward,
    /// Drop it and close the connection.
    Close {
        /// The close code for its sender; one that may not be sent counts as 1008 (policy
        /// violation).
        code: u16,
        /// The reason; cut to 123 bytes.
        reason: String,
    },
}

/// How the messages of one WebSocket are treated.
pub(crate) struct Messages {
    pub(crate) options: WebSocketOptions,
    pub(crate) hook: Option<Hook>,
    pub(crate) budget: Arc<dyn MemoryBudget>,
}

pub(crate) struct Hook {
    pub(crate) session: Arc<Session>,
    pub(crate) timeout: Duration,
    pub(crate) on_failure: OnFailure,
    pub(crate) max_message_bytes: usize,
}

/// A key for a handshake with a backend.
pub(crate) fn new_key() -> Option<String> {
    let mut key = [0_u8; 16];
    getrandom::fill(&mut key).ok()?;
    Some(STANDARD.encode(key))
}

/// Whether a backend answered the handshake in `request` as it must.
pub(crate) fn accepted(request: &HeaderMap, response: &HeaderMap) -> bool {
    let Some(key) = request.get(SEC_WEBSOCKET_KEY) else {
        return false;
    };
    let mut text = key.as_bytes().to_vec();
    text.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let want = STANDARD.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, &text));
    response
        .get(SEC_WEBSOCKET_ACCEPT)
        .is_some_and(|v| v.as_bytes() == want.as_bytes())
}

const CONTINUATION: u8 = 0;
const TEXT: u8 = 1;
const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

const NORMAL: u16 = 1000;
const GOING_AWAY: u16 = 1001;
const PROTOCOL_ERROR: u16 = 1002;
const NOT_UTF8: u16 = 1007;
const POLICY: u16 = 1008;
const TOO_BIG: u16 = 1009;
const INTERNAL: u16 = 1011;

fn may_be_sent(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// Why a connection is closed: what its sender is told.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Violation {
    code: u16,
    reason: String,
}

impl Violation {
    fn new(code: u16) -> Self {
        Violation {
            code,
            reason: String::new(),
        }
    }
}

type Checked<T> = Result<T, Violation>;

/// Checks UTF-8 that arrives in parts.
#[derive(Default)]
struct Utf8 {
    /// The beginning of a character.
    open: Vec<u8>,
}

impl Utf8 {
    fn feed(&mut self, mut data: &[u8]) -> bool {
        while !self.open.is_empty() {
            let Some((first, rest)) = data.split_first() else {
                return true;
            };
            self.open.push(*first);
            data = rest;
            match std::str::from_utf8(&self.open) {
                Ok(_) => self.open.clear(),
                Err(e) if e.error_len().is_some() => return false,
                Err(_) => {}
            }
        }
        match std::str::from_utf8(data) {
            Ok(_) => true,
            Err(e) if e.error_len().is_some() => false,
            Err(e) => {
                self.open.extend_from_slice(&data[e.valid_up_to()..]);
                true
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Frame {
    fin: bool,
    opcode: u8,
    data: Bytes,
}

struct Open {
    fin: bool,
    opcode: u8,
    mask: Option<[u8; 4]>,
    length: usize,
    /// Payload bytes read.
    read: usize,
}

struct Message {
    text: bool,
    size: usize,
    fragments: u32,
    utf8: Utf8,
}

/// Reads the frames of one direction.
struct Reader {
    options: WebSocketOptions,
    from_client: bool,
    /// Joins the fragments of a message.
    join: bool,
    frame: Option<Open>,
    message: Option<Message>,
    data: Buffer,
    control: Vec<u8>,
}

impl Reader {
    fn new(options: WebSocketOptions, from_client: bool, join: bool) -> Self {
        Reader {
            options,
            from_client,
            join,
            frame: None,
            message: None,
            data: Buffer::growing(options.max_message_bytes),
            control: Vec::new(),
        }
    }

    fn header(&mut self, input: &mut BytesMut) -> Checked<Option<Open>> {
        let wrong = || Violation::new(PROTOCOL_ERROR);
        let &[first, second, ..] = &input[..] else {
            return Ok(None);
        };
        let (fin, opcode) = (first & 0x80 != 0, first & 0x0f);
        let masked = second & 0x80 != 0;
        let control = opcode >= CLOSE;
        if first & 0x70 != 0
            || !matches!(opcode, CONTINUATION | TEXT | BINARY | CLOSE | PING | PONG)
            || masked != self.from_client
            || control && (!fin || second & 0x7f > 125)
            || !control && (opcode == CONTINUATION) != self.message.is_some()
        {
            return Err(wrong());
        }
        let wide = match second & 0x7f {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let size = 2 + wide + if masked { 4 } else { 0 };
        if input.len() < size {
            return Ok(None);
        }
        let head = input.split_to(size);
        let digits = &head[2..2 + wide];
        let length = match wide {
            0 => u64::from(second & 0x7f),
            _ => digits.iter().fold(0, |n, b| n << 8 | u64::from(*b)),
        };
        let shortest = match wide {
            0 => 0,
            2 => 126,
            _ => 1 << 16,
        };
        if length < shortest || length > i64::MAX as u64 {
            return Err(wrong());
        }
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        if !control {
            let message = self.message.get_or_insert_with(|| Message {
                text: opcode == TEXT,
                size: 0,
                fragments: 0,
                utf8: Utf8::default(),
            });
            message.fragments += 1;
            message.size = message.size.saturating_add(length);
            if length > self.options.max_frame_bytes
                || message.size > self.options.max_message_bytes
                || message.fragments > MAX_FRAGMENTS
            {
                return Err(Violation::new(TOO_BIG));
            }
        }
        Ok(Some(Open {
            fin,
            opcode,
            mask: head[2 + wide..].try_into().ok(),
            length,
            read: 0,
        }))
    }

    /// The next complete frame, or message when fragments are joined. Used bytes are removed
    /// from `input`.
    fn next(&mut self, input: &mut BytesMut, budget: &dyn MemoryBudget) -> Checked<Option<Frame>> {
        loop {
            let frame = match self.frame.take() {
                Some(frame) => frame,
                None => match self.header(input)? {
                    Some(frame) => frame,
                    None => return Ok(None),
                },
            };
            let frame = self.frame.insert(frame);
            let n = input.len().min(frame.length - frame.read);
            let part = &mut input[..n];
            if let Some(mask) = frame.mask {
                for (i, b) in part.iter_mut().enumerate() {
                    *b ^= mask[(frame.read + i) % 4];
                }
            }
            let control = frame.opcode >= CLOSE;
            if control {
                self.control.extend_from_slice(part);
            } else {
                let message = self.message.as_mut();
                if message.is_some_and(|m| m.text && !m.utf8.feed(part)) {
                    return Err(Violation::new(NOT_UTF8));
                }
                self.data
                    .push(part, budget)
                    .map_err(|_| Violation::new(INTERNAL))?;
            }
            input.advance(n);
            frame.read += n;
            if frame.read < frame.length {
                return Ok(None);
            }
            let (fin, opcode) = (frame.fin, frame.opcode);
            self.frame = None;
            if control {
                let data = Bytes::from(std::mem::take(&mut self.control));
                if opcode == CLOSE {
                    check_close(&data)?;
                }
                return Ok(Some(Frame { fin, opcode, data }));
            }
            let text = self.message.as_ref().is_some_and(|m| m.text);
            if fin {
                let ended = self.message.take();
                if ended.is_some_and(|m| !m.utf8.open.is_empty()) {
                    return Err(Violation::new(NOT_UTF8));
                }
            } else if self.join {
                continue;
            }
            let opcode = match (self.join, text) {
                (false, _) => opcode,
                (true, true) => TEXT,
                (true, false) => BINARY,
            };
            let next = Buffer::growing(self.options.max_message_bytes);
            let data = std::mem::replace(&mut self.data, next).finish();
            return Ok(Some(Frame { fin, opcode, data }));
        }
    }
}

fn check_close(data: &[u8]) -> Checked<()> {
    match data {
        [] => Ok(()),
        [a, b, reason @ ..] if may_be_sent(u16::from_be_bytes([*a, *b])) => {
            let valid = std::str::from_utf8(reason).is_ok();
            valid.then_some(()).ok_or_else(|| Violation::new(NOT_UTF8))
        }
        _ => Err(Violation::new(PROTOCOL_ERROR)),
    }
}

/// Writes the frames of one direction.
struct Writer<W> {
    io: W,
    /// Frames to a backend are masked.
    mask: bool,
    /// Nothing may follow: a close frame was sent, or a frame was not sent to its end.
    ended: bool,
}

impl<W: AsyncWrite + Unpin> Writer<W> {
    async fn send(&mut self, frame: &Frame) -> io::Result<()> {
        if self.ended {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.ended = true;
        let mut out = Vec::with_capacity(14 + frame.data.len().min(READ));
        out.push(u8::from(frame.fin) << 7 | frame.opcode);
        let bit = u8::from(self.mask) << 7;
        let length = frame.data.len();
        if let Some(n) = u8::try_from(length).ok().filter(|n| *n < 126) {
            out.push(bit | n);
        } else if let Ok(n) = u16::try_from(length) {
            out.push(bit | 126);
            out.extend_from_slice(&n.to_be_bytes());
        } else {
            out.push(bit | 127);
            out.extend_from_slice(&(length as u64).to_be_bytes());
        }
        if self.mask {
            let mut key = [0_u8; 4];
            getrandom::fill(&mut key).map_err(io::Error::other)?;
            out.extend_from_slice(&key);
            for part in frame.data.chunks(READ) {
                // A part is a multiple of four bytes long, except for the last.
                out.extend(part.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k));
                self.io.write_all(&out).await?;
                out.clear();
            }
            self.io.write_all(&out).await?;
        } else if length < READ {
            out.extend_from_slice(&frame.data);
            self.io.write_all(&out).await?;
        } else {
            self.io.write_all(&out).await?;
            self.io.write_all(&frame.data).await?;
        }
        self.io.flush().await?;
        self.ended = frame.opcode == CLOSE;
        Ok(())
    }

    /// A close frame when one can still be sent, and the end of the stream.
    async fn close(&mut self, why: &Violation) {
        let mut data = why.code.to_be_bytes().to_vec();
        let mut end = why.reason.len().min(123);
        while !why.reason.is_char_boundary(end) {
            end -= 1;
        }
        data.extend_from_slice(&why.reason.as_bytes()[..end]);
        let frame = Frame {
            fin: true,
            opcode: CLOSE,
            data: data.into(),
        };
        let _ = tokio::time::timeout(CLOSING, async {
            let _ = self.send(&frame).await;
            self.io.shutdown().await
        })
        .await;
    }
}

enum PumpEnd {
    /// A close frame was forwarded.
    Closed,
    /// The sender went away without one, or the receiver takes nothing more.
    Gone,
    Violation(Violation),
}

async fn pump<R: AsyncRead, W: AsyncWrite>(
    from: &mut ReadHalf<R>,
    to: &mut Writer<WriteHalf<W>>,
    mut input: BytesMut,
    from_client: bool,
    messages: &Messages,
    last: &Mutex<Instant>,
) -> PumpEnd {
    let touch = || {
        if let Ok(mut l) = last.lock() {
            *l = Instant::now();
        }
    };
    let mut reader = Reader::new(messages.options, from_client, messages.hook.is_some());
    loop {
        match reader.next(&mut input, &*messages.budget) {
            Err(violation) => return PumpEnd::Violation(violation),
            Ok(Some(frame)) => {
                if frame.opcode < CLOSE
                    && let Some(hook) = &messages.hook
                    && let Err(violation) = hook.decide(&frame, from_client).await
                {
                    return PumpEnd::Violation(violation);
                }
                if to.send(&frame).await.is_err() {
                    return PumpEnd::Gone;
                }
                touch();
                if frame.opcode == CLOSE {
                    return PumpEnd::Closed;
                }
            }
            Ok(None) => {
                input.reserve(READ);
                let mut limited = (&mut *from).take(READ as u64);
                match limited.read_buf(&mut input).await {
                    Ok(n) if n > 0 => touch(),
                    _ => return PumpEnd::Gone,
                }
            }
        }
    }
}

impl Hook {
    async fn decide(&self, frame: &Frame, from_client: bool) -> Checked<()> {
        let message = WebSocketMessage {
            from_client,
            text: frame.opcode == TEXT,
            data: frame.data.clone(),
        };
        let asked = ask(&self.session, self.timeout, |i| {
            i.websocket_message(message)
        });
        match (asked.await, self.on_failure) {
            (Ok(MessageDecision::Forward), _) | (Err(_), OnFailure::Open) => Ok(()),
            (Ok(MessageDecision::Close { code, reason }), _) => Err(Violation {
                code: if may_be_sent(code) { code } else { POLICY },
                reason,
            }),
            (Err(_), OnFailure::Close) => Err(Violation::new(INTERNAL)),
        }
    }
}

/// Forwards messages both ways until the WebSocket is closed, a side went away, a rule was
/// broken, nothing moved for `idle`, or shortly before `drain_deadline` passed after `drain`.
/// `early` are bytes the client sent already.
pub(crate) async fn run<C, B>(
    client: C,
    backend: B,
    early: BytesMut,
    messages: &Messages,
    idle: Duration,
    drain: &CancellationToken,
    drain_deadline: Duration,
) where
    C: AsyncRead + AsyncWrite,
    B: AsyncRead + AsyncWrite,
{
    let last = Mutex::new(Instant::now());
    let (mut client_read, io) = tokio::io::split(client);
    let mut client = Writer {
        io,
        mask: false,
        ended: false,
    };
    let (mut backend_read, io) = tokio::io::split(backend);
    let mut backend = Writer {
        io,
        mask: true,
        ended: false,
    };
    // What each side is told in the end.
    let (to_client, to_backend) = {
        let up = pump(&mut client_read, &mut backend, early, true, messages, &last);
        let down = pump(
            &mut backend_read,
            &mut client,
            BytesMut::new(),
            false,
            messages,
            &last,
        );
        let drained = async {
            drain.cancelled().await;
            let margin = CLOSING.min(drain_deadline / 10);
            tokio::time::sleep(drain_deadline.saturating_sub(margin)).await;
        };
        tokio::pin!(up, down, drained);
        let end = |from_client, end| {
            let away = Violation::new(GOING_AWAY);
            match (end, from_client) {
                (PumpEnd::Violation(v), true) => (v, away),
                (PumpEnd::Violation(v), false) => (away, v),
                (PumpEnd::Gone, _) => (away.clone(), away),
                (PumpEnd::Closed, _) => (Violation::new(NORMAL), Violation::new(NORMAL)),
            }
        };
        let first = tokio::select! {
            e = &mut up => (true, e),
            e = &mut down => (false, e),
            () = until_quiet(&last, idle) => (true, PumpEnd::Gone),
            () = &mut drained => (true, PumpEnd::Gone),
        };
        match first {
            (from_client, PumpEnd::Closed) => {
                let answer = async { if from_client { down.await } else { up.await } };
                let answer = tokio::time::timeout(CLOSE_ANSWER, answer).await;
                end(!from_client, answer.unwrap_or(PumpEnd::Gone))
            }
            (from_client, e) => end(from_client, e),
        }
    };
    tokio::join!(client.close(&to_client), backend.close(&to_backend));
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    struct Unlimited;

    impl MemoryBudget for Unlimited {
        fn try_reserve(&self, _: u64) -> Option<crate::Reservation> {
            Some(Box::new(()))
        }
    }

    const LIMITS: WebSocketOptions = WebSocketOptions {
        max_frame_bytes: 300,
        max_message_bytes: 400,
    };

    /// Unmasked frames as a backend sends them; ends with the code of the violation.
    fn read(join: bool, parts: &[&[u8]]) -> (Vec<Frame>, Option<u16>) {
        let mut reader = Reader::new(LIMITS, false, join);
        let mut input = BytesMut::new();
        let mut frames = Vec::new();
        for part in parts {
            input.extend_from_slice(part);
            loop {
                match reader.next(&mut input, &Unlimited) {
                    Ok(Some(f)) => frames.push(f),
                    Ok(None) => break,
                    Err(v) => return (frames, Some(v.code)),
                }
            }
        }
        (frames, None)
    }

    #[test]
    fn violations_have_their_codes() {
        let long = [&[0x82, 126, 1, 45][..], &[0; 301]].concat();
        let two = [&[0x02, 126, 1, 44][..], &[0; 300], &[0x80, 101]].concat();
        for (input, code) in [
            (&[0xc1, 0][..], PROTOCOL_ERROR),
            (&[0x83, 0], PROTOCOL_ERROR),
            (&[0x8b, 0], PROTOCOL_ERROR),
            (&[0x81, 0x80, 0, 0, 0, 0], PROTOCOL_ERROR),
            (&[0x80, 0], PROTOCOL_ERROR),
            (&[0x01, 0, 0x81, 0], PROTOCOL_ERROR),
            (&[0x09, 0], PROTOCOL_ERROR),
            (&[0x89, 126, 0, 126], PROTOCOL_ERROR),
            (&[0x82, 126, 0, 125], PROTOCOL_ERROR),
            (&[0x82, 127, 0, 0, 0, 0, 0, 0, 255, 255], PROTOCOL_ERROR),
            (&[0x82, 127, 128, 0, 0, 0, 0, 0, 0, 0], PROTOCOL_ERROR),
            (&[0x82, 127, 0, 0, 0, 1, 0, 0, 0, 0], TOO_BIG),
            (&long, TOO_BIG),
            (&two, TOO_BIG),
            (&[0x81, 1, 0xff], NOT_UTF8),
            (&[0x81, 2, 0xe2, 0x82], NOT_UTF8),
            (&[0x01, 1, 0xe2, 0x80, 1, b'a'], NOT_UTF8),
            (&[0x88, 1, 3], PROTOCOL_ERROR),
            (&[0x88, 2, 3, 0xed], PROTOCOL_ERROR),
            (&[0x88, 3, 3, 0xe8, 0xff], NOT_UTF8),
        ] {
            for join in [false, true] {
                assert_eq!(read(join, &[input]).1, Some(code), "{input:?}");
            }
        }
        let empty = [&[0x02, 0][..], &[0, 0].repeat(5000)].concat();
        assert_eq!(read(true, &[&empty]).1, Some(TOO_BIG));
    }

    #[test]
    fn fragments_are_joined_around_control_frames() {
        let input: &[&[u8]] = &[
            &[0x01, 1, 0xe2],
            &[0x89, 1, b'p', 0x00, 1],
            &[0x82, 0x80, 1, 0xac, 0x88, 2, 3, 0xe8],
        ];
        let (frames, code) = read(true, input);
        assert_eq!(code, None);
        let got: Vec<_> = frames
            .iter()
            .map(|f| (f.fin, f.opcode, &f.data[..]))
            .collect();
        assert_eq!(
            got,
            [
                (true, PING, &b"p"[..]),
                (true, TEXT, "\u{20ac}".as_bytes()),
                (true, CLOSE, &[3, 0xe8]),
            ]
        );
        let (frames, _) = read(false, input);
        let got: Vec<_> = frames.iter().map(|f| (f.fin, f.opcode)).collect();
        let want = [
            (false, TEXT),
            (true, PING),
            (false, CONTINUATION),
            (true, CONTINUATION),
            (true, CLOSE),
        ];
        assert_eq!(got, want);
    }

    proptest! {
        #[test]
        fn frames_survive_writing_and_reading(
            data in proptest::collection::vec(any::<u8>(), 0..70_000),
            mask: bool,
            cut in 1_usize..5000,
        ) {
            let frame = Frame { fin: true, opcode: BINARY, data: data.into() };
            let mut writer = Writer { io: Vec::new(), mask, ended: false };
            let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
            runtime.block_on(writer.send(&frame)).unwrap();
            let mut reader = Reader::new(WebSocketOptions::default(), mask, true);
            let mut input = BytesMut::new();
            let mut got = None;
            for part in writer.io.chunks(cut) {
                prop_assert!(got.is_none());
                input.extend_from_slice(part);
                got = reader.next(&mut input, &Unlimited).unwrap();
            }
            prop_assert_eq!(got, Some(frame));
        }

        #[test]
        fn utf8_in_parts_equals_utf8_at_once(
            data in proptest::collection::vec(prop_oneof![any::<u8>(), 0x80_u8..0xf5], 0..12),
            text in "\\PC{0,4}",
            cut in 1_usize..5,
        ) {
            for bytes in [data, text.into_bytes()] {
                let mut check = Utf8::default();
                let valid = bytes.chunks(cut).all(|c| check.feed(c)) && check.open.is_empty();
                prop_assert_eq!(valid, std::str::from_utf8(&bytes).is_ok());
            }
        }
    }
}
