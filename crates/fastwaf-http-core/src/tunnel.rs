//! The byte tunnel of an accepted WebSocket.

use std::io;
use std::sync::Mutex;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::inspect::Ending;
use crate::upstream::Upgraded;

const BUFFER: usize = 8 * 1024;

/// An accepted WebSocket, for the client's side of the connection to run.
pub(crate) struct Tunnel {
    pub(crate) backend: Upgraded,
    pub(crate) ending: Ending,
    pub(crate) idle: Duration,
}

async fn pump<A: AsyncRead, B: AsyncWrite>(
    mut from: ReadHalf<A>,
    mut to: WriteHalf<B>,
    first: &[u8],
    last: &Mutex<Instant>,
) -> io::Result<()> {
    let touch = || {
        if let Ok(mut l) = last.lock() {
            *l = Instant::now();
        }
    };
    to.write_all(first).await?;
    to.flush().await?;
    let mut buf = vec![0_u8; BUFFER];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return to.shutdown().await;
        }
        touch();
        to.write_all(&buf[..n]).await?;
        to.flush().await?;
        touch();
    }
}

/// Copies both ways until both sides closed, one failed, nothing moved for `idle`, or
/// `drain_deadline` passed after `drain`. `early` are bytes the client sent already.
pub(crate) async fn run<C, B>(
    client: C,
    backend: B,
    early: &[u8],
    idle: Duration,
    drain: &CancellationToken,
    drain_deadline: Duration,
) where
    C: AsyncRead + AsyncWrite,
    B: AsyncRead + AsyncWrite,
{
    let last = Mutex::new(Instant::now());
    let (cr, cw) = tokio::io::split(client);
    let (br, bw) = tokio::io::split(backend);
    let both = async {
        let _ = tokio::try_join!(pump(cr, bw, early, &last), pump(br, cw, &[], &last));
    };
    let quiet = async {
        loop {
            let at = last.lock().map_or_else(|_| Instant::now(), |l| *l) + idle;
            if at <= Instant::now() {
                return;
            }
            tokio::time::sleep_until(at).await;
        }
    };
    let drained = async {
        drain.cancelled().await;
        tokio::time::sleep(drain_deadline).await;
    };
    tokio::select! {
        () = both => {}
        () = quiet => {}
        () = drained => {}
    }
}
