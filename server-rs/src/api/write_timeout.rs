//! A connection whose writes time out: cpp-httplib's write timeout (5 seconds
//! by default), which hyper has no setting for.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

/// Wraps a stream so that a write which makes no progress for `timeout` fails
/// with `TimedOut`, which ends the connection. As with httplib, the clock runs
/// only while a write is blocked: it starts when the stream first refuses
/// bytes and is cleared by any write, flush or shutdown that completes, so a
/// slow reader that keeps taking bytes is never cut off.
pub(crate) struct WriteTimeout<S> {
    stream: S,
    timeout: Duration,
    blocked: Option<Pin<Box<Sleep>>>,
}

impl<S> WriteTimeout<S> {
    pub(crate) fn new(stream: S, timeout: Duration) -> Self {
        Self {
            stream,
            timeout,
            blocked: None,
        }
    }

    /// The result of one write-side poll of the stream: a completed one clears
    /// the clock; a blocked one starts it (or keeps it running) and fails once
    /// it has run for the timeout.
    fn deadline<T>(&mut self, cx: &mut Context<'_>, polled: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if polled.is_ready() {
            self.blocked = None;
            return polled;
        }
        let timeout = self.timeout;
        let blocked = self
            .blocked
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
        match blocked.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.blocked = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the client took no response bytes within the write timeout",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WriteTimeout<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WriteTimeout<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.stream).poll_write(cx, buf);
        this.deadline(cx, polled)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.stream).poll_write_vectored(cx, bufs);
        this.deadline(cx, polled)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.stream).poll_flush(cx);
        this.deadline(cx, polled)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.stream).poll_shutdown(cx);
        this.deadline(cx, polled)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    const TIMEOUT: Duration = Duration::from_millis(200);
    /// Long enough for any of these writes to end by itself.
    const GUARD: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn given_a_peer_that_reads_nothing_when_a_response_is_written_then_the_write_fails_once_the_timeout_has_passed()
     {
        // GIVEN a connection with room for 16 bytes whose other end reads nothing
        let (near, _far) = duplex(16);
        let mut stream = WriteTimeout::new(near, TIMEOUT);

        // WHEN a larger response is written
        let started = Instant::now();
        let written = tokio::time::timeout(GUARD, stream.write_all(&[b'x'; 1024]))
            .await
            .expect("the write ends by itself");

        // THEN it fails as timed out, no sooner than the timeout
        assert_eq!(written.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= TIMEOUT);
    }

    #[tokio::test]
    async fn given_a_slow_peer_that_keeps_reading_when_a_response_is_written_then_the_whole_response_arrives() {
        // GIVEN a connection with room for 16 bytes whose other end reads 16
        // bytes at a time, pausing for well under the timeout between reads,
        // for longer in all than the timeout
        let (near, mut far) = duplex(16);
        let mut stream = WriteTimeout::new(near, TIMEOUT);
        let reader = tokio::spawn(async move {
            let mut received = Vec::new();
            let mut chunk = [0_u8; 16];
            loop {
                tokio::time::sleep(TIMEOUT / 4).await;
                match far.read(&mut chunk).await {
                    Ok(0) | Err(_) => return received,
                    Ok(read) => received.extend_from_slice(&chunk[..read]),
                }
            }
        });

        // WHEN a response of 256 bytes is written
        let written = tokio::time::timeout(GUARD, async {
            stream.write_all(&[b'y'; 256]).await?;
            stream.shutdown().await
        })
        .await
        .expect("the write ends by itself");

        // THEN it succeeds and every byte arrives
        written.unwrap();
        drop(stream);
        assert_eq!(reader.await.unwrap(), vec![b'y'; 256]);
    }
}
