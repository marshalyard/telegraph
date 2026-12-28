//! Notices when the other side of a connection stops taking what is sent.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{sleep, Sleep};

/// A stream that fails once nothing could be written for as long as `limit`. How long it takes to have
/// something to write does not matter, nor does a slow reader, as long as it reads.
pub struct Taken<S> {
    stream: S,
    limit: Duration,
    /// There while something waits to be written.
    waiting: Option<Pin<Box<Sleep>>>,
}

impl<S> Taken<S> {
    pub fn new(stream: S, limit: Duration) -> Self {
        Self {
            stream,
            limit,
            waiting: None,
        }
    }

    fn watch<T>(
        &mut self,
        context: &mut Context<'_>,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if result.is_ready() {
            self.waiting = None;
            return result;
        }
        let limit = self.limit;
        let waiting = self.waiting.get_or_insert_with(|| Box::pin(sleep(limit)));
        let over = waiting.as_mut().poll(context);
        over.map(|()| Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Taken<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Taken<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(context, bytes);
        self.watch(context, result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        parts: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(context, parts);
        self.watch(context, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    use super::*;

    const LIMIT: Duration = Duration::from_millis(400);

    #[tokio::test]
    async fn only_a_reader_that_stopped_is_given_up() {
        let (near, mut far) = duplex(10);
        let mut near = Taken::new(near, LIMIT);
        let reading = async {
            for _ in 0..8 {
                sleep(LIMIT / 4).await;
                far.read_exact(&mut [0; 10]).await.unwrap();
            }
        };
        // Takes twice the limit in all, and leaves the last 10 bytes unread.
        let both = async { tokio::join!(near.write_all(&[1; 90]), reading) };
        let (written, ()) = timeout(LIMIT * 5, both).await.unwrap();
        written.unwrap();
        // Having nothing to write is not silence.
        sleep(LIMIT * 2).await;
        far.read_exact(&mut [0; 10]).await.unwrap();
        near.write_all(&[1; 10]).await.unwrap();
        let problem = near.write_all(&[1; 10]).await.unwrap_err();
        assert_eq!(problem.kind(), io::ErrorKind::TimedOut);
    }
}
