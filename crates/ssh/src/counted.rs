//! The stream under russh, counted: how much came and went, when something last came, how it ended,
//! and a cut that ends it at once (docs/SSH.md section 7.5).
//!
//! russh tells none of it. Its session is a task of its own that outlives its handle, so the cut is also
//! the one sure way to end a connection: every read and write fails from then on, and russh's task ends.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use asya_connect_ipc::StreamEnd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::time::Instant;

/// RFC 4253 section 4.2: the line is at most 255 bytes long, its end included.
const LONGEST_LINE: usize = 255;

/// Lines that may come before it; russh gives up after as many.
const MOST_LINES: u8 = 21;

/// How a stream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// By the other side, in order.
    Closed,
    /// It was reset.
    Reset,
    /// The network gave it up.
    TimedOut,
}

/// What the silence rules look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Seen {
    /// All bytes that came.
    pub(crate) received: u64,
    /// When the last of them came, or when the stream began.
    pub(crate) last_in: Instant,
    /// When the user first typed since then.
    pub(crate) typed: Option<Instant>,
}

/// The server's first line, as it comes by.
#[derive(Debug, Default)]
struct Hello {
    line: Vec<u8>,
    lines: u8,
    /// Nothing more is looked at.
    done: bool,
    version: Option<String>,
}

impl Hello {
    fn look(&mut self, bytes: &[u8]) {
        for byte in bytes {
            if self.done {
                return;
            }
            if *byte == b'\n' {
                self.end_line();
            } else if self.line.len() < LONGEST_LINE {
                self.line.push(*byte);
            } else {
                self.done = true;
            }
        }
    }

    fn end_line(&mut self) {
        let line = std::mem::take(&mut self.line);
        let line = line.strip_suffix(b"\r").unwrap_or(&line);
        self.lines += 1;
        if line.starts_with(b"SSH-") {
            self.version = Some(String::from_utf8_lossy(line).into_owned());
            self.done = true;
        } else if self.lines >= MOST_LINES {
            self.done = true;
        }
    }
}

#[derive(Debug)]
struct State {
    seen: Seen,
    sent: u64,
    hello: Hello,
    end: Option<End>,
    cut: bool,
    /// Somebody waits for the next byte.
    awaited: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    /// The silence rules should look again.
    news: Notify,
}

/// What is known of a stream. Clones see the same one.
#[derive(Debug, Clone)]
pub(crate) struct Meter(Arc<Shared>);

impl Meter {
    /// A stream that begins now.
    pub(crate) fn new() -> Self {
        Self(Arc::new(Shared {
            state: Mutex::new(State {
                seen: Seen {
                    received: 0,
                    last_in: Instant::now(),
                    typed: None,
                },
                sent: 0,
                hello: Hello::default(),
                end: None,
                cut: false,
                awaited: false,
                reader: None,
                writer: None,
            }),
            news: Notify::new(),
        }))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Nothing in here leaves it half changed.
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn seen(&self) -> Seen {
        self.state().seen
    }

    /// The server's first line, once it came.
    pub(crate) fn version(&self) -> Option<String> {
        self.state().hello.version.clone()
    }

    /// How the stream ended, if it did.
    pub(crate) fn end(&self) -> Option<End> {
        self.state().end
    }

    /// How the connection ended that the stream is a relay of. It counts more than what the relay's own
    /// end looks like.
    pub(crate) fn ended(&self, why: StreamEnd) {
        let end = match why {
            StreamEnd::Closed | StreamEnd::Other => End::Closed,
            StreamEnd::Reset => End::Reset,
            StreamEnd::TimedOut => End::TimedOut,
        };
        self.state().end = Some(end);
    }

    /// The user typed, or the terminal sent something for them.
    pub(crate) fn typed(&self) {
        let mut state = self.state();
        if state.seen.typed.is_none() {
            state.seen.typed = Some(Instant::now());
            drop(state);
            self.0.news.notify_one();
        }
    }

    /// Resolves when the user typed for the first time since something came, or when something comes
    /// that [`await_bytes`](Self::await_bytes) asked for.
    pub(crate) async fn news(&self) {
        self.0.news.notified().await;
    }

    /// Have [`news`](Self::news) tell the next byte.
    pub(crate) fn await_bytes(&self) {
        self.state().awaited = true;
    }

    /// Ends the stream now, whatever it does.
    pub(crate) fn cut(&self) {
        let mut state = self.state();
        state.cut = true;
        let wakers = [state.reader.take(), state.writer.take()];
        drop(state);
        for waker in wakers.into_iter().flatten() {
            waker.wake();
        }
    }

    /// Fails if the stream was cut; else remembers whom to wake when it is.
    fn pass(&self, cx: &Context<'_>, reading: bool) -> io::Result<()> {
        let mut state = self.state();
        if state.cut {
            return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
        }
        let waker = if reading {
            &mut state.reader
        } else {
            &mut state.writer
        };
        match waker {
            Some(waker) => waker.clone_from(cx.waker()),
            None => *waker = Some(cx.waker().clone()),
        }
        Ok(())
    }

    fn came(&self, bytes: &[u8]) {
        let mut state = self.state();
        if bytes.is_empty() {
            state.end.get_or_insert(End::Closed);
            return;
        }
        state.seen = Seen {
            received: state.seen.received.saturating_add(bytes.len() as u64),
            last_in: Instant::now(),
            typed: None,
        };
        state.hello.look(bytes);
        if std::mem::take(&mut state.awaited) {
            drop(state);
            self.0.news.notify_one();
        }
    }

    fn went(&self, bytes: usize) {
        let mut state = self.state();
        state.sent = state.sent.saturating_add(bytes as u64);
    }

    fn failed(&self, error: &io::Error) {
        self.state().end.get_or_insert(end_of(error));
    }
}

/// What kind of end an error is.
pub(crate) fn end_of(error: &io::Error) -> End {
    match error.kind() {
        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe => End::Reset,
        io::ErrorKind::TimedOut
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::NetworkDown => End::TimedOut,
        _ => End::Closed,
    }
}

/// A stream that is counted.
#[derive(Debug)]
pub(crate) struct Counted<S> {
    inner: S,
    meter: Meter,
}

impl<S> Counted<S> {
    pub(crate) fn new(inner: S, meter: Meter) -> Self {
        Self { inner, meter }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.meter.pass(cx, true)?;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let read = Pin::new(&mut this.inner).poll_read(cx, buf);
        match &read {
            Poll::Ready(Ok(())) => this
                .meter
                .came(buf.filled().get(before..).unwrap_or_default()),
            Poll::Ready(Err(error)) => this.meter.failed(error),
            Poll::Pending => {}
        }
        read
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.meter.pass(cx, false)?;
        let written = Pin::new(&mut this.inner).poll_write(cx, buf);
        match &written {
            Poll::Ready(Ok(bytes)) => this.meter.went(*bytes),
            Poll::Ready(Err(error)) => this.meter.failed(error),
            Poll::Pending => {}
        }
        written
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.meter.pass(cx, false)?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Never an error: russh tells its handler why a connection ended only if this went well.
        let this = self.get_mut();
        if this.meter.pass(cx, false).is_err() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_shutdown(cx).map(|shut| {
            if let Err(error) = shut {
                this.meter.failed(&error);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::advance;

    use super::*;

    fn counted() -> (
        Counted<tokio::io::DuplexStream>,
        tokio::io::DuplexStream,
        Meter,
    ) {
        let (near, far) = tokio::io::duplex(1024);
        let meter = Meter::new();
        (Counted::new(near, meter.clone()), far, meter)
    }

    #[tokio::test(start_paused = true)]
    async fn both_ways_and_the_last_byte_are_counted() {
        let (mut stream, mut far, meter) = counted();
        let began = meter.seen().last_in;
        advance(Duration::from_secs(3)).await;
        far.write_all(b"hello").await.unwrap();
        let mut got = [0; 5];
        stream.read_exact(&mut got).await.unwrap();
        stream.write_all(b"ab").await.unwrap();
        let seen = meter.seen();
        assert_eq!((seen.received, meter.state().sent), (5, 2));
        assert_eq!(seen.last_in - began, Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn typing_is_remembered_from_its_first_key_until_something_comes() {
        let (mut stream, mut far, meter) = counted();
        meter.typed();
        let first = meter.seen().typed.unwrap();
        advance(Duration::from_secs(1)).await;
        meter.typed();
        assert_eq!(meter.seen().typed, Some(first));
        meter.news().await;
        meter.await_bytes();
        far.write_all(b"x").await.unwrap();
        stream.read_u8().await.unwrap();
        assert_eq!(meter.seen().typed, None);
        meter.news().await;
    }

    #[tokio::test]
    async fn a_cut_wakes_whoever_waits() {
        let (stream, mut far, meter) = counted();
        let (mut read, mut write) = tokio::io::split(stream);
        let reader = tokio::spawn(async move { read.read_u8().await });
        // More than fits, so that it waits.
        let writer = tokio::spawn(async move { write.write_all(&[0; 4096]).await });
        tokio::task::yield_now().await;
        meter.cut();
        assert!(reader.await.unwrap().is_err());
        assert!(writer.await.unwrap().is_err());
        // What was written before the cut is still there, and then the stream ends.
        let mut rest = Vec::new();
        far.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest.len(), 1024);
    }

    #[tokio::test]
    async fn the_end_is_remembered_and_the_main_process_knows_better() {
        let (mut stream, far, meter) = counted();
        drop(far);
        assert_eq!(stream.read(&mut [0; 4]).await.unwrap(), 0);
        assert_eq!(meter.end(), Some(End::Closed));
        meter.ended(StreamEnd::Reset);
        assert_eq!(meter.end(), Some(End::Reset));
    }

    #[test]
    fn the_first_line_is_found_behind_others() {
        let mut hello = Hello::default();
        hello.look(b"Welcome\r\nto us\nSSH-2.0-Made");
        assert!(hello.version.is_none());
        hello.look(b"Up_1.0 test\r\nSSH-2.0-Other\r\n");
        assert_eq!(hello.version.as_deref(), Some("SSH-2.0-MadeUp_1.0 test"));
    }

    #[test]
    fn what_is_no_ssh_is_not_kept() {
        let mut long = Hello::default();
        long.look(&[b'a'; 10_000]);
        assert!(long.done && long.version.is_none() && long.line.len() <= LONGEST_LINE);
        let mut many = Hello::default();
        many.look("x\n".repeat(1000).as_bytes());
        assert!(many.done && many.lines == MOST_LINES);
    }
}
