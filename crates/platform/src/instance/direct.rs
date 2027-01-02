//! What Windows and macOS share: a later start talks to the running instance itself, over a pipe or a
//! socket. Nothing here depends on the system; it is tested everywhere, over streams in memory.
//!
//! One exchange per connection: one frame ([`asya_connect_ipc::framed`]) with the request, one with
//! the answer, both `postcard`. The instance reads at most one frame of 64 KiB, gives each connection
//! [`CLIENT_LIMIT`], and at most [`MAX_CLIENTS`] at a time; what is no request is answered
//! [`Answer::Rejected`] or nothing.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::time::Duration;

use asya_connect_ipc::framed::{self, HandlesIn, Progress, Reader};
use asya_connect_ipc::{BoundedString, BoundedVec, HelperMessage};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};

use super::{
    Accepting, ActivationRequest, InstanceError, InstanceEvent, MAX_URI_LEN, MAX_URIS,
    PlatformData, Refusal, Request, UntrustedLink, queue, stop_accepting, validate_request,
};

/// How long one later start may take.
const CLIENT_LIMIT: Duration = Duration::from_secs(5);
/// How many later starts are served at once; the next ones wait for their turn.
const MAX_CLIENTS: usize = 8;
/// How long a later start waits before it looks again.
const LOOK_AGAIN: Duration = Duration::from_millis(100);
/// How often taking connections may fail before the instance says that it is not found any more.
const MAX_FAILURES: u32 = 20;
/// How long those that are being answered have when the instance stops.
const LAST_ANSWERS: Duration = Duration::from_secs(1);

/// A request, as it travels.
#[derive(Debug, Serialize, Deserialize)]
enum Ask {
    Activate,
    Open(BoundedVec<BoundedString<MAX_URI_LEN>, MAX_URIS>),
}

impl HelperMessage for Ask {
    fn name(&self) -> &'static str {
        match self {
            Self::Activate => "Activate",
            Self::Open(_) => "Open",
        }
    }
}

/// What the running instance says to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Answer {
    Accepted,
    Quitting,
    Busy,
    Rejected,
}

impl HelperMessage for Answer {
    fn name(&self) -> &'static str {
        match self {
            Self::Accepted => "Accepted",
            Self::Quitting => "Quitting",
            Self::Busy => "Busy",
            Self::Rejected => "Rejected",
        }
    }
}

/// A request in one frame.
fn encode(request: &ActivationRequest) -> Result<Vec<u8>, InstanceError> {
    const TOO_LONG: InstanceError =
        InstanceError::InvalidRequest("its links are longer than 64 KiB together");
    let ask = match &request.request {
        Request::Activate => Ask::Activate,
        Request::Open(links) => {
            let links = links
                .iter()
                .map(|link| BoundedString::new(link.wire()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| TOO_LONG)?;
            Ask::Open(BoundedVec::new(links).map_err(|_| TOO_LONG)?)
        }
        Request::Action(action) => match *action {},
    };
    frame(&ask).ok_or(TOO_LONG)
}

fn frame<M: HelperMessage>(message: &M) -> Option<Vec<u8>> {
    let payload = message.encode().ok()?;
    let mut frame = framed::header(0, u32::try_from(payload.len()).ok()?).to_vec();
    frame.extend_from_slice(&payload);
    Some(frame)
}

/// The request in a frame's payload, every link checked.
fn decode(payload: &[u8]) -> Option<ActivationRequest> {
    let request = match Ask::decode(payload).ok()? {
        Ask::Activate => Request::Activate,
        Ask::Open(links) => Request::Open(
            links
                .into_inner()
                .into_iter()
                .map(|link| UntrustedLink::new(link.into_inner()))
                .collect::<Result<_, _>>()
                .ok()?,
        ),
    };
    validate_request(&request).ok()?;
    Some(ActivationRequest {
        request,
        platform_data: PlatformData::default(),
    })
}

#[cfg(feature = "fuzzing")]
pub(super) fn fuzz_request(payload: &[u8]) -> Result<(), &'static str> {
    let Some(request) = decode(payload) else {
        return Ok(());
    };
    let frame = encode(&request).map_err(|_| "an accepted request cannot be written")?;
    let again = frame
        .get(framed::HEADER_BYTES..)
        .and_then(decode)
        .ok_or("a written request is not accepted")?;
    if again == request {
        Ok(())
    } else {
        Err("a written request is read as another one")
    }
}

/// The payload of the next frame; `None` when the stream ended before it or is no such stream.
async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut reader = Reader::<Infallible>::new(HandlesIn::Refused);
    loop {
        let room = reader.room().map_err(io::Error::other)?;
        let count = stream.read(room).await?;
        match reader.took(count, Vec::new()).map_err(io::Error::other)? {
            Progress::More => {}
            Progress::Frame(frame) => return Ok(Some(frame.payload)),
            Progress::End => return Ok(None),
        }
    }
}

/// Where later starts come in.
pub(super) trait Listener: Send + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// The next one that is the user's. Cancel safe: a dropped call has lost nobody.
    fn accept(&mut self) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// The task that serves later starts. Dropping it stops it, in its own time.
#[derive(Debug)]
pub(super) struct Service {
    /// Never sends; that it is gone is the message.
    stop: oneshot::Sender<Infallible>,
    task: tokio::task::JoinHandle<()>,
}

impl Service {
    /// Serves `listener`, which holds the name: when it is dropped the next start can have it.
    pub(super) fn start(
        listener: impl Listener,
        accepting: Accepting,
        events: mpsc::Sender<InstanceEvent>,
    ) -> Self {
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(serve(listener, accepting, events, stopped));
        Self { stop, task }
    }

    /// Stops serving and waits until the name is free.
    pub(super) async fn release(self) -> Result<(), InstanceError> {
        drop(self.stop);
        self.task.await.map_err(InstanceError::system)
    }
}

async fn serve<L: Listener>(
    mut listener: L,
    accepting: Accepting,
    events: mpsc::Sender<InstanceEvent>,
    mut stopped: oneshot::Receiver<Infallible>,
) {
    let mut clients = JoinSet::new();
    let mut failures = 0;
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            Some(_) = clients.join_next() => {}
            came = listener.accept(), if clients.len() < MAX_CLIENTS => match came {
                Ok(stream) => {
                    failures = 0;
                    clients.spawn(answer(stream, accepting.clone()));
                }
                Err(_) if failures < MAX_FAILURES => {
                    failures += 1;
                    tokio::time::sleep(LOOK_AGAIN).await;
                }
                Err(_) => {
                    stop_accepting(&accepting);
                    drop(listener);
                    // Waits for room rather than lose it; fails only when nobody listens any more.
                    let _sent = events.send(InstanceEvent::NameLost).await;
                    return;
                }
            },
        }
    }
    // Whoever was told "accepted" must hear it, or it would ask the next instance again.
    let _all = timeout(LAST_ANSWERS, async {
        while clients.join_next().await.is_some() {}
    })
    .await;
}

/// Serves one later start.
async fn answer(mut stream: impl AsyncRead + AsyncWrite + Unpin, accepting: Accepting) {
    let exchange = async {
        let Some(payload) = read_frame(&mut stream).await? else {
            return Ok(());
        };
        let answer = match decode(&payload) {
            None => Answer::Rejected,
            Some(request) => match queue(&accepting, request) {
                Ok(()) => Answer::Accepted,
                Err(Refusal::Quitting) => Answer::Quitting,
                Err(Refusal::Busy) => Answer::Busy,
                Err(Refusal::Invalid(_)) => Answer::Rejected,
            },
        };
        if let Some(frame) = frame(&answer) {
            stream.write_all(&frame).await?;
            stream.flush().await?;
        }
        // On Windows an answer that was not read yet goes with this end: wait for the other one to
        // close first. Nothing more is taken from it.
        stream.read(&mut [0]).await.map(|_| ())
    };
    // A start that says nothing, nonsense or leaves has only itself to blame.
    let _done: Result<io::Result<()>, _> = timeout(CLIENT_LIMIT, exchange).await;
}

/// How a later start gets at the name and at who has it.
pub(super) trait Place: Sync {
    type Mine: Send;
    type Stream: AsyncRead + AsyncWrite + Unpin + Send;

    /// Takes the name; `None` when somebody has it.
    fn own(&self) -> impl Future<Output = Result<Option<Self::Mine>, InstanceError>> + Send;

    /// Reaches whoever has the name, checked to be Asya Connect; `None` when it cannot be reached at
    /// this moment.
    fn reach(&self) -> impl Future<Output = Result<Option<Self::Stream>, InstanceError>> + Send;

    /// What it means that somebody had the name for the whole time `waited` and was never reached. Where
    /// any program can take the name it may be any, which must not keep Asya Connect from starting
    /// ([`InstanceError::NameHeldByOther`]); where the name is in our own folder it is an Asya Connect
    /// that hangs ([`InstanceError::NotResponding`]), beside which no other may run.
    fn never_reached(waited: Duration) -> InstanceError;
}

/// Takes the name, or hands `request` to whoever has it (`None`), within `limit`.
///
/// An Asya Connect that was reached and recognised and does not answer hangs. What to make of one that
/// was never reached says [`Place::never_reached`].
pub(super) async fn settle<P: Place>(
    place: &P,
    request: &ActivationRequest,
    limit: Duration,
) -> Result<Option<P::Mine>, InstanceError> {
    let frame = encode(request)?;
    let by = Instant::now() + limit;
    let mut quitting = false;
    let mut recognised = false;
    loop {
        if let Some(mine) = place.own().await? {
            return Ok(Some(mine));
        }
        let attempt = async {
            match place.reach().await? {
                Some(stream) => {
                    recognised = true;
                    Ok(ask(stream, &frame).await)
                }
                None => Ok(None),
            }
        };
        match timeout_at(by, attempt).await {
            Ok(Ok(Some(Answer::Accepted))) => return Ok(None),
            Ok(Ok(Some(Answer::Busy))) => return Err(InstanceError::Busy),
            Ok(Ok(Some(Answer::Rejected))) => return Err(InstanceError::Rejected),
            Ok(Ok(Some(Answer::Quitting))) => quitting = true,
            // It quit in between, or has the name and does not listen yet.
            Ok(Ok(None)) => {}
            Ok(Err(error)) => return Err(error),
            Err(_elapsed) => {}
        }
        if Instant::now() + LOOK_AGAIN >= by {
            return Err(if quitting {
                InstanceError::StillQuitting { waited: limit }
            } else if recognised {
                InstanceError::NotResponding { waited: limit }
            } else {
                P::never_reached(limit)
            });
        }
        tokio::time::sleep(LOOK_AGAIN).await;
    }
}

/// One exchange; `None` when the other side was gone before it answered.
async fn ask(mut stream: impl AsyncRead + AsyncWrite + Unpin, frame: &[u8]) -> Option<Answer> {
    stream.write_all(frame).await.ok()?;
    stream.flush().await.ok()?;
    let payload = read_frame(&mut stream).await.ok()??;
    // An answer that is none is a refusal, as an unknown error is on Linux.
    Some(Answer::decode(&payload).unwrap_or(Answer::Rejected))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::DuplexStream;

    use super::super::REQUEST_QUEUE_LEN;
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A name in memory: who has it listens at the other end of a channel of streams.
    #[derive(Clone, Default)]
    struct Name(Arc<Mutex<Option<mpsc::Sender<DuplexStream>>>>);

    struct Mine {
        name: Name,
        streams: mpsc::Receiver<DuplexStream>,
    }

    impl Drop for Mine {
        fn drop(&mut self) {
            self.name.0.lock().unwrap().take();
        }
    }

    impl Listener for Mine {
        type Stream = DuplexStream;

        async fn accept(&mut self) -> io::Result<DuplexStream> {
            self.streams
                .recv()
                .await
                .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
        }
    }

    impl Place for Name {
        type Mine = Mine;
        type Stream = DuplexStream;

        async fn own(&self) -> Result<Option<Mine>, InstanceError> {
            let mut held = self.0.lock().unwrap();
            if held.is_some() {
                return Ok(None);
            }
            let (sender, streams) = mpsc::channel(4);
            *held = Some(sender);
            Ok(Some(Mine {
                name: self.clone(),
                streams,
            }))
        }

        async fn reach(&self) -> Result<Option<DuplexStream>, InstanceError> {
            let sender = self.0.lock().unwrap().clone();
            let Some(sender) = sender else {
                return Ok(None);
            };
            let (ours, theirs) = tokio::io::duplex(256);
            Ok(sender.send(theirs).await.ok().map(|()| ours))
        }

        fn never_reached(_waited: Duration) -> InstanceError {
            InstanceError::Unsettled
        }
    }

    struct Running {
        service: Service,
        accepting: Accepting,
        events: mpsc::Receiver<InstanceEvent>,
    }

    fn run(mine: Mine) -> Running {
        let (sender, events) = mpsc::channel(REQUEST_QUEUE_LEN);
        let accepting: Accepting = Arc::new(Mutex::new(Some(sender.clone())));
        Running {
            service: Service::start(mine, Arc::clone(&accepting), sender),
            accepting,
            events,
        }
    }

    const LIMIT: Duration = Duration::from_secs(5);
    const SHORT: Duration = Duration::from_millis(300);

    fn open(links: &[&str]) -> ActivationRequest {
        ActivationRequest {
            request: Request::Open(
                links
                    .iter()
                    .map(|link| UntrustedLink::new(*link).unwrap())
                    .collect(),
            ),
            platform_data: PlatformData::default(),
        }
    }

    async fn first(name: &Name) -> Result<Running, Box<dyn std::error::Error>> {
        let mine = settle(name, &open(&["ssh://h"]), LIMIT).await?;
        Ok(run(mine.ok_or("the first start did not get the name")?))
    }

    #[tokio::test]
    async fn a_later_start_hands_its_links_over() -> TestResult {
        let name = Name::default();
        let mut running = first(&name).await?;
        let request = open(&["ssh://user@example.org:2222", "rdp://example.org"]);
        assert!(settle(&name, &request, LIMIT).await?.is_none());
        assert_eq!(
            running.events.recv().await,
            Some(InstanceEvent::Request(request))
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_start_waits_for_one_that_quits_and_takes_over() -> TestResult {
        let name = Name::default();
        let running = first(&name).await?;
        stop_accepting(&running.accepting);
        let later = {
            let name = name.clone();
            tokio::spawn(async move { settle(&name, &open(&["ssh://h"]), LIMIT).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        running.service.release().await?;
        assert!(later.await??.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn one_that_never_finishes_quitting_is_reported() -> TestResult {
        let name = Name::default();
        let running = first(&name).await?;
        stop_accepting(&running.accepting);
        let result = settle(&name, &open(&["ssh://h"]), SHORT).await.map(|_| ());
        assert!(matches!(result, Err(InstanceError::StillQuitting { .. })));
        Ok(())
    }

    #[tokio::test]
    async fn one_that_hangs_is_reported() -> TestResult {
        let name = Name::default();
        // Has the name and never reads a stream.
        let _mine = name.own().await?;
        let result = settle(&name, &open(&["ssh://h"]), SHORT).await.map(|_| ());
        assert!(matches!(result, Err(InstanceError::NotResponding { .. })));
        Ok(())
    }

    /// A name that somebody has who can never be reached.
    struct Unreachable;

    impl Place for Unreachable {
        type Mine = ();
        type Stream = DuplexStream;

        async fn own(&self) -> Result<Option<()>, InstanceError> {
            Ok(None)
        }

        async fn reach(&self) -> Result<Option<DuplexStream>, InstanceError> {
            Ok(None)
        }

        fn never_reached(_waited: Duration) -> InstanceError {
            InstanceError::NameHeldByOther
        }
    }

    #[tokio::test]
    async fn one_that_was_never_reached_is_what_the_place_says() -> TestResult {
        let result = settle(&Unreachable, &open(&["ssh://h"]), SHORT).await;
        assert!(matches!(result, Err(InstanceError::NameHeldByOther)));
        Ok(())
    }

    #[tokio::test]
    async fn a_full_queue_is_busy() -> TestResult {
        let name = Name::default();
        let _running = first(&name).await?;
        for _ in 0..REQUEST_QUEUE_LEN {
            assert!(settle(&name, &open(&["ssh://h"]), LIMIT).await?.is_none());
        }
        let result = settle(&name, &open(&["ssh://h"]), LIMIT).await.map(|_| ());
        assert!(matches!(result, Err(InstanceError::Busy)));
        Ok(())
    }

    /// What the instance says to a start that sends these bytes.
    async fn said_to(name: &Name, bytes: &[u8]) -> Result<Option<Answer>, InstanceError> {
        let stream = name.reach().await?.ok_or(InstanceError::Unsettled)?;
        Ok(ask(stream, bytes).await)
    }

    #[tokio::test]
    async fn hostile_starts_are_refused_and_the_next_is_served() -> TestResult {
        let name = Name::default();
        let mut running = first(&name).await?;
        let payload = |payload: &[u8]| {
            let mut frame = framed::header(0, payload.len() as u32).to_vec();
            frame.extend_from_slice(payload);
            frame
        };
        // An unknown request, one with bytes behind it, a link that is none, and no link.
        let link = postcard::to_allocvec(&(1_u32, vec!["ssh://a\u{1b}[2J"]))?;
        for bad in [&[9][..], &[0, 0], &link, &[1, 0]] {
            assert_eq!(said_to(&name, &payload(bad)).await?, Some(Answer::Rejected));
        }
        // No frame at all, or one that states too much or brings handles: no answer.
        for bad in [
            b"GET / HTTP/1.1\r\n".to_vec(),
            framed::header(0, u32::MAX).to_vec(),
            framed::header(1, 1).to_vec(),
        ] {
            assert_eq!(said_to(&name, &bad).await?, None);
        }
        assert!(settle(&name, &open(&["ssh://h"]), LIMIT).await?.is_none());
        assert_eq!(
            running.events.recv().await,
            Some(InstanceEvent::Request(open(&["ssh://h"])))
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_answer_that_is_none_is_a_refusal() -> TestResult {
        let (ours, mut theirs) = tokio::io::duplex(64);
        let answer = tokio::spawn(async move { ask(ours, b"x").await });
        let mut frame = framed::header(0, 1).to_vec();
        frame.push(77);
        theirs.write_all(&frame).await?;
        assert_eq!(answer.await?, Some(Answer::Rejected));
        Ok(())
    }

    #[test]
    fn links_that_do_not_fit_one_frame_are_refused_here() {
        let long = format!("ssh://{}", "a".repeat(MAX_URI_LEN - 6));
        assert!(encode(&open(&[&long])).is_ok());
        assert!(matches!(
            encode(&open(&[&long; 9])),
            Err(InstanceError::InvalidRequest(_))
        ));
    }

    #[test]
    fn requests_come_back_as_they_were_sent() -> TestResult {
        let shown = ActivationRequest {
            request: Request::Activate,
            platform_data: PlatformData::default(),
        };
        for request in [shown, open(&["ssh://h", "vnc://h:5901"])] {
            let frame = encode(&request)?;
            let payload = frame.get(framed::HEADER_BYTES..).ok_or("no payload")?;
            assert_eq!(decode(payload), Some(request));
        }
        Ok(())
    }
}
