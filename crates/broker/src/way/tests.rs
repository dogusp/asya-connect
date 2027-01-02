//! Ways whose ends a worker really gets, taken as a worker takes them.

use std::time::Duration;

use asya_connect_ipc::ServerStream;
use proptest::prelude::*;
use tokio::io::{DuplexStream, duplex};

use super::*;
use crate::relay::{MAX_RELAYS, Relay, Relays, TooManyRelays};

/// Waits for `what`, and fails the test if it hangs.
async fn soon<F: Future>(what: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), what)
        .await
        .unwrap()
}

/// A worker's end, checked and registered as the worker does it.
fn taken(handover: Handover) -> ServerStream {
    assert_eq!(handover.kind, StreamKind::Relayed);
    assert!(handover.relay.is_none());
    handover.handles.into_stream_of(handover.kind).unwrap()
}

/// Two workers with a way between them that is carried.
fn two_workers() -> (ServerStream, ServerStream) {
    let (one, other, way) = Way::new().unwrap();
    tokio::spawn(way.run());
    (taken(one), taken(other))
}

/// A worker, and something of this process.
fn worker_and_other() -> (ServerStream, DuplexStream) {
    let (ours, theirs) = duplex(4096);
    let (handover, way) = Way::to(theirs).unwrap();
    tokio::spawn(way.run());
    (taken(handover), ours)
}

async fn read_all(from: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut all = Vec::new();
    soon(from.read_to_end(&mut all)).await.unwrap();
    all
}

/// Bytes that show when one is missing, doubled or in the wrong place.
fn pattern(count: usize, seed: usize) -> Vec<u8> {
    (0..count).map(|n| ((n + seed) * 31 % 251) as u8).collect()
}

async fn each_half_ends_by_itself(
    mut one: impl AsyncRead + AsyncWrite + Unpin,
    mut other: impl AsyncRead + AsyncWrite + Unpin,
) {
    one.write_all(b"the question").await.unwrap();
    one.shutdown().await.unwrap();
    assert_eq!(read_all(&mut other).await, b"the question");
    other.write_all(b"the answer").await.unwrap();
    other.shutdown().await.unwrap();
    assert_eq!(read_all(&mut one).await, b"the answer");
}

#[tokio::test]
async fn either_side_can_end_its_half_first() {
    let (one, other) = two_workers();
    each_half_ends_by_itself(one, other).await;
    let (one, other) = two_workers();
    each_half_ends_by_itself(other, one).await;
    let (worker, other) = worker_and_other();
    each_half_ends_by_itself(worker, other).await;
    let (worker, other) = worker_and_other();
    each_half_ends_by_itself(other, worker).await;
}

#[tokio::test]
async fn a_side_that_is_gone_is_read_as_the_end_and_refuses_what_is_written() {
    let (mut one, other) = two_workers();
    drop(other);
    assert_eq!(read_all(&mut one).await, b"");
    soon(async {
        while one.write_all(&[0; 1024]).await.is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// What was written before is not lost with whoever wrote it.
#[tokio::test]
async fn last_words_arrive() {
    let (mut one, mut other) = two_workers();
    let words = pattern(50_000, 1);
    one.write_all(&words).await.unwrap();
    drop(one);
    assert!(read_all(&mut other).await == words);
}

/// A way ends when both directions are over, and its place among the relays is free again.
#[tokio::test]
async fn a_way_counts_as_a_relay_does() {
    let mut relays = Relays::default();
    let mut ends = Vec::new();
    // All places but one are taken by what needs no descriptor.
    for _ in 1..MAX_RELAYS {
        let (server, relay_s_server) = duplex(16);
        let (up, relay_s_up) = duplex(16);
        let (down, relay_s_down) = duplex(16);
        let relay = Relay::between(relay_s_server, relay_s_up, relay_s_down);
        relays.start(relay, |_| async {}).unwrap();
        ends.push((server, up, down));
    }
    let (handover, way) = Way::to(duplex(16).1).unwrap();
    drop(way);
    assert_eq!(
        read_all(&mut taken(handover)).await,
        b"",
        "it was never carried"
    );

    let (ours, theirs) = duplex(16);
    let (handover, way) = Way::to(theirs).unwrap();
    let worker = taken(handover);
    relays.start_way(way).unwrap();
    let (refused, way) = Way::to(duplex(16).1).unwrap();
    assert_eq!(relays.start_way(way), Err(TooManyRelays));
    assert_eq!(read_all(&mut taken(refused)).await, b"");

    drop((ours, worker));
    soon(async {
        while relays.living() == MAX_RELAYS {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    // The session ends, and nobody is waited for.
    let (mut ours, theirs) = duplex(16);
    let (_handover, way) = Way::to(theirs).unwrap();
    relays.start_way(way).unwrap();
    relays.end(Duration::ZERO).await;
    assert_eq!(read_all(&mut ours).await, b"");
}

/// Bytes wait where they are until they are read, in this process no more than a block.
#[tokio::test]
async fn who_does_not_read_is_not_written_for() {
    let (mut one, mut other) = two_workers();
    let mut written = 0;
    let block = [7; 16 * 1024];
    // Two pairs and the block between them, each at most doubled by the system's own count.
    let most = 2 * 2 * 2 * 64 * 1024 + 2 * BLOCK_BYTES;
    while let Ok(count) = tokio::time::timeout(Duration::from_millis(300), one.write(&block)).await
    {
        written += count.unwrap();
        assert!(written <= most, "{written} bytes wait");
    }
    one.shutdown().await.unwrap();
    assert_eq!(read_all(&mut other).await.len(), written);
}

#[test]
fn without_a_runtime_there_is_no_way() {
    assert!(Way::new().is_err());
}

/// Nothing that is started from here gets an end.
#[cfg(unix)]
#[tokio::test]
async fn no_end_is_inherited() {
    use rustix::io::{FdFlags, fcntl_getfd};

    let (one, _other, _way) = Way::new().unwrap();
    let stream = taken(one);
    assert!(fcntl_getfd(&stream).unwrap().contains(FdFlags::CLOEXEC));
}

/// Writes `pieces`, ends its half, and reads the other's whole.
async fn talk(mut stream: ServerStream, pieces: Vec<Vec<u8>>, room: usize) -> Vec<u8> {
    let mut all = Vec::new();
    let mut block = vec![0; room];
    let (mut from, mut to) = split(&mut stream);
    let writing = async {
        for piece in pieces {
            to.write_all(&piece).await.unwrap();
            tokio::task::yield_now().await;
        }
        to.shutdown().await.unwrap();
    };
    let reading = async {
        loop {
            match from.read(&mut block).await.unwrap() {
                0 => break,
                count => all.extend_from_slice(&block[..count]),
            }
        }
    };
    tokio::join!(writing, reading);
    all
}

fn pieces() -> impl Strategy<Value = Vec<Vec<u8>>> {
    prop::collection::vec(
        (0..100_000_usize, any::<u8>()).prop_map(|(count, seed)| pattern(count, seed.into())),
        0..6,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Every byte arrives once and in order, whatever the sizes, and each half ends after its last one.
    #[test]
    fn bytes_and_half_closes_are_kept(
        one_says in pieces(),
        other_says in pieces(),
        rooms in (1_usize..70_000, 1_usize..70_000),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (one_said, other_said) = (one_says.concat(), other_says.concat());
        let (one_heard, other_heard) = runtime.block_on(async {
            let (one, other) = two_workers();
            soon(async {
                tokio::join!(talk(one, one_says, rooms.0), talk(other, other_says, rooms.1))
            })
            .await
        });
        prop_assert!(one_heard == other_said);
        prop_assert!(other_heard == one_said);
    }
}
