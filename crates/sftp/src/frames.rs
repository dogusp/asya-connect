//! Bytes of the stream to packets and back: a length of four bytes, then as many bytes (draft
//! section 3).

use std::collections::VecDeque;
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use crate::wire::{MAX_PACKET, WireError};

/// The length before a packet.
const LENGTH: usize = 4;

/// What came and was not looked at yet: one buffer, as large as the largest packet, for good. A length
/// that lies has nothing allocated.
pub(crate) struct Incoming {
    buffer: Vec<u8>,
    start: usize,
    end: usize,
}

impl Incoming {
    pub(crate) fn new() -> Self {
        Incoming {
            buffer: vec![0; LENGTH + MAX_PACKET],
            start: 0,
            end: 0,
        }
    }

    /// Reads once; 0 is the end of the stream. To be called only after [`Incoming::packet`] gave none,
    /// which is what makes sure that there is room.
    pub(crate) fn poll_fill<S: AsyncRead + Unpin>(
        &mut self,
        stream: &mut S,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<usize>> {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        } else if self.start > 0 && self.buffer.len() - self.start < self.wanted() {
            self.buffer.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        let mut room = ReadBuf::new(self.buffer.get_mut(self.end..).unwrap_or_default());
        if room.remaining() == 0 {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        ready!(Pin::new(stream).poll_read(context, &mut room))?;
        let count = room.filled().len();
        self.end += count;
        Poll::Ready(Ok(count))
    }

    /// The next packet, without its length, if all of it is here. It stays readable until the next
    /// [`Incoming::poll_fill`].
    pub(crate) fn packet(&mut self) -> Result<Option<Range<usize>>, WireError> {
        let Some(length) = self.waiting().first_chunk::<LENGTH>() else {
            return Ok(None);
        };
        let length = u32::from_be_bytes(*length);
        let bytes = usize::try_from(length)
            .ok()
            .filter(|bytes| (1..=MAX_PACKET).contains(bytes))
            .ok_or(WireError::Length(length))?;
        let from = self.start + LENGTH;
        if self.end - from < bytes {
            return Ok(None);
        }
        self.start = from + bytes;
        Ok(Some(from..self.start))
    }

    /// The bytes of a packet.
    pub(crate) fn bytes(&self, packet: Range<usize>) -> &[u8] {
        self.buffer.get(packet).unwrap_or_default()
    }

    /// What came and is no whole packet yet.
    pub(crate) fn waiting(&self) -> &[u8] {
        self.bytes(self.start..self.end)
    }

    /// How long the unfinished packet is, as far as that is known, with its length. Only used after
    /// [`Incoming::packet`] found the length good.
    fn wanted(&self) -> usize {
        self.waiting()
            .first_chunk::<LENGTH>()
            .and_then(|length| usize::try_from(u32::from_be_bytes(*length)).ok())
            .map_or(LENGTH, |bytes| LENGTH.saturating_add(bytes))
    }
}

/// What is to be sent. It is filled only when all before it was taken, so it holds little more than
/// [`Outgoing::ENOUGH`] and one packet.
pub(crate) struct Outgoing {
    bytes: Vec<u8>,
    written: usize,
    /// Where each packet ends, and its id.
    ends: VecDeque<(usize, u32)>,
    flushed: bool,
    /// When the stream last took something, or had to begin.
    pub(crate) moved: Instant,
}

impl Outgoing {
    /// From here on no further packet is added.
    pub(crate) const ENOUGH: usize = 64 * 1024;

    pub(crate) fn new() -> Self {
        Outgoing {
            bytes: Vec::new(),
            written: 0,
            ends: VecDeque::new(),
            flushed: true,
            moved: Instant::now(),
        }
    }

    /// Everything was written and flushed.
    pub(crate) fn is_done(&self) -> bool {
        self.bytes.is_empty() && self.flushed
    }

    pub(crate) fn is_enough(&self) -> bool {
        self.bytes.len() >= Self::ENOUGH
    }

    /// Lets `write` append the packet with this id.
    pub(crate) fn push(&mut self, id: u32, write: impl FnOnce(&mut Vec<u8>)) {
        if self.is_done() {
            self.moved = Instant::now();
        }
        write(&mut self.bytes);
        self.ends.push_back((self.bytes.len(), id));
        self.flushed = false;
    }

    /// Writes and flushes until the stream takes no more; `sent` is told each packet the stream has.
    pub(crate) fn poll_send<S: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        context: &mut Context<'_>,
        mut sent: impl FnMut(u32, Instant),
    ) -> Poll<io::Result<()>> {
        while let Some(rest) = self
            .bytes
            .get(self.written..)
            .filter(|rest| !rest.is_empty())
        {
            let count = ready!(Pin::new(&mut *stream).poll_write(context, rest))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += count;
            self.moved = Instant::now();
            while let Some((_, id)) = self.ends.pop_front_if(|(end, _)| *end <= self.written) {
                sent(id, self.moved);
            }
        }
        self.bytes.clear();
        self.written = 0;
        if !self.flushed {
            ready!(Pin::new(stream).poll_flush(context))?;
            self.flushed = true;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::task::Waker;

    /// Gives its bytes in pieces of the given sizes, over and over.
    struct Pieces<'a> {
        bytes: &'a [u8],
        sizes: std::iter::Cycle<std::slice::Iter<'a, usize>>,
    }

    impl AsyncRead for Pieces<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let size = self.sizes.next().copied().unwrap_or(1);
            let count = size.min(buffer.remaining()).min(self.bytes.len());
            let bytes = self.bytes;
            let (now, rest) = bytes.split_at(count);
            buffer.put_slice(now);
            self.bytes = rest;
            Poll::Ready(Ok(()))
        }
    }

    fn read_all(stream: &mut Pieces<'_>) -> Result<Vec<Vec<u8>>, WireError> {
        let mut context = Context::from_waker(Waker::noop());
        let mut incoming = Incoming::new();
        let mut packets = Vec::new();
        loop {
            while let Some(packet) = incoming.packet()? {
                packets.push(incoming.bytes(packet).to_vec());
            }
            match incoming.poll_fill(stream, &mut context) {
                Poll::Ready(Ok(0)) => return Ok(packets),
                Poll::Ready(Ok(_)) => {}
                other => panic!("{other:?}"),
            }
        }
    }

    proptest! {
        /// However the stream is cut, the same packets come out.
        #[test]
        fn any_split_gives_the_same_packets(
            packets in prop::collection::vec(
                prop_oneof![
                    8 => prop::collection::vec(any::<u8>(), 1..200),
                    1 => (MAX_PACKET - 3..=MAX_PACKET).prop_map(|length| vec![7; length]),
                ],
                0..12,
            ),
            sizes in prop::collection::vec(1_usize..70_000, 1..6),
        ) {
            let mut bytes = Vec::new();
            for packet in &packets {
                bytes.extend((packet.len() as u32).to_be_bytes());
                bytes.extend(packet);
            }
            let mut stream = Pieces { bytes: &bytes, sizes: sizes.iter().cycle() };
            prop_assert_eq!(read_all(&mut stream), Ok(packets));
        }
    }

    #[test]
    fn a_length_of_nothing_or_too_much_is_refused() {
        for length in [0, MAX_PACKET as u32 + 1, u32::MAX] {
            let bytes = length.to_be_bytes();
            let mut stream = Pieces {
                bytes: &bytes,
                sizes: [1].iter().cycle(),
            };
            assert_eq!(read_all(&mut stream), Err(WireError::Length(length)));
        }
    }

    #[test]
    fn what_is_sent_is_told_packet_by_packet() {
        /// Takes three bytes, then none until asked again.
        struct Slow(Vec<u8>, bool);
        impl AsyncWrite for Slow {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.1 = !self.1;
                if !self.1 {
                    return Poll::Pending;
                }
                let count = bytes.len().min(3);
                self.0.extend(&bytes[..count]);
                Poll::Ready(Ok(count))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut context = Context::from_waker(Waker::noop());
        let mut stream = Slow(Vec::new(), false);
        let mut outgoing = Outgoing::new();
        assert!(outgoing.is_done());
        outgoing.push(1, |out| out.extend(b"abcd"));
        outgoing.push(2, |out| out.extend(b"efg"));
        assert!(!outgoing.is_done());
        let mut told = Vec::new();
        let mut rounds = Vec::new();
        while outgoing
            .poll_send(&mut stream, &mut context, |id, _| told.push(id))
            .is_pending()
        {
            rounds.push(told.clone());
        }
        assert_eq!(rounds, [vec![], vec![1]]);
        assert_eq!(told, [1, 2]);
        assert_eq!(stream.0, b"abcdefg");
        assert!(outgoing.is_done());
    }
}
