//! The framing of PORT.md 4.1 as a worker and the main process use it on macOS (`crates/ipc/src/channel/macos.rs`).
//!
//! A frame: `u16` 0xA5C0, `u8` how many descriptors, `u8` 0, `u32` how many bytes, all little-endian,
//! then the bytes. The descriptors travel with the frame's first byte.

use std::collections::VecDeque;
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::io::{Errno, FdFlags, fcntl_setfd, ioctl_fionbio};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType, recvmsg,
    sendmsg, socketpair, sockopt,
};
use tokio::io::unix::AsyncFd;

pub const HEADER: usize = 8;
pub const MOST_BYTES: usize = 65_536;
pub const MOST_HANDLES: usize = 4;
/// What may wait to be written: four of the largest frames.
const MOST_WAITING: usize = 4 * (HEADER + MOST_BYTES);
/// Room for all descriptors that one message can carry.
const ROOM: usize = rustix::cmsg_space!(ScmRights(254));
/// The buffers of both ends.
pub const SOCKET_BUFFER: usize = 256 * 1024;

#[derive(Debug)]
pub enum Error {
    /// The other side is gone, between two frames.
    Closed,
    /// The other side does not read.
    Backlogged,
    /// What came is not a frame. The channel is never read again.
    Broken(&'static str),
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Errno> for Error {
    fn from(error: Errno) -> Self {
        Self::Io(error.into())
    }
}

#[derive(Debug)]
pub struct Packet {
    pub bytes: Vec<u8>,
    pub handles: Vec<OwnedFd>,
}

/// A pair as macOS gives it, without any option set.
pub fn plain_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let (one, two) = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::empty(),
        None,
    )?;
    for end in [&one, &two] {
        fcntl_setfd(end, FdFlags::CLOEXEC)?;
    }
    Ok((one, two))
}

/// A pair with the options of PORT.md 4.1.
pub fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let (one, two) = plain_pair()?;
    for end in [&one, &two] {
        sockopt::set_socket_nosigpipe(end, true)?;
        sockopt::set_socket_send_buffer_size(end, SOCKET_BUFFER)?;
        sockopt::set_socket_recv_buffer_size(end, SOCKET_BUFFER)?;
        ioctl_fionbio(end, true)?;
    }
    Ok((one, two))
}

/// Room in which not even the head of a control message fits (12 bytes).
#[repr(C, align(8))]
struct NoRoom([MaybeUninit<u8>; 8]);

/// Whether descriptors wait beside the next bytes: the product's `descriptors_wait`, to the letter. It takes nothing,
/// and nothing may enter this process through it.
pub fn descriptors_wait(socket: BorrowedFd<'_>) -> io::Result<bool> {
    let mut room = NoRoom([MaybeUninit::uninit(); 8]);
    let mut control = RecvAncillaryBuffer::new(&mut room.0);
    let mut byte = [0];
    loop {
        match recvmsg(
            socket,
            &mut [IoSliceMut::new(&mut byte)],
            &mut control,
            RecvFlags::PEEK,
        ) {
            Ok(seen) => return Ok(seen.flags.contains(ReturnFlags::CTRUNC)),
            Err(Errno::INTR) => {}
            Err(Errno::CONNRESET) => return Ok(false),
            Err(errno) => return Err(errno.into()),
        }
    }
}

/// Reads what is there, with room for every descriptor that can come. `None`: nothing is there.
fn receive(
    socket: BorrowedFd<'_>,
    bytes: &mut [u8],
    handles: &mut Vec<OwnedFd>,
) -> Result<Option<usize>, Error> {
    let mut space = [MaybeUninit::<u8>::uninit(); ROOM];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let got = loop {
        match recvmsg(
            socket,
            &mut [IoSliceMut::new(bytes)],
            &mut control,
            RecvFlags::empty(),
        ) {
            Ok(got) => break got,
            Err(Errno::INTR) => {}
            Err(Errno::AGAIN) => return Ok(None),
            // The other side closed with something of ours unread: nothing more comes.
            Err(Errno::CONNRESET) => return Ok(Some(0)),
            Err(error) => return Err(error.into()),
        }
    };
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(came) = message {
            handles.extend(came);
        }
    }
    for handle in handles.iter() {
        fcntl_setfd(handle, FdFlags::CLOEXEC)?;
    }
    if got.flags.contains(ReturnFlags::CTRUNC) {
        return Err(Error::Broken("the room for descriptors was too small"));
    }
    Ok(Some(got.bytes))
}

#[derive(Default)]
pub struct Reader {
    /// The main process's side, which takes no descriptors and looks before every read.
    refuses: bool,
    header: [u8; HEADER],
    header_got: usize,
    handles: Vec<OwnedFd>,
    bytes: Vec<u8>,
    bytes_got: usize,
}

impl Reader {
    pub fn of_the_main_process() -> Self {
        Self {
            refuses: true,
            ..Self::default()
        }
    }

    fn receive(
        &self,
        socket: BorrowedFd<'_>,
        bytes: &mut [u8],
        handles: &mut Vec<OwnedFd>,
    ) -> Result<Option<usize>, Error> {
        if self.refuses {
            match descriptors_wait(socket) {
                Ok(false) => {}
                Ok(true) => return Err(Error::Broken("descriptors wait, and none is taken")),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        }
        receive(socket, bytes, handles)
    }

    /// Reads on. `None`: the frame is not complete yet. May be called again at any time, so giving up
    /// waiting in between loses nothing.
    pub fn read(&mut self, socket: BorrowedFd<'_>) -> Result<Option<Packet>, Error> {
        while self.header_got < HEADER {
            let mut came = Vec::new();
            let begun = self.header_got > 0;
            let mut piece = [0; HEADER];
            let room = HEADER - self.header_got;
            let Some(got) = self.receive(socket, &mut piece[..room], &mut came)? else {
                return Ok(None);
            };
            self.header[self.header_got..self.header_got + got].copy_from_slice(&piece[..got]);
            if got == 0 {
                return Err(if begun {
                    Error::Broken("an end inside a header")
                } else {
                    Error::Closed
                });
            }
            if begun && !came.is_empty() {
                return Err(Error::Broken("descriptors after the first byte"));
            }
            self.handles.append(&mut came);
            self.header_got += got;
            if self.header_got == HEADER {
                self.begin()?;
            }
        }
        while self.bytes_got < self.bytes.len() {
            let mut came = Vec::new();
            // Lent out for the call, which needs the reader itself.
            let mut bytes = std::mem::take(&mut self.bytes);
            let got = self.receive(socket, &mut bytes[self.bytes_got..], &mut came);
            self.bytes = bytes;
            let Some(got) = got? else {
                return Ok(None);
            };
            if got == 0 {
                return Err(Error::Broken("an end inside a frame"));
            }
            if !came.is_empty() {
                return Err(Error::Broken("descriptors inside a frame"));
            }
            self.bytes_got += got;
        }
        let refuses = self.refuses;
        let whole = std::mem::take(self);
        self.refuses = refuses;
        Ok(Some(Packet {
            bytes: whole.bytes,
            handles: whole.handles,
        }))
    }

    fn begin(&mut self) -> Result<(), Error> {
        let [a, b, handles, zero, l0, l1, l2, l3] = self.header;
        let length = u32::from_le_bytes([l0, l1, l2, l3]) as usize;
        if u16::from_le_bytes([a, b]) != 0xA5C0 || zero != 0 {
            return Err(Error::Broken("not a header"));
        }
        if length == 0 || length > MOST_BYTES {
            return Err(Error::Broken("a length that is not allowed"));
        }
        if usize::from(handles) > MOST_HANDLES || usize::from(handles) != self.handles.len() {
            return Err(Error::Broken(
                "another number of descriptors than the header says",
            ));
        }
        self.bytes = vec![0; length];
        Ok(())
    }
}

/// A header that says what it is told, true or not.
pub fn header(handles: u8, length: u32) -> [u8; HEADER] {
    let [a, b] = 0xA5C0_u16.to_le_bytes();
    let [l0, l1, l2, l3] = length.to_le_bytes();
    [a, b, handles, 0, l0, l1, l2, l3]
}

struct Waiting {
    bytes: Vec<u8>,
    sent: usize,
    handles: Vec<OwnedFd>,
}

#[derive(Default)]
pub struct Writer {
    queue: VecDeque<Waiting>,
    waiting: usize,
}

impl Writer {
    /// Takes a frame, or says that too much is waiting already. Never waits.
    pub fn push(&mut self, bytes: &[u8], handles: Vec<OwnedFd>) -> Result<(), Error> {
        if bytes.is_empty() || bytes.len() > MOST_BYTES || handles.len() > MOST_HANDLES {
            return Err(Error::Broken("a frame that may not be sent"));
        }
        if !self.has_room(bytes.len()) {
            return Err(Error::Backlogged);
        }
        let mut frame = Vec::with_capacity(HEADER + bytes.len());
        frame.extend_from_slice(&header(handles.len() as u8, bytes.len() as u32));
        frame.extend_from_slice(bytes);
        self.waiting += frame.len();
        self.queue.push_back(Waiting {
            bytes: frame,
            sent: 0,
            handles,
        });
        Ok(())
    }

    pub fn has_room(&self, length: usize) -> bool {
        self.waiting + HEADER + length <= MOST_WAITING
    }

    /// Writes what goes. Says whether everything went.
    pub fn flush(&mut self, socket: BorrowedFd<'_>) -> Result<bool, Error> {
        while let Some(frame) = self.queue.front_mut() {
            let sent = {
                let handles: Vec<BorrowedFd<'_>> = frame.handles.iter().map(AsFd::as_fd).collect();
                let mut space =
                    [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MOST_HANDLES))];
                let mut control = SendAncillaryBuffer::new(&mut space);
                if !handles.is_empty() && !control.push(SendAncillaryMessage::ScmRights(&handles)) {
                    return Err(Error::Broken("no room for the descriptors"));
                }
                let rest = [IoSlice::new(&frame.bytes[frame.sent..])];
                match sendmsg(socket, &rest, &mut control, SendFlags::empty()) {
                    Ok(sent) => sent,
                    Err(Errno::INTR) => continue,
                    Err(Errno::AGAIN) => return Ok(false),
                    Err(error) => return Err(error.into()),
                }
            };
            // They went with the first byte: ours are closed right here.
            frame.handles.clear();
            frame.sent += sent;
            self.waiting -= sent;
            if frame.sent == frame.bytes.len() {
                self.queue.pop_front();
            }
        }
        Ok(true)
    }
}

/// Both directions inside tokio.
pub struct AsyncChannel {
    socket: AsyncFd<OwnedFd>,
    reader: Reader,
    writer: Writer,
}

impl AsyncChannel {
    pub fn new(socket: OwnedFd) -> io::Result<Self> {
        // SAFETY: the `AsyncFd` owns the socket, which always gives the same number.
        let socket = unsafe { AsyncFd::register(socket) }.map_err(|error| error.into_parts().1)?;
        Ok(Self {
            socket,
            reader: Reader::default(),
            writer: Writer::default(),
        })
    }

    /// Writes until everything went (`all`) or until there is room for `length` more bytes.
    async fn make_room(&mut self, length: usize, all: bool) -> Result<(), Error> {
        loop {
            if self.writer.flush(self.socket.get_ref().as_fd())? {
                return Ok(());
            }
            if !all && self.writer.has_room(length) {
                return Ok(());
            }
            let mut guard = self.socket.writable().await?;
            // Asked again after the readiness was seen: it is taken back only when nothing went.
            if self.writer.flush(self.socket.get_ref().as_fd())? {
                return Ok(());
            }
            guard.clear_ready();
        }
    }

    pub async fn send(&mut self, bytes: &[u8], handles: Vec<OwnedFd>) -> Result<(), Error> {
        self.make_room(bytes.len(), false).await?;
        self.writer.push(bytes, handles)?;
        self.writer.flush(self.socket.get_ref().as_fd())?;
        Ok(())
    }

    pub async fn finish(&mut self) -> Result<(), Error> {
        self.make_room(0, true).await
    }

    pub async fn recv(&mut self) -> Result<Packet, Error> {
        loop {
            if let Some(packet) = self.reader.read(self.socket.get_ref().as_fd())? {
                return Ok(packet);
            }
            let mut guard = self.socket.readable().await?;
            if let Some(packet) = self.reader.read(self.socket.get_ref().as_fd())? {
                return Ok(packet);
            }
            guard.clear_ready();
        }
    }
}
