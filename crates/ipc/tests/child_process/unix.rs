//! Linux and macOS: the worker finds its channel on descriptor 3; a connection is a TCP socket.

use std::fs::File;
use std::io;
use std::mem::ManuallyDrop;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

use asya_connect_ipc::{ChannelStart, ChildEnd, Error, PeerProcess, StreamHandles};
use tokio::io::AsyncReadExt;

const CHANNEL_DESCRIPTOR: i32 = 3;

/// Opens something, so that descriptor 3 is in use from the start to the end of this process.
/// Otherwise the pipe the standard library starts a process with could get that number, and the
/// child would put the channel over it.
pub(crate) fn hold_the_channel_s_place() -> io::Result<File> {
    File::open("/dev/null")
}

pub(crate) fn spawn(mut command: Command, channel: ChildEnd) -> io::Result<Child> {
    let channel = rustix::io::fcntl_dupfd_cloexec(channel.raw_handle(), CHANNEL_DESCRIPTOR + 1)?;
    let put_in_place = move || {
        // SAFETY: after the fork, in the child, this number is either free or a copy of something
        // of the parent's that the child does not use. It is only the target of `dup2`, and never
        // dropped.
        let mut place = ManuallyDrop::new(unsafe { OwnedFd::from_raw_fd(CHANNEL_DESCRIPTOR) });
        // The copy is made without close-on-exec.
        rustix::io::dup2(&channel, &mut place).map_err(io::Error::from)
    };
    // SAFETY: the closure makes one system call and allocates nothing.
    unsafe { command.pre_exec(put_in_place) };
    command.spawn()
}

pub(crate) fn peer(_child: &Child) -> Result<PeerProcess, Error> {
    Ok(PeerProcess::default())
}

pub(crate) fn channel_start(_args: &[String]) -> Result<ChannelStart, &'static str> {
    Ok(ChannelStart::Fixed)
}

/// The server's side of a connection.
pub(crate) struct Server(TcpStream);

/// A connection as the broker makes it, and its server.
pub(crate) async fn connection() -> Result<(StreamHandles, Server), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let client = TcpStream::connect(listener.local_addr()?)?;
    let (server, _) = listener.accept()?;
    Ok((StreamHandles::from_socket(client.into()), Server(server)))
}

impl Server {
    /// Everything up to the end of what the worker writes.
    pub(crate) async fn read_all(self) -> io::Result<Vec<u8>> {
        self.0.set_nonblocking(true)?;
        let mut all = Vec::new();
        tokio::net::TcpStream::from_std(self.0)?
            .read_to_end(&mut all)
            .await?;
        Ok(all)
    }
}
