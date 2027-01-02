//! Windows: the socket stays here. Windows' firewall goes by who made a socket, and `DisconnectEx`
//! can make one ready to be connected anew, so a worker that had it could reach any address
//! (docs/PORT.md 3.1, decision D1; measured by `windows-socket`, W2).

use std::io;
use std::net::TcpStream;

use asya_connect_ipc::{StreamHandles, StreamKind};

use super::Handover;
use crate::raw::{self, Direction, OtherEnd};
use crate::relay::Relay;

pub(super) fn hand_over(stream: TcpStream) -> io::Result<Handover> {
    // Registering a handle outside a runtime would panic.
    tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
    let (down, workers_down) = raw::pipe(Direction::Down, OtherEnd::Worker)?;
    let (up, workers_up) = raw::pipe(Direction::Up, OtherEnd::Worker)?;
    stream.set_nonblocking(true)?;
    let server = tokio::net::TcpStream::from_std(stream)?;
    Ok(Handover {
        kind: StreamKind::Server,
        handles: StreamHandles::from_pipes(workers_down, workers_up),
        relay: Some(Relay::between(
            server,
            raw::register(up)?,
            raw::register(down)?,
        )),
    })
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::windows::io::{AsRawHandle, OwnedHandle};

    use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT};

    use super::*;

    fn is_inherited(handle: &OwnedHandle) -> bool {
        let mut flags = 0;
        // SAFETY: an open handle of this process, and a place for the result.
        let asked = unsafe { GetHandleInformation(handle.as_raw_handle(), &mut flags) };
        assert_ne!(asked, 0);
        flags & HANDLE_FLAG_INHERIT != 0
    }

    /// A worker can do with each pipe only what it is for, and no other process gets one.
    #[test]
    fn a_worker_reads_one_pipe_and_writes_the_other() {
        let (down, workers_down) = raw::pipe(Direction::Down, OtherEnd::Worker).unwrap();
        let (up, workers_up) = raw::pipe(Direction::Up, OtherEnd::Worker).unwrap();
        for handle in [&down, &workers_down, &up, &workers_up] {
            assert!(!is_inherited(handle));
        }
        let refused = File::from(workers_down).write(b"x").unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        let refused = File::from(workers_up).read(&mut [0; 1]).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
    }
}
