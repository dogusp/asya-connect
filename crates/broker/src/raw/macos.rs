//! macOS: the two calls no safe wrapper covers.

use std::ffi::{CString, c_int};
use std::io;
use std::net::TcpStream;
use std::os::fd::AsRawFd;

/// `TCP_RXT_CONNDROPTIME` of `<netinet/tcp.h>`, which the `libc` crate does not have: the seconds
/// for which data is sent again before the connection is dropped.
const TCP_RXT_CONNDROPTIME: c_int = 0x80;

/// The size of a `c_int` option.
const INT_SIZE: libc::socklen_t = size_of::<c_int>() as libc::socklen_t;

/// Sets [`TCP_RXT_CONNDROPTIME`].
pub(crate) fn set_drop_time(stream: &TcpStream, seconds: c_int) -> io::Result<()> {
    // SAFETY: an open socket, and an option value of the size given that lives for the call.
    let result = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_RXT_CONNDROPTIME,
            (&raw const seconds).cast(),
            INT_SIZE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// What [`set_drop_time`] set.
#[cfg(test)]
pub(crate) fn drop_time(stream: &TcpStream) -> io::Result<c_int> {
    let mut seconds: c_int = 0;
    let mut size = INT_SIZE;
    // SAFETY: an open socket, room for the value and its size, which both live for the call.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_RXT_CONNDROPTIME,
            (&raw mut seconds).cast(),
            &mut size,
        )
    };
    if result == 0 {
        Ok(seconds)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The index of the interface called `name`, `None` if there is none.
pub(crate) fn interface_index(name: &str) -> io::Result<Option<u32>> {
    let name = CString::new(name).map_err(io::Error::from)?;
    // SAFETY: a string with its end mark that lives for the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index != 0 {
        return Ok(Some(index));
    }
    match io::Error::last_os_error() {
        error if error.raw_os_error() == Some(libc::ENXIO) => Ok(None),
        error => Err(error),
    }
}
