//! Linux and macOS: `getaddrinfo(3)`, which no safe wrapper covers, and starting a program (`process`).

use std::ffi::{CString, c_int};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::error::Family;

#[cfg_attr(target_os = "linux", path = "linux_process.rs")]
#[cfg_attr(target_os = "macos", path = "macos_process.rs")]
pub(crate) mod process;

/// Why `getaddrinfo` gave no list: its own code, and `errno`, which means something for
/// `EAI_SYSTEM` alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LookupCode {
    pub(crate) code: c_int,
    pub(crate) errno: c_int,
}

/// The list `getaddrinfo` returned, freed when dropped.
pub(crate) struct Names(*mut libc::addrinfo);

impl Drop for Names {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a successful `getaddrinfo` call, is freed exactly once
            // (here) and nothing borrowed from the list outlives this value.
            unsafe { libc::freeaddrinfo(self.0) };
        }
    }
}

impl Names {
    /// The addresses of the list, in its order.
    pub(crate) fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        let mut entry = self.0;
        std::iter::from_fn(move || {
            if entry.is_null() {
                return None;
            }
            // SAFETY: a node of the list, which `self` keeps alive.
            let info = unsafe { &*entry };
            entry = info.ai_next;
            Some(socket_addr(info))
        })
        .flatten()
    }
}

/// Asks the system for the addresses of `name` in one family. Blocks for as long as that takes.
pub(crate) fn getaddrinfo(name: &str, family: Family) -> Result<Names, LookupCode> {
    // A validated host name holds letters, digits, `-`, `_` and `.` only: never a NUL.
    let name = CString::new(name).map_err(|_| LookupCode {
        code: libc::EAI_NONAME,
        errno: 0,
    })?;
    // SAFETY: `addrinfo` is a plain C struct of integers and pointers; all-zero (null pointers,
    // no flags) is the value getaddrinfo(3) documents for unused hint fields.
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = match family {
        Family::Ipv4 => libc::AF_INET,
        Family::Ipv6 => libc::AF_INET6,
    };
    hints.ai_socktype = libc::SOCK_STREAM;
    hints.ai_protocol = libc::IPPROTO_TCP;
    let mut list: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: `name` is a NUL-terminated string alive for the call, the service is null (allowed
    // when the node is not), `hints` is a valid struct, and `list` is a valid out-pointer.
    let code = unsafe { libc::getaddrinfo(name.as_ptr(), std::ptr::null(), &hints, &mut list) };
    if code != 0 {
        // Read errno before anything else can change it.
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LookupCode { code, errno });
    }
    Ok(Names(list))
}

/// The address of one `addrinfo` node, if it is one of ours.
fn socket_addr(info: &libc::addrinfo) -> Option<SocketAddr> {
    if info.ai_addr.is_null() {
        return None;
    }
    let len = usize::try_from(info.ai_addrlen).ok()?;
    match info.ai_family {
        libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
            // SAFETY: the node says its address is an `AF_INET` one at least as long as
            // `sockaddr_in`; `read_unaligned` makes no alignment assumption.
            let sin = unsafe { info.ai_addr.cast::<libc::sockaddr_in>().read_unaligned() };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            Some(SocketAddr::V4(SocketAddrV4::new(ip, 0)))
        }
        libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
            // SAFETY: as above, for `AF_INET6` and `sockaddr_in6`.
            let sin6 = unsafe { info.ai_addr.cast::<libc::sockaddr_in6>().read_unaligned() };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                0,
                0,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}
