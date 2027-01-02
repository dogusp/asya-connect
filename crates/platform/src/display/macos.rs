//! macOS: XQuartz. launchd holds a socket for it, which `DISPLAY` names, and starts it when somebody connects.
//! Whoever comes through that socket is let in without being asked for a cookie, and so as a trusted
//! program (`TRANS_NOXAUTH` in xserver's `os/connection.c`). So only the user's
//! own connections use it; one with the cookie of an untrusted program goes to the socket that XQuartz
//! makes itself once it runs.

use std::net::SocketAddr;

use super::address::{Address, Place};
use super::{DisplayError, Link, connect_tcp, socket};

pub(super) use socket::{cookie_file, own_name};

pub(super) const NO_SERVER: &str = "programs with windows need XQuartz on this Mac";

/// What a connection is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Use {
    /// As the user, with their own cookie.
    User,
    /// With the cookie of an untrusted program.
    Program,
}

/// A program started from the Finder may not have been told of `DISPLAY`. XQuartz is display 0 then, if it
/// runs.
pub(super) fn without_variable() -> Result<Address, DisplayError> {
    Ok(Address {
        place: Place::Here,
        number: 0,
    })
}

pub(super) async fn connect(address: &Address, what_for: Use) -> Result<Link, DisplayError> {
    match (&address.place, what_for) {
        (Place::Socket(path), Use::User) => socket::connect(path).await,
        (Place::Socket(_), Use::Program) => {
            match socket::connect(&socket::path(address.number)).await {
                // The user's connection was answered, so XQuartz runs. There is no other way in.
                Err(DisplayError::NoServer) => Err(DisplayError::CannotTellApart),
                result => result,
            }
        }
        (Place::Here, _) => socket::connect(&socket::path(address.number)).await,
        (Place::Tcp(host), _) => connect_tcp(host, address.port()).await,
    }
}

/// macOS has no documented call that says whose a listening port is, so the port is taken as it is. XQuartz itself
/// is reached by its socket, whose owner is asked.
pub(super) async fn check_listener(
    _server: SocketAddr,
    _ours: SocketAddr,
) -> Result<(), DisplayError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_the_variable_it_is_the_first_display() -> Result<(), DisplayError> {
        let address = without_variable()?;
        assert_eq!((address.place, address.number), (Place::Here, 0));
        Ok(())
    }
}
