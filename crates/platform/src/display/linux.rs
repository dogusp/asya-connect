//! Linux: the socket of the X server that `DISPLAY` names, under Wayland Xwayland's. In the Flatpak there is one
//! only where the desktop itself is X11 (`--socket=fallback-x11`).

use std::path::Path;

use super::address::{Address, Place};
use super::{DisplayError, Link, connect_tcp, socket};

pub(super) use socket::{cookie_file, own_name};

pub(super) const NO_SERVER: &str = "no X server answers where DISPLAY says";

/// What a connection is for. Every one goes to the same place here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Use {
    /// As the user, with their own cookie.
    User,
    /// With the cookie of an untrusted program.
    Program,
}

pub(super) fn without_variable() -> Result<Address, DisplayError> {
    Err(if Path::new("/.flatpak-info").exists() {
        DisplayError::NotInThisPackage
    } else {
        DisplayError::NoDisplay
    })
}

pub(super) async fn connect(address: &Address, _use: Use) -> Result<Link, DisplayError> {
    match &address.place {
        Place::Here => socket::connect(&socket::path(address.number)).await,
        Place::Socket(path) => socket::connect(path).await,
        Place::Tcp(host) => connect_tcp(host, address.port()).await,
    }
}
