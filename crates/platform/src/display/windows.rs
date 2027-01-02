//! Windows has no X server of its own. The ones there are (VcXsrv, X410, Xming) listen at a port of this
//! computer, and whose program has it is not asked: whatever listens there is taken for the user's X
//! server and gets the user's cookie for exactly that display, if they have one (`XAUTHORITY`).

use std::net::SocketAddr;
use std::path::PathBuf;

use super::address::{Address, Place};
use super::{DisplayError, DisplayVariables, Link, connect_tcp};

pub(super) const NO_SERVER: &str =
    "programs with windows need an X server on this computer, such as VcXsrv";

/// Where an X server of this computer is. Not `localhost`, which may be `::1` first, where few listen.
const THIS_COMPUTER: &str = "127.0.0.1";

/// What a connection is for. Every one goes to the same place here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Use {
    /// As the user, with their own cookie.
    User,
    /// With the cookie of an untrusted program.
    Program,
}

pub(super) fn without_variable() -> Result<Address, DisplayError> {
    Ok(Address {
        place: Place::Here,
        number: 0,
    })
}

pub(super) fn cookie_file(variables: &DisplayVariables) -> Option<PathBuf> {
    variables
        .xauthority
        .as_ref()
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
}

/// The name of this computer, as Windows gives it to every program.
pub(super) fn own_name() -> Option<Vec<u8>> {
    let name = std::env::var("COMPUTERNAME").ok()?;
    (!name.is_empty()).then(|| name.into_bytes())
}

pub(super) async fn connect(address: &Address, _use: Use) -> Result<Link, DisplayError> {
    match &address.place {
        Place::Here => connect_tcp(THIS_COMPUTER, address.port()).await,
        // A path of a socket: no X server of Windows makes one.
        Place::Socket(_) => Err(DisplayError::BadAddress),
        Place::Tcp(host) => connect_tcp(host, address.port()).await,
    }
}

/// The port is taken as it is: Windows names the program that listens there by its number, not its user.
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
    fn without_the_variable_it_is_this_computers_first_display() -> Result<(), DisplayError> {
        let address = without_variable()?;
        assert_eq!(address.port(), 6000);
        assert_eq!((address.place, address.number), (Place::Here, 0));
        Ok(())
    }

    #[test]
    fn cookies_are_only_where_the_user_says() {
        let find = |xauthority: Option<&str>| {
            cookie_file(&DisplayVariables {
                display: None,
                xauthority: xauthority.map(Into::into),
                home: Some(PathBuf::from(r"C:\Users\someone")),
            })
        };
        assert_eq!(find(None), None);
        assert_eq!(find(Some("")), None);
        assert_eq!(find(Some(r"D:\x")), Some(PathBuf::from(r"D:\x")));
    }

    #[tokio::test]
    async fn a_socket_of_another_system_is_no_display() -> Result<(), DisplayError> {
        let address = Address::parse("/tmp/org.xquartz:0")?;
        let result = connect(&address, Use::User).await;
        assert!(matches!(result, Err(DisplayError::BadAddress)));
        Ok(())
    }
}
