//! The connection to the user's X server, for a program of a remote computer that opens its windows here (X11
//! forwarding). The X protocol of such a program passes through the session's process; here the display
//! is found, and its connection set up with a cookie that no remote computer and no session ever
//! sees.
//!
//! | | Linux | macOS | Windows |
//! | --- | --- | --- | --- |
//! | Where | `DISPLAY`; under Wayland that is Xwayland | `DISPLAY`, a socket of launchd that starts XQuartz, or else display 0 | `DISPLAY`, or else `127.0.0.1:6000`: VcXsrv, X410, Xming |
//! | The user's cookie | `XAUTHORITY`, or `~/.Xauthority` | the same | `XAUTHORITY` |
//! | A socket must belong to | the user, or root | the user, or root | – |
//! | A port of this computer must belong to | the user, or root | not asked | not asked |
//!
//! Where a port's owner is not asked, another user of this computer who listens there first is taken for the X
//! server. `DISPLAY` names a port on Windows always, and elsewhere as `localhost:N` or with this computer's
//! own name, which may lead to its address in the network: a connection whose two ends have the same address
//! is one within this computer too. What such a listener can get is kept small: over TCP on this computer
//! only a cookie that the user's file has for exactly that display is sent, so not one that is for every
//! display. Another computer's X server is whoever has its address, and gets only what the file has for
//! that address.
//!
//! # Untrusted and full access
//!
//! An X server lets every program read what is typed into every window, unless it knows the program as
//! untrusted ([`X11Access::Untrusted`]). For that the SECURITY extension makes a cookie of its own.
//! **That a server made one does not say that it uses it**: one that takes a connection for another reason,
//! as from the same user (`xhost +si:localuser:…`, which desktops set for Xwayland) or through launchd's
//! socket, takes it as a trusted one when the cookie does not fit. So a program gets its connection only after
//! another one with the same cookie, made after it, was shown to be untrusted: the server hides SECURITY
//! from it. Whatever goes wrong there, there is no connection. Nothing steps down to
//! [`X11Access::Full`] by itself.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use asya_connect_fs::{FsError, read_file};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use zeroize::Zeroizing;

use self::address::Address;
use self::protocol::{Client, HEAD, read_head, setup_request};

mod address;
mod protocol;
#[cfg(unix)]
mod socket;
#[cfg_attr(target_os = "linux", path = "display/linux.rs")]
#[cfg_attr(target_os = "macos", path = "display/macos.rs")]
#[cfg_attr(windows, path = "display/windows.rs")]
mod sys;
mod xauthority;

/// How long finding the display or opening a connection may take, all in all. Xwayland and XQuartz start
/// only when somebody connects.
const LIMIT: Duration = Duration::from_secs(15);

/// What a remote program may do on the user's screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X11Access {
    /// Open windows, and see what is typed into them. Some programs do not work so.
    Untrusted,
    /// Everything a program of this computer may: read what is typed into every X11 window, and look at
    /// them. A power of its own that the user approves, never a step taken when [`Self::Untrusted`] fails.
    Full,
}

/// What a program's setup request says besides its cookie. The connection is set up in its words, as the
/// answer and everything after it is for the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupAs {
    /// Whether it writes the high byte of a number first. Newer X servers refuse that, unless told otherwise.
    pub big_endian: bool,
    /// The version of the protocol it speaks: 11.
    pub major: u16,
    /// And 0.
    pub minor: u16,
}

/// What the display is found by, which the application reads once.
#[derive(Clone, Default)]
pub struct DisplayVariables {
    /// `DISPLAY`.
    pub display: Option<OsString>,
    /// `XAUTHORITY`: the file of the user's cookies.
    pub xauthority: Option<OsString>,
    /// The user's home folder, where that file is otherwise.
    pub home: Option<PathBuf>,
}

impl DisplayVariables {
    /// Reads the variables of this process.
    #[must_use]
    pub fn from_environment(home: Option<PathBuf>) -> Self {
        Self {
            display: std::env::var_os("DISPLAY"),
            xauthority: std::env::var_os("XAUTHORITY"),
            home,
        }
    }
}

impl fmt::Debug for DisplayVariables {
    /// Without the paths, which can hold the user's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DisplayVariables")
            .field("display", &self.display)
            .finish_non_exhaustive()
    }
}

/// Why there is no connection to a display.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DisplayError {
    /// The desktop has none, as far as this process was told.
    #[error("this desktop has no X display, or Asya Connect was not told where (DISPLAY)")]
    NoDisplay,
    /// Asya Connect runs in a package that has no way to one: the Flatpak under Wayland.
    #[error("this package can't reach an X display")]
    NotInThisPackage,
    /// Nobody answers where the user's X server would be. What is missing, in the system's words.
    #[error("{}", sys::NO_SERVER)]
    NoServer,
    /// `DISPLAY` is no name of a display.
    #[error("the variable DISPLAY does not name an X display")]
    BadAddress,
    /// The display's socket or port belongs to another user, or its owner is not known. Nothing was sent.
    #[error(
        "the X display does not belong to you, or its owner is not known; nothing was sent to it"
    )]
    NotTrusted,
    /// The X server did not accept the connection, with its words, which are escaped and short.
    #[error("the X server refused: {reason}")]
    Refused {
        /// Its words.
        reason: String,
    },
    /// The X server has no SECURITY extension, makes no authorization, or takes untrusted programs as trusted
    /// ones all the same.
    #[error("this X server can't tell untrusted programs apart")]
    CannotTellApart,
    /// It did not answer in time.
    #[error("the X server did not answer in time")]
    TimedOut,
    /// What answers is no X server, or broke off.
    #[error("what answers at the X display is no X server")]
    Malformed,
    /// The file of the user's cookies cannot be read.
    #[error("the file with the keys to the X display (.Xauthority) can't be read")]
    CookieFile(#[source] io::Error),
    /// The system refused.
    #[error("the X display can't be reached: {0}")]
    Io(#[source] io::Error),
}

/// The user's display.
pub struct Display {
    address: Address,
    cookies: Option<PathBuf>,
    tells_apart: bool,
}

impl fmt::Debug for Display {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Display")
            .field("tells_apart", &self.tells_apart)
            .finish_non_exhaustive()
    }
}

impl Display {
    /// Finds the user's display, connects to it once and tries whether it can tell untrusted programs
    /// apart ([`tells_untrusted_apart`](Self::tells_untrusted_apart)). Ask before a session, so that a server is
    /// not told of X11 in vain.
    ///
    /// # Errors
    ///
    /// [`DisplayError`]. That it cannot tell them apart is none: full access works there.
    pub async fn find(variables: &DisplayVariables) -> Result<Self, DisplayError> {
        let address = match variables.display.as_ref().filter(|value| !value.is_empty()) {
            Some(value) => Address::parse(value.to_str().ok_or(DisplayError::BadAddress)?)?,
            None => sys::without_variable()?,
        };
        let mut display = Self {
            address,
            cookies: sys::cookie_file(variables),
            tells_apart: false,
        };
        in_time(async {
            let (_asker, Some(cookie)) = display.authorization().await? else {
                return Ok(());
            };
            display.tells_apart = display.is_untrusted(&cookie).await?;
            Ok(())
        })
        .await?;
        Ok(display)
    }

    /// Whether [`open`](Self::open) can give [`X11Access::Untrusted`]. It looks again each time.
    #[must_use]
    pub fn tells_untrusted_apart(&self) -> bool {
        self.tells_apart
    }

    /// Opens a connection for one program of a remote computer. What the program reads first is the X server's
    /// answer to its setup request; the request itself has been sent and must not be sent again.
    ///
    /// The program's cookie is not the X server's, and whoever calls has compared it
    /// ([`made_up_cookie`]).
    ///
    /// # Errors
    ///
    /// [`DisplayError`]; [`DisplayError::CannotTellApart`] for [`X11Access::Untrusted`] where the X server
    /// gave no proof that it takes the program so.
    pub async fn open(
        &self,
        access: X11Access,
        setup: SetupAs,
    ) -> Result<DisplayStream, DisplayError> {
        in_time(async {
            match access {
                X11Access::Full => {
                    let link = sys::connect(&self.address, sys::Use::User).await?;
                    let cookie = self.cookie(link.server).await?;
                    begin(
                        link.stream,
                        setup,
                        cookie.as_ref().map(|cookie| cookie.as_slice()),
                    )
                    .await
                }
                X11Access::Untrusted => {
                    let (_asker, Some(cookie)) = self.authorization().await? else {
                        return Err(DisplayError::CannotTellApart);
                    };
                    let link = sys::connect(&self.address, sys::Use::Program).await?;
                    let stream = begin(link.stream, setup, Some(&cookie)).await?;
                    // In this order: a cookie that is gone does not come back, so what holds for the
                    // later connection held for the program's.
                    if self.is_untrusted(&cookie).await? {
                        Ok(stream)
                    } else {
                        Err(DisplayError::CannotTellApart)
                    }
                }
            }
        })
        .await
    }

    /// Asks the X server, as the user, for the cookie of an untrusted client; `None` when it makes none. The
    /// connection that asked comes with it and has to stay until another one is there: an X server may
    /// start afresh, or end, when its last client goes, and then it forgets the cookie.
    async fn authorization(
        &self,
    ) -> Result<(Client<Box<dyn Stream>>, Option<Cookie>), DisplayError> {
        let link = sys::connect(&self.address, sys::Use::User).await?;
        let cookie = self.cookie(link.server).await?;
        let cookie = cookie.as_ref().map(|cookie| cookie.as_slice());
        let mut client = Client::start(link.stream, cookie).await?;
        let cookie = client.untrusted_authorization().await?;
        Ok((client, cookie))
    }

    /// Whether the X server takes who comes with this cookie as untrusted.
    async fn is_untrusted(&self, cookie: &[u8]) -> Result<bool, DisplayError> {
        let link = match sys::connect(&self.address, sys::Use::Program).await {
            Ok(link) => link,
            Err(DisplayError::CannotTellApart) => return Ok(false),
            Err(error) => return Err(error),
        };
        let mut client = match Client::start(link.stream, Some(cookie)).await {
            Ok(client) => client,
            // It does not know the cookie it just made.
            Err(DisplayError::Refused { .. }) => return Ok(false),
            Err(error) => return Err(error),
        };
        Ok(client.security().await?.is_none())
    }

    /// The user's cookie for this server, read anew: a desktop may write another one while we run, and
    /// it is in memory only while it is used.
    async fn cookie(&self, server: xauthority::Server) -> Result<Option<Cookie>, DisplayError> {
        let Some(path) = self.cookies.clone() else {
            return Ok(None);
        };
        let number = self.address.number;
        let read = tokio::task::spawn_blocking(move || -> Result<_, FsError> {
            let file = read_file(&path, xauthority::MAX_FILE)?;
            let Some(file) = file.map(Zeroizing::new) else {
                return Ok(None);
            };
            let host = sys::own_name();
            Ok(xauthority::cookie(&file, server, number, host.as_deref()))
        });
        read.await
            .map_err(|_| DisplayError::Io(io::Error::other("the reading thread ended")))?
            .map_err(|error| DisplayError::CookieFile(error.into()))
    }
}

async fn in_time<T>(
    work: impl Future<Output = Result<T, DisplayError>>,
) -> Result<T, DisplayError> {
    match tokio::time::timeout(LIMIT, work).await {
        Ok(result) => result,
        Err(_elapsed) => Err(DisplayError::TimedOut),
    }
}

/// Sets a connection up for a program, and looks whether the X server agreed.
async fn begin(
    mut stream: Box<dyn Stream>,
    setup: SetupAs,
    cookie: Option<&[u8]>,
) -> Result<DisplayStream, DisplayError> {
    let request = setup_request(setup, cookie)?;
    stream.write_all(&request).await.map_err(DisplayError::Io)?;
    stream.flush().await.map_err(DisplayError::Io)?;
    let head = read_head(&mut stream, setup.big_endian).await?;
    Ok(DisplayStream {
        head,
        given: 0,
        stream,
    })
}

/// 16 random bytes, to be given to the remote computer as the display's cookie (`x11-req`). It opens nothing
/// here: whoever reads a program's setup request compares it, and the real one never leaves this process.
///
/// # Errors
///
/// [`DisplayError::Io`] when the system gives no random bytes.
pub fn made_up_cookie() -> Result<[u8; 16], DisplayError> {
    let mut cookie = [0; 16];
    getrandom::fill(&mut cookie)
        .map_err(|_| DisplayError::Io(io::Error::other("the system gave no random bytes")))?;
    Ok(cookie)
}

/// A cookie of the X server's: wiped when it is dropped, and never written for a log.
type Cookie = Zeroizing<Vec<u8>>;

/// A connection, whatever the system makes it of.
trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<S: AsyncRead + AsyncWrite + Send + Unpin> Stream for S {}

/// A connection to an X server, and what the user's cookies for it are looked up by.
struct Link {
    stream: Box<dyn Stream>,
    server: xauthority::Server,
}

/// A program's connection to the display, from the X server's answer to its setup request on.
pub struct DisplayStream {
    /// The beginning of that answer, which was read here.
    head: [u8; HEAD],
    /// How much of it the program has.
    given: usize,
    stream: Box<dyn Stream>,
}

impl fmt::Debug for DisplayStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DisplayStream").finish_non_exhaustive()
    }
}

impl AsyncRead for DisplayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let waiting = &this.head[this.given..];
        if !waiting.is_empty() {
            let piece = waiting.len().min(buffer.remaining());
            buffer.put_slice(&waiting[..piece]);
            this.given += piece;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for DisplayStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Connects over TCP, and says whether that is this computer, where the listener's owner is asked first if the
/// system tells it. The cookie goes over such a connection in the clear, as with every X program: to
/// another computer only what the user's file has for its address.
async fn connect_tcp(host: &str, port: u16) -> Result<Link, DisplayError> {
    let stream = tokio::net::TcpStream::connect((host, port))
        .await
        .map_err(|error| match error.kind() {
            io::ErrorKind::ConnectionRefused => DisplayError::NoServer,
            _ => DisplayError::Io(error),
        })?;
    // Programs wait for each answer before they go on.
    stream.set_nodelay(true).map_err(DisplayError::Io)?;
    let server = stream.peer_addr().map_err(DisplayError::Io)?;
    let ours = stream.local_addr().map_err(DisplayError::Io)?;
    let here = is_here(server.ip(), ours.ip());
    if here {
        sys::check_listener(server, ours).await?;
    }
    Ok(Link {
        stream: Box::new(stream),
        server: xauthority::Server {
            here,
            address: Some(server.ip()),
        },
    })
}

/// Whether a connection stays within this computer: to a loopback address, or to one of its own addresses, which
/// the system then gives our end too.
fn is_here(server: IpAddr, ours: IpAddr) -> bool {
    let server = server.to_canonical();
    server.is_loopback() || server == ours.to_canonical()
}

/// Reads any bytes as `DISPLAY`, as a file of cookies and as what an X server sends, for the fuzz target
/// (`fuzz/fuzz_targets/x11_display.rs`); never panics, whatever the bytes.
///
/// # Errors
///
/// What was read keeps to no limit: a fault of ours.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub async fn fuzz_display(bytes: &[u8]) -> Result<(), &'static str> {
    use tokio::io::{join, sink};

    if let Ok(text) = std::str::from_utf8(bytes)
        && let Ok(address) = Address::parse(text)
        && u32::from(address.port()) != 6000 + u32::from(address.number)
    {
        return Err("a display without a port was read");
    }

    let here = xauthority::Server {
        here: true,
        address: None,
    };
    let there = xauthority::Server {
        here: false,
        address: Some(IpAddr::from([192_u8, 0, 2, 1])),
    };
    let port = xauthority::Server {
        here: true,
        address: Some(IpAddr::from([127_u8, 0, 0, 1])),
    };
    for server in [here, there, port] {
        let cookie = xauthority::cookie(bytes, server, 0, Some(b"desk"));
        if cookie.is_some_and(|cookie| !(1..=xauthority::MAX_COOKIE).contains(&cookie.len())) {
            return Err("a cookie outside the limits was read");
        }
    }

    for big_endian in [false, true] {
        let mut stream = bytes;
        if let Err(DisplayError::Refused { reason }) = read_head(&mut stream, big_endian).await
            && reason.len() > 210
        {
            return Err("a reason that is too long was read");
        }
    }
    if let Ok(mut client) = Client::start(join(bytes, sink()), None).await
        && let Ok(Some(cookie)) = client.untrusted_authorization().await
        && !(16..=xauthority::MAX_COOKIE).contains(&cookie.len())
    {
        return Err("an authorization outside the limits was read");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_of_this_computer_is_here() -> Result<(), std::net::AddrParseError> {
        for (server, ours, expected) in [
            ("127.0.0.1", "127.0.0.1", true),
            ("127.0.1.1", "127.0.0.1", true),
            ("::1", "::1", true),
            ("::ffff:127.0.0.1", "::ffff:127.0.0.1", true),
            // Its own address in the network, as its name may lead to.
            ("192.0.2.7", "192.0.2.7", true),
            ("::ffff:192.0.2.7", "192.0.2.7", true),
            ("2001:db8::7", "2001:db8::7", true),
            ("192.0.2.7", "192.0.2.8", false),
            ("2001:db8::7", "2001:db8::8", false),
        ] {
            assert_eq!(
                is_here(server.parse()?, ours.parse()?),
                expected,
                "{server} {ours}"
            );
        }
        Ok(())
    }
}
