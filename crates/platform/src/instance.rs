//! One Asya Connect per user session, on every system.
//!
//! The first Asya Connect to start becomes the instance ([`Claim::Primary`]). A later start finds it,
//! hands it its request ([`ActivationRequest`]: show the window, open these links) and exits
//! ([`Claim::Forwarded`]).
//!
//! | | Linux | Windows | macOS |
//! | --- | --- | --- | --- |
//! | Who is the instance | the owner of the bus name [`APP_ID`](crate::APP_ID) | the maker of the first pipe of a name with the user and the session in it | the holder of the lock on a file in our own folder |
//! | How a request gets there | `org.freedesktop.Application` | through that pipe | through a socket beside the lock |
//! | Who is believed | the same executable, as far as the bus says | the same user and the same program file | the same user |
//!
//! Every request reaches the running Asya Connect as an [`InstanceEvent`] from
//! [`Primary::next_event`]. Requests come from any program of the same user:
//!
//! - their arguments are bounded while they are decoded;
//! - at most [`REQUEST_QUEUE_LEN`] wait for the application; more are refused as busy;
//! - links are [`UntrustedLink`]s: they open the connect dialog filled in, never a connection by
//!   themselves;
//! - actions are an allow-list ([`Action`]); Asya Connect has none yet, so every action is refused. On
//!   Linux the desktop tells of a click on a notification in the same way; that goes to
//!   [`NotificationClicks`](crate::desktop::NotificationClicks) and only shows something.
//!
//! On macOS the system itself starts a program once and hands links to the one that runs; what is
//! here catches a start from a terminal.

#[cfg(any(windows, target_os = "macos", test, feature = "fuzzing"))]
// The fuzz target on Linux needs the decoding alone.
#[cfg_attr(target_os = "linux", allow(dead_code))]
mod direct;
#[cfg_attr(target_os = "linux", path = "instance/linux.rs")]
#[cfg_attr(target_os = "macos", path = "instance/macos.rs")]
#[cfg_attr(windows, path = "instance/windows.rs")]
mod sys;

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::mpsc;

use crate::context::{Cause, PlatformContext};
use crate::text;

#[cfg(target_os = "linux")]
pub use sys::APPLICATION_INTERFACE;
#[cfg(target_os = "linux")]
pub(crate) use sys::SHOW_NOTIFICATION;

/// The most links one `Open` request may carry.
pub const MAX_URIS: usize = 256;
/// The longest link an `Open` request may carry, in bytes.
pub const MAX_URI_LEN: usize = 8 * 1024;
/// The longest action name, in bytes.
pub const MAX_ACTION_NAME_LEN: usize = 255;
/// The longest activation token or startup ID that is passed on, in bytes. Longer ones are
/// dropped: real tokens are well under a hundred bytes.
pub const MAX_TOKEN_LEN: usize = 4 * 1024;
/// How many requests may wait for the application before more are refused as busy.
pub const REQUEST_QUEUE_LEN: usize = 32;

/// What a start of Asya Connect asks the running instance for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Show the window and bring it to the front.
    Activate,
    /// Open these links (`ssh://`, `rdp://`, `vnc://` from M7): each opens the connect dialog
    /// filled in, never a connection by itself.
    Open(Vec<UntrustedLink>),
    /// Run one of Asya Connect's actions.
    Action(Action),
}

/// The actions another start or the desktop may ask for, by name: an allow-list.
///
/// Asya Connect has none yet, so this has no variants and every `ActivateAction` is refused. An
/// action is never one that connects, unlocks, exports or changes trust (host keys,
/// certificates, credentials): those always need the user in the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {}

impl Action {
    /// The action with this name, if Asya Connect has it.
    #[must_use]
    pub fn from_name(_name: &str) -> Option<Self> {
        None
    }

    /// The action's name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {}
    }
}

/// A link from another program: untrusted.
///
/// It is 1 to [`MAX_URI_LEN`] bytes of printable ASCII without spaces (RFC 3986 URIs are ASCII;
/// anything else is percent-encoded), which keeps out control characters, bidi overrides and
/// look-alike letters. It is not a string: it is shown only through its [`Display`](fmt::Display)
/// form, and M7 turns it into a proposal for the connect dialog.
#[derive(Clone, PartialEq, Eq)]
pub struct UntrustedLink(String);

/// Why a link is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a link is 1 to {MAX_URI_LEN} bytes of printable ASCII without spaces")]
pub struct InvalidLink;

impl UntrustedLink {
    /// Checks a link given to this start.
    ///
    /// # Errors
    ///
    /// [`InvalidLink`] when it is empty, too long or not printable ASCII.
    pub fn new(link: impl Into<String>) -> Result<Self, InvalidLink> {
        let link = link.into();
        if text::is_printable_ascii(&link, MAX_URI_LEN) {
            Ok(Self(link))
        } else {
            Err(InvalidLink)
        }
    }

    /// What kind of link it is, if it is one of ours: `ssh`, `rdp` or `vnc`, else `other`. All of a link
    /// that a log may hold: what stands before the first colon of any other text may be a user's name or
    /// a password.
    #[must_use]
    pub fn scheme(&self) -> &'static str {
        let scheme = self.0.split_once(':').map_or("", |(scheme, _)| scheme);
        ["ssh", "rdp", "vnc"]
            .into_iter()
            .find(|known| scheme.eq_ignore_ascii_case(known))
            .unwrap_or("other")
    }

    /// The link as it goes to the running instance.
    pub(crate) fn wire(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UntrustedLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Printable ASCII by construction; escaped all the same, so no change of the rule above
        // can make this a way out for raw text.
        f.write_str(&text::escape(&self.0, MAX_URI_LEN))
    }
}

/// Its kind and length only, as it may hold a password and what is debugged ends up in logs.
impl fmt::Debug for UntrustedLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UntrustedLink({}, {} bytes)",
            self.scheme(),
            self.0.len()
        )
    }
}

/// The launcher's data for raising the window: the Desktop Entry Specification's platform data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlatformData {
    /// The XDG activation token (Wayland `xdg_activation_v1`): pass it to the window when
    /// raising it, so the compositor lets the window take the focus.
    pub activation_token: Option<String>,
    /// The X11 startup notification ID: complete the startup notification with it, so the
    /// launcher stops showing "starting".
    pub startup_id: Option<String>,
}

/// A request with the launcher's data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationRequest {
    /// What is asked for.
    pub request: Request,
    /// How to raise the window for it.
    pub platform_data: PlatformData,
}

/// What reaches the running instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceEvent {
    /// A later start, or the desktop, asked for something.
    Request(ActivationRequest),
    /// Later starts do not find the running instance any more (on Linux the session bus went away).
    /// Asya Connect goes on running; say so. Comes once, as the last event.
    NameLost,
}

/// Reads what a start sent to the running instance, as the instance does on Windows and macOS. For the
/// fuzz target; never panics, and an accepted request is written the same way again.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_request(bytes: &[u8]) -> Result<(), &'static str> {
    direct::fuzz_request(bytes)
}

/// How [`claim`] behaves. Built with [`ClaimOptions::default`] and the `with_` methods.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClaimOptions {
    /// How long a later start waits for the running instance to answer, or to finish quitting,
    /// before it gives up. The running instance only queues the request before it answers, so
    /// this is about a hung process, not a busy one.
    pub forward_timeout: Duration,
}

impl Default for ClaimOptions {
    fn default() -> Self {
        Self {
            forward_timeout: Duration::from_secs(10),
        }
    }
}

impl ClaimOptions {
    /// These options with another [`ClaimOptions::forward_timeout`].
    #[must_use]
    pub fn with_forward_timeout(mut self, timeout: Duration) -> Self {
        self.forward_timeout = timeout;
        self
    }
}

/// The outcome of [`claim`].
#[derive(Debug)]
pub enum Claim {
    /// This process is the instance: show the window for its own request, then serve
    /// [`Primary::next_event`].
    Primary(Primary),
    /// The running instance accepted the request: this process exits successfully.
    Forwarded,
}

/// Why [`claim`] could not settle which process is the instance. The texts are fixed and in
/// Asya Connect's own words; nothing another program wrote is in them.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InstanceError {
    /// Asya Connect is running, as far as the system says, but did not answer: it hangs.
    #[error(
        "Asya Connect is already running but did not answer within {} ms; close it and start Asya \
         Connect again",
        waited.as_millis()
    )]
    NotResponding {
        /// How long this start waited.
        waited: Duration,
    },
    /// The running Asya Connect is quitting and did not finish in time.
    #[error(
        "Asya Connect is quitting but did not finish within {} ms; start Asya Connect again in a \
         moment",
        waited.as_millis()
    )]
    StillQuitting {
        /// How long this start waited.
        waited: Duration,
    },
    /// The running Asya Connect has too many requests waiting.
    #[error("Asya Connect is already running but too busy to take the request; try again")]
    Busy,
    /// The running Asya Connect found the request invalid.
    #[error("Asya Connect is already running and refused the request as invalid")]
    Rejected,
    /// Whoever has the name of the running Asya Connect does not behave like it, or could never be
    /// reached to see whether it is Asya Connect.
    #[error(
        "the name of a running Asya Connect is held by a program that does not answer as Asya \
         Connect; close it and start Asya Connect again"
    )]
    NameHeldByOther,
    /// Another program, by its executable or its user, has the name of the running Asya Connect;
    /// nothing was sent to it.
    #[error(
        "the program with process ID {pid} holds the name of a running Asya Connect but is not Asya \
         Connect; nothing was sent to it; close it and start Asya Connect again"
    )]
    NameHeldByAnotherProgram {
        /// Its process ID, as the system reported it.
        pid: u32,
    },
    /// The request breaks one of the limits of this module, so it is not sent.
    #[error("the request cannot be passed to Asya Connect: {0}")]
    InvalidRequest(&'static str),
    /// This process already is the running instance: claim once per process.
    #[error("this Asya Connect already is the running Asya Connect")]
    AlreadyClaimed,
    /// The instance kept changing hands while this start tried to reach it.
    #[error("Asya Connect was starting and stopping at the same time; start it again")]
    Unsettled,
    /// The system failed in a way that leaves it unknown whether Asya Connect runs.
    #[error("this computer failed while Asya Connect looked for a running Asya Connect: {source}")]
    System {
        /// What it said; text of another program in it is escaped and cut.
        source: Cause,
    },
}

impl InstanceError {
    fn system(source: impl Into<Cause>) -> Self {
        Self::System {
            source: source.into(),
        }
    }

    /// Whether Asya Connect starts all the same, with a warning and without being the only one: on
    /// Windows when the way to tell is blocked or broken. There any program of the user can take the name
    /// of the pipe, which must not keep Asya Connect from starting. On Linux and macOS never: there
    /// whoever has the name, or the lock in our own folder, counts as Asya Connect.
    #[must_use]
    pub fn may_run_alone(&self) -> bool {
        sys::MAY_RUN_ALONE
            && matches!(
                self,
                Self::NameHeldByOther | Self::NameHeldByAnotherProgram { .. } | Self::System { .. }
            )
    }
}

/// The sender of the request queue, while the instance accepts requests. Taken (set to `None`)
/// under the lock when it stops, so every call either is in the queue or was answered
/// "quitting".
type Accepting = Arc<Mutex<Option<mpsc::Sender<InstanceEvent>>>>;

fn stop_accepting(accepting: &Accepting) {
    accepting
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
}

/// How the running instance took a request, when it did not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// It is quitting: whoever asked waits and becomes the instance.
    Quitting,
    /// Too many requests are waiting.
    Busy,
    /// The request breaks a limit.
    Invalid(&'static str),
}

/// Puts a checked request in the queue, without waiting.
fn queue(accepting: &Accepting, request: ActivationRequest) -> Result<(), Refusal> {
    validate_request(&request.request).map_err(Refusal::Invalid)?;
    let accepting = accepting.lock().unwrap_or_else(PoisonError::into_inner);
    let sender = accepting.as_ref().ok_or(Refusal::Quitting)?;
    sender
        .try_send(InstanceEvent::Request(request))
        .map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => Refusal::Busy,
            mpsc::error::TrySendError::Closed(_) => Refusal::Quitting,
        })
}

/// The running instance: has the name and receives requests.
///
/// When Asya Connect quits it calls [`Primary::release`]. Dropping it without that stops accepting
/// requests at once (later starts are told it is quitting and wait for it) and, when dropped
/// inside a Tokio runtime, gives the name up in a task; outside one the name goes with the process.
#[derive(Debug)]
#[must_use = "the instance stops accepting requests when this is dropped"]
pub struct Primary {
    accepting: Accepting,
    events: mpsc::Receiver<InstanceEvent>,
    /// What this system does for it; taken by [`Primary::release`].
    server: Option<sys::Server>,
}

/// Stops a [`Primary`] from taking requests, at once and from any thread: what the window calls
/// the moment it has accepted to close, before [`Primary::release`] runs on the runtime. From
/// then on later starts are answered "quitting", wait, and become the instance themselves.
#[derive(Debug, Clone)]
pub struct StopAccepting(Accepting);

impl StopAccepting {
    /// Stops accepting requests (synchronous; requests already accepted stay in the queue for
    /// [`Primary::release`] to return).
    pub fn stop(&self) {
        stop_accepting(&self.0);
    }
}

impl Primary {
    /// A handle that stops this instance from taking requests, synchronously.
    #[must_use]
    pub fn stop_accepting_handle(&self) -> StopAccepting {
        StopAccepting(Arc::clone(&self.accepting))
    }

    /// The next request, or `None` once nothing more can come (after [`InstanceEvent::NameLost`]).
    pub async fn next_event(&mut self) -> Option<InstanceEvent> {
        self.events.recv().await
    }

    /// Stops accepting requests, gives the name up and stops serving the interface, so that the
    /// next start becomes the instance. Called when Asya Connect quits.
    ///
    /// Returns the requests that were accepted but not yet read: each start that sent one was
    /// told it was handed over. The application decides what to do with them (for example not
    /// to quit after all); calls that come after this point are answered "quitting", and their
    /// starts wait and become the instance themselves.
    ///
    /// # Errors
    ///
    /// [`InstanceError::System`] when the system fails; the name goes anyway when the process ends.
    pub async fn release(mut self) -> Result<Vec<ActivationRequest>, InstanceError> {
        stop_accepting(&self.accepting);
        self.events.close();
        let mut pending = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            if let InstanceEvent::Request(request) = event {
                pending.push(request);
            }
        }
        if let Some(server) = self.server.take() {
            server.release().await?;
        }
        Ok(pending)
    }
}

impl Drop for Primary {
    fn drop(&mut self) {
        stop_accepting(&self.accepting);
        // Dropping what is left of the server gives the name up, as far as a drop can.
        drop(self.server.take());
    }
}

/// Settles whether this process is the instance.
///
/// If no Asya Connect runs, this process takes the name and gets a [`Primary`]; it handles its own
/// `request` itself. Otherwise whoever has the name is checked to be Asya Connect, `request` is
/// handed to it and this returns [`Claim::Forwarded`]: the process exits. If the running Asya
/// Connect is quitting, this waits (at most [`ClaimOptions::forward_timeout`]) for it to give the
/// name up and tries again.
///
/// # Errors
///
/// [`InstanceError`]: the running Asya Connect hangs, is busy or refused, the name is held by
/// another program, the request breaks a limit, or the system failed. When
/// [`InstanceError::may_run_alone`], the application goes on and shows the text as a warning;
/// otherwise it tells the user the text and exits with a failure.
pub async fn claim(
    context: &PlatformContext,
    request: &ActivationRequest,
    options: &ClaimOptions,
) -> Result<Claim, InstanceError> {
    request.validate()?;
    sys::claim(&context.0, request, options).await
}

impl ActivationRequest {
    /// "Show the window", with the launcher's tokens from the environment.
    #[must_use]
    pub fn activate_from_environment() -> Self {
        Self {
            request: Request::Activate,
            platform_data: PlatformData::from_environment(),
        }
    }

    /// Checks the request against the limits of this module.
    ///
    /// # Errors
    ///
    /// [`InstanceError::InvalidRequest`] naming the limit that is broken.
    pub fn validate(&self) -> Result<(), InstanceError> {
        validate_request(&self.request).map_err(InstanceError::InvalidRequest)
    }
}

impl PlatformData {
    /// The tokens a launcher gives a process it starts, from the environment:
    /// `XDG_ACTIVATION_TOKEN` (Wayland) and `DESKTOP_STARTUP_ID` (X11). Values that are not
    /// valid tokens are left out. Windows and macOS have no such tokens; there a running Asya Connect
    /// is allowed to come to the front in another way, and tokens are not passed on.
    ///
    /// The application reads them once, early in `main`, and then removes both variables
    /// before any thread starts (removing a variable is only sound while the process has one
    /// thread), so that no helper, worker or later program inherits a token meant for this
    /// start. It then raises its first window with its own token, the same way as for a
    /// forwarded request. (Qt reads these variables itself for its first window: QtGui contains
    /// `XDG_ACTIVATION_TOKEN`, the X11 platform plugin `DESKTOP_STARTUP_ID`, and both import
    /// `qunsetenv`; removing them first makes Asya Connect's own handling the only one.)
    #[must_use]
    pub fn from_environment() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// The tokens, looked up by variable name through `lookup`. Values that are not valid
    /// tokens are left out.
    #[must_use]
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let read = |name: &str| lookup(name).filter(|value| valid_token(value));
        Self {
            activation_token: read("XDG_ACTIVATION_TOKEN"),
            startup_id: read("DESKTOP_STARTUP_ID"),
        }
    }
}

/// A token is opaque, but real ones (KWin's, GNOME Shell's, X11 startup IDs) are printable
/// ASCII of a sane length.
pub(crate) fn valid_token(token: &str) -> bool {
    text::is_printable_ascii(token, MAX_TOKEN_LEN)
}

fn validate_request(request: &Request) -> Result<(), &'static str> {
    match request {
        Request::Activate => Ok(()),
        Request::Open(links) if links.is_empty() => Err("Open needs at least one link"),
        Request::Open(links) if links.len() > MAX_URIS => Err("Open takes at most 256 links"),
        Request::Open(_) => Ok(()),
        Request::Action(action) => match *action {},
    }
}

#[cfg(test)]
mod tests {
    use zbus::DBusError as _;

    use super::*;

    #[test]
    fn tokens_are_printable_ascii_and_bounded() {
        assert!(valid_token("kwin-3d2f8c1e-1_TIME0"));
        assert!(valid_token("gnome-shell/asya-connect/1234-5-host_TIME42"));
        assert!(!valid_token(""));
        assert!(!valid_token("a b"));
        assert!(!valid_token("a\u{1b}[31m"));
        assert!(!valid_token("a\u{202e}b"));
        assert!(valid_token(&"x".repeat(MAX_TOKEN_LEN)));
        assert!(!valid_token(&"x".repeat(MAX_TOKEN_LEN + 1)));
    }

    #[test]
    fn platform_data_comes_from_a_lookup() {
        let data = PlatformData::from_lookup(|name| match name {
            "XDG_ACTIVATION_TOKEN" => Some("wayland-token".to_owned()),
            "DESKTOP_STARTUP_ID" => Some("x11_TIME5".to_owned()),
            _ => None,
        });
        assert_eq!(data.activation_token.as_deref(), Some("wayland-token"));
        assert_eq!(data.startup_id.as_deref(), Some("x11_TIME5"));

        let none = PlatformData::from_lookup(|_| None);
        assert_eq!(none, PlatformData::default());

        let invalid = PlatformData::from_lookup(|name| match name {
            "XDG_ACTIVATION_TOKEN" => Some("token\u{200b}".to_owned()),
            _ => Some(String::new()),
        });
        assert_eq!(invalid, PlatformData::default());
    }

    #[test]
    fn links_are_printable_ascii_and_shown_only_escaped() {
        assert!(UntrustedLink::new("ssh://user@example.org:2222").is_ok());
        for bad in [
            String::new(),
            "ssh://a b".to_owned(),
            "ssh://\u{1b}]52;c;x".to_owned(),
            "ssh://\u{202e}gro.elpmaxe".to_owned(),
            "ssh://ex\u{200b}ample.org".to_owned(),
            "ssh://\u{430}pple.com".to_owned(),
            "ssh://a\u{2028}b".to_owned(),
            "\u{feff}ssh://a".to_owned(),
            "x".repeat(MAX_URI_LEN + 1),
        ] {
            assert_eq!(UntrustedLink::new(bad.clone()), Err(InvalidLink), "{bad:?}");
        }
    }

    #[test]
    fn links_display_as_they_are_and_nothing_else() -> Result<(), InvalidLink> {
        let link = UntrustedLink::new("vnc://h:5901")?;
        assert_eq!(link.to_string(), "vnc://h:5901");
        Ok(())
    }

    /// Neither a log nor what is debugged gets more of a link than one of our own words.
    #[test]
    fn nothing_of_a_link_but_its_kind_is_told() -> Result<(), InvalidLink> {
        let link = UntrustedLink::new("ssh://user:secret@host.example")?;
        assert_eq!(link.scheme(), "ssh");
        assert_eq!(format!("{link:?}"), "UntrustedLink(ssh, 30 bytes)");
        assert_eq!(UntrustedLink::new("RDP://host.example")?.scheme(), "rdp");
        for other in ["user@secret:22", "secret", "secret:22", "sshsecret:x"] {
            let link = UntrustedLink::new(other)?;
            assert_eq!(link.scheme(), "other", "{other}");
            assert!(!format!("{link:?}").contains("secret"));
        }
        Ok(())
    }

    #[test]
    fn open_requests_are_bounded() -> Result<(), InvalidLink> {
        let link = UntrustedLink::new("ssh://h")?;
        assert!(validate_request(&Request::Open(vec![link.clone()])).is_ok());
        assert!(validate_request(&Request::Open(Vec::new())).is_err());
        assert!(validate_request(&Request::Open(vec![link.clone(); MAX_URIS])).is_ok());
        assert!(validate_request(&Request::Open(vec![link; MAX_URIS + 1])).is_err());
        Ok(())
    }

    #[test]
    fn no_action_is_allowed_yet() {
        for name in ["quick-connect", "connect", "unlock", "app.quit", ""] {
            assert_eq!(Action::from_name(name), None);
        }
    }
}
