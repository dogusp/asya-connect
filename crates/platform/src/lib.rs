//! Asya Connect's life on the desktop of Linux, Windows and macOS (ARCHITECTURE section 6). Everything
//! a system does in its own way is behind one interface here, with one file per system.
//!
//! On Linux only freedesktop standards and portals are used: nothing depends on KDE, GNOME or any other
//! desktop. On Windows and macOS it is the system's own documented services.
//!
//! - [`PlatformContext`]: who the user is and what the parts below share. Made once, early.
//! - [`instance`]: one Asya Connect per user session. A later start hands its request to the one that
//!   runs, and exits.
//! - [`secrets`]: the system's credential store, for what must outlive the process.
//! - [`desktop`]: file chooser, notifications, links. What goes in and what comes back is checked
//!   ([`values`]).
//! - [`appearance`]: light or dark, and contrast, followed as they change.
//! - [`session_lock`]: when the user's session is locked.
//! - [`agent`]: the connection to the user's ssh-agent.
//! - [`display`]: the connection to the user's X server, for programs of a remote computer.
//!
//! On Linux there are besides: `SessionBus`, the connection to the session bus; `portal`, the helper
//! process that makes the portal calls (the portal refuses the main process, which is not dumpable),
//! and its client; `secret_service`, the Secret Service behind [`secrets`]. On Windows: `dialogs`, the
//! conversation with the program that shows file dialogs.
//!
//! Text from other programs (links, tokens, paths, error messages) is bounded while it is decoded and
//! reaches the application only checked or escaped. A missing part is an error in plain words, and
//! never a reason to write a secret to a file.
//!
//! Everything is `async` and runs on a Tokio runtime with time and I/O: the calls must be made from
//! inside one.
//!
//! # Example
//!
//! How the `asya-connect` executable starts:
//!
//! ```no_run
//! use std::path::Path;
//!
//! use asya_connect_platform::PlatformContext;
//! use asya_connect_platform::instance::{self, ActivationRequest, Claim, ClaimOptions, InstanceEvent};
//!
//! # async fn start(state_folder: &Path) -> Result<(), Box<dyn std::error::Error>> {
//! // What this start asks for: here, just "show the window". Read early in `main`; the
//! // application then removes XDG_ACTIVATION_TOKEN and DESKTOP_STARTUP_ID from its environment
//! // before any thread starts (see `PlatformData::from_environment`).
//! let request = ActivationRequest::activate_from_environment();
//!
//! let context = match PlatformContext::of_user(state_folder).await {
//!     Ok(context) => Some(context),
//!     Err(error) => {
//!         // Run alone: no single instance, no desktop services. Say why in the log and in
//!         // Settings -> About.
//!         eprintln!("{error}");
//!         None
//!     }
//! };
//!
//! let mut primary = None;
//! if let Some(context) = &context {
//!     match instance::claim(context, &request, &ClaimOptions::default()).await {
//!         // The running Asya Connect has the request: this process is done.
//!         Ok(Claim::Forwarded) => return Ok(()),
//!         Ok(Claim::Primary(p)) => primary = Some(p),
//!         // A warning in the window; Asya Connect starts all the same.
//!         Err(error) if error.may_run_alone() => eprintln!("{error}"),
//!         Err(error) => return Err(error.into()),
//!     }
//! }
//!
//! // Later, on the core's event loop: requests from later starts.
//! if let Some(primary) = &mut primary {
//!     while let Some(event) = primary.next_event().await {
//!         match event {
//!             InstanceEvent::Request(request) => { /* raise the window with request.platform_data */ }
//!             InstanceEvent::NameLost => { /* no longer the single instance; say so */ }
//!         }
//!     }
//! }
//!
//! // On quit: requests accepted but not yet read come back.
//! if let Some(primary) = primary {
//!     let _pending = primary.release().await?;
//! }
//! # Ok(())
//! # }
//! ```

pub mod agent;
pub mod appearance;
#[cfg(target_os = "linux")]
mod bus;
mod context;
pub mod desktop;
#[cfg(any(windows, test, feature = "fuzzing"))]
// The fuzz target elsewhere needs the decoding alone.
#[cfg_attr(not(windows), allow(dead_code))]
pub mod dialogs;
pub mod display;
pub mod instance;
#[cfg(target_os = "linux")]
mod peer;
#[cfg(target_os = "linux")]
pub mod portal;
#[cfg(target_os = "macos")]
#[path = "raw/macos.rs"]
mod raw;
#[cfg(windows)]
#[path = "raw/windows.rs"]
mod raw;
#[cfg(target_os = "linux")]
pub mod secret_service;
pub mod secrets;
pub mod session_lock;
mod text;
pub mod values;
#[cfg(target_os = "linux")]
mod wire;
#[cfg(any(target_os = "linux", windows, test, feature = "fuzzing"))]
mod wire_values;

#[cfg(target_os = "linux")]
pub use bus::{
    BusAddress, BusError, DEFAULT_CONNECT_TIMEOUT, DbusFailure, MAX_FAILURE_TEXT, SessionBus,
};
pub use context::{ContextError, PlatformContext};

/// The application ID of Asya Connect.
///
/// It is the D-Bus name the running instance owns, the name of the desktop entry
/// (`data/io.github.dogusp.AsyaConnect.desktop`), the Wayland `app_id` and X11 `WM_CLASS` class of
/// the window, and later the Flatpak ID; on Windows the AppUserModelID of the process and of its
/// shortcut in the Start menu, on macOS the bundle's identifier. Reverse DNS of the public repository's GitHub Pages
/// domain, as the owner's other applications are named. Every use in code and tests goes
/// through this constant; the files in `data/` carry it in their names and a test checks they
/// match.
pub const APP_ID: &str = "io.github.dogusp.AsyaConnect";

/// The object path of the application, [`APP_ID`] with its dots turned into slashes, as the
/// Desktop Entry Specification asks for `org.freedesktop.Application`.
pub const OBJECT_PATH: &str = "/io/github/dogusp/AsyaConnect";

#[cfg(test)]
mod tests {
    use super::{APP_ID, OBJECT_PATH};

    #[test]
    fn object_path_is_derived_from_the_app_id() {
        assert_eq!(OBJECT_PATH, format!("/{}", APP_ID.replace('.', "/")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn app_id_is_a_valid_well_known_bus_name() {
        assert!(zbus::names::WellKnownName::try_from(APP_ID).is_ok());
        assert!(zbus::ObjectPath::try_from(OBJECT_PATH).is_ok());
        // The Desktop Entry Specification: the desktop file name is a valid D-Bus name with
        // at least three elements, each not starting with a digit, with no hyphens.
        let elements: Vec<&str> = APP_ID.split('.').collect();
        assert!(elements.len() >= 3);
        for element in elements {
            assert!(!element.is_empty());
            assert!(!element.starts_with(|c: char| c.is_ascii_digit()));
            assert!(
                element
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            );
        }
    }
}
