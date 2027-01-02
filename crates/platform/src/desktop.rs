//! What Asya Connect asks the desktop to do: show a file chooser, show a notification, open a link.
//! The same interface on every system.
//!
//! | | Linux | Windows | macOS |
//! | --- | --- | --- | --- |
//! | File chooser | FileChooser portal, in the portal helper | `IFileOpenDialog`, `IFileSaveDialog` in the dialogs helper ([`crate::dialogs`]) | `NSOpenPanel`, `NSSavePanel` on the main thread |
//! | Notification | Notification portal, in the portal helper | a toast | Notification Center |
//! | A click on it | the desktop calls our bus name ([`crate::instance`]) | an event of the toast | the center's delegate |
//! | Link | OpenURI portal, in the portal helper | `ShellExecuteExW` in the dialogs helper | `NSWorkspace` |
//!
//! What goes in is checked already ([`crate::values`]): titles, labels and notification text are plain
//! text without control characters and without anything a system could read as markup, and links go to
//! the web or to this computer only. The paths that come back are checked the same way, whoever sent
//! them, and the caller opens them by the rules of [`PortalPath`](crate::values::PortalPath).
//!
//! If the desktop cannot do something, that is a [`DesktopError`] in plain words. Asya Connect says it
//! once and goes on without.

use std::fmt;

use tokio::sync::mpsc;

use crate::context::PlatformContext;
use crate::instance::PlatformData;
use crate::values::{
    ChosenFiles, FileChooserRequest, Notification, NotificationKey, OpenLinkRequest,
};

#[cfg_attr(target_os = "linux", path = "desktop/linux.rs")]
#[cfg_attr(target_os = "macos", path = "desktop/macos.rs")]
#[cfg_attr(windows, path = "desktop/windows.rs")]
mod sys;
#[cfg(any(target_os = "macos", test))]
mod words;

pub use sys::DesktopParts;

/// How many clicks on notifications wait for the application; more are forgotten.
const CLICKS: usize = 16;

/// Why the desktop did not do what was asked. The texts are Asya Connect's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum DesktopFailure {
    /// The desktop has nothing that does this.
    Missing,
    /// What does this could not be started, or ended before it answered.
    NotStarted,
    /// The desktop or the user does not let Asya Connect do this.
    Denied,
    /// The desktop is too old for what was asked.
    Unsupported,
    /// The user called it off.
    Cancelled,
    /// There was no answer in time.
    TimedOut,
    /// The answer did not make sense.
    InvalidAnswer,
    /// What was chosen is not a file on this computer, or its name cannot be shown as plain text.
    NotLocal,
    /// More files were chosen than Asya Connect takes at once.
    TooManyFiles,
    /// Too many requests are waiting already.
    Busy,
    /// Anything else.
    Failed,
}

impl fmt::Display for DesktopFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => sys::MISSING,
            Self::NotStarted => "the part of the desktop that does this could not be started",
            Self::Denied => "the desktop does not let Asya Connect do this",
            Self::Unsupported => "this desktop is too old for this",
            Self::Cancelled => "it was called off",
            Self::TimedOut => "the desktop did not answer in time",
            Self::InvalidAnswer => "the desktop gave an answer Asya Connect cannot use",
            Self::NotLocal => "the chosen file is not a local file with a plain-text name",
            Self::TooManyFiles => "more files were chosen than Asya Connect takes at once",
            Self::Busy => "too many requests to the desktop are waiting",
            Self::Failed => "the desktop failed",
        })
    }
}

/// The desktop did not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{failure}")]
pub struct DesktopError {
    /// Why.
    pub failure: DesktopFailure,
    /// What the system calls it, for the log: the name of a D-Bus error, or a number. Plain text.
    pub detail: Option<String>,
}

impl From<DesktopFailure> for DesktopError {
    fn from(failure: DesktopFailure) -> Self {
        Self {
            failure,
            detail: None,
        }
    }
}

impl DesktopError {
    #[cfg(any(windows, target_os = "macos", test, feature = "fuzzing"))]
    pub(crate) fn with_code(failure: DesktopFailure, code: i64) -> Self {
        // Windows' numbers are known by their hexadecimal form, Apple's by the other.
        let detail = if cfg!(target_os = "macos") {
            code.to_string()
        } else {
            format!("{:#010x}", code as u32)
        };
        Self {
            failure,
            detail: Some(detail),
        }
    }
}

/// A click on a notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationClick {
    /// Which one. It may be one of an earlier run, or on Linux one that another program made up: a key
    /// that is not among those shown only brings the window to the front, and is no error.
    pub key: NotificationKey,
    /// What lets the window come to the front; only Linux has something there.
    pub platform_data: PlatformData,
}

impl From<NotificationKey> for NotificationClick {
    fn from(key: NotificationKey) -> Self {
        Self {
            key,
            platform_data: PlatformData::default(),
        }
    }
}

/// What the user clicked. Ends with the services.
#[derive(Debug)]
pub struct NotificationClicks(mpsc::Receiver<NotificationClick>);

impl NotificationClicks {
    /// The next notification the user clicked: bring the window to the front and show what it was about,
    /// if that is still there. A click never does anything else by itself. Clicks that wait already are
    /// folded into the latest, so the window does not jump from one to the next. On Linux they come only
    /// to the process that is the instance ([`crate::instance::claim`] with the same
    /// [`PlatformContext`]). Cancel safe.
    pub async fn next(&mut self) -> Option<NotificationClick> {
        let mut click = self.0.recv().await?;
        while let Ok(later) = self.0.try_recv() {
            click = later;
        }
        Some(click)
    }
}

/// The desktop's services. Share it behind an `Arc`; everything takes `&self`.
#[derive(Debug)]
pub struct DesktopServices(sys::Desktop);

impl DesktopServices {
    /// Opens the services. Nothing is shown and the user is asked nothing.
    ///
    /// # Errors
    ///
    /// [`DesktopError`] when none of them can be used at all.
    pub async fn start(
        context: &PlatformContext,
        parts: DesktopParts,
    ) -> Result<(Self, NotificationClicks), DesktopError> {
        let (sender, clicks) = mpsc::channel(CLICKS);
        let desktop = sys::Desktop::start(&context.0, parts, sender).await?;
        Ok((Self(desktop), NotificationClicks(clicks)))
    }

    /// Shows a file chooser and waits for the user; `None` when they dismissed it. There is no time
    /// limit, as a person may think for long; dropping the future closes the dialog.
    ///
    /// While it waits the application shows that it does, with a way to give up that drops the future:
    /// a dialog is another program's, and may hang. On Windows our window takes no clicks while a dialog
    /// is open, and takes them again when the dialog has not answered for ten seconds.
    ///
    /// The answer can come long after the question. Whoever gets it looks again at what it was for: the
    /// connection, folder or session may be gone, and the vault locked. What is no longer there gets
    /// nothing, and nothing from the vault is written while it is not open.
    ///
    /// # Errors
    ///
    /// [`DesktopError`].
    pub async fn choose_files(
        &self,
        request: FileChooserRequest,
    ) -> Result<Option<ChosenFiles>, DesktopError> {
        self.0.choose_files(request).await
    }

    /// Shows a notification, in the place of an older one with the same key. On macOS the user is
    /// asked at the first one whether Asya Connect may.
    ///
    /// # Errors
    ///
    /// [`DesktopError`]; [`DesktopFailure::Denied`] when the user switched them off.
    pub async fn notify(&self, notification: Notification) -> Result<(), DesktopError> {
        self.0.notify(notification).await
    }

    /// Withdraws a notification; one that is no longer shown is no error.
    ///
    /// # Errors
    ///
    /// [`DesktopError`].
    pub async fn withdraw_notification(&self, key: NotificationKey) -> Result<(), DesktopError> {
        self.0.withdraw(key).await
    }

    /// Opens a link in the user's browser.
    ///
    /// # Errors
    ///
    /// [`DesktopError`].
    pub async fn open_link(&self, request: OpenLinkRequest) -> Result<(), DesktopError> {
        self.0.open_link(request).await
    }

    /// Closes what is open. Notifications stay.
    pub async fn shutdown(self) {
        self.0.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::values::{NotificationTopic, ValueError};

    #[tokio::test]
    async fn clicks_that_wait_are_folded_into_the_latest() -> Result<(), ValueError> {
        let (sender, clicks) = mpsc::channel(CLICKS);
        let mut clicks = NotificationClicks(clicks);
        let click = || NotificationKey::new(NotificationTopic::Transfer).map(Into::into);
        let (first, last): (NotificationClick, NotificationClick) = (click()?, click()?);
        for click in [&first, &first, &last] {
            assert!(sender.try_send(click.clone()).is_ok());
        }
        assert_eq!(clicks.next().await, Some(last));
        assert!(sender.try_send(first.clone()).is_ok());
        assert_eq!(clicks.next().await, Some(first));
        drop(sender);
        assert_eq!(clicks.next().await, None);
        Ok(())
    }

    #[test]
    fn an_error_says_what_happened_and_keeps_the_number_for_the_log() {
        let error = DesktopError::with_code(DesktopFailure::Denied, 5);
        assert_eq!(
            error.to_string(),
            "the desktop does not let Asya Connect do this"
        );
        let number = if cfg!(target_os = "macos") {
            "5"
        } else {
            "0x00000005"
        };
        assert_eq!(error.detail.as_deref(), Some(number));
    }
}
