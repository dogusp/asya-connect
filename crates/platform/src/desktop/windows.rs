//! Windows: file dialogs and links go to the dialogs helper ([`crate::dialogs`]), notifications are
//! toasts of this process.
//!
//! What it does not promise:
//!
//! - **Toasts are shown only if a shortcut in the Start menu names [`APP_ID`]** (the installer makes
//!   it). A copy that was never installed has none, and then that is [`DesktopFailure::Missing`].
//! - A click on a toast comes back only while this Asya Connect runs.
//! - The helper is not confined: whatever a shell extension does in it, it does as the user, as in
//!   every other program's file dialog. It is kept away from our memory, nothing more.
//!
//! # A dialog that hangs
//!
//! Windows switches our window off while a dialog of it is open. The dialog is another maker's code in
//! another process, which may hang or be ended, and then nobody would switch the window on again. So:
//!
//! - whenever the last helper of a window has ended, however it did, the window is switched on;
//! - a dialog has no time limit, as a person may think for long. But when the helper has shown no window
//!   that answers for ten seconds ([`LOOKS`]), ours is switched on while the call still waits. The application
//!   shows that it waits for the dialog, with a way to give it up, which drops the call and so ends the
//!   helper.

use std::collections::HashMap;
use std::io;
use std::num::NonZeroU32;
use std::os::windows::io::AsHandle as _;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asya_connect_ipc::{Channel, PeerProcess};
use asya_connect_sandbox::UnconfinedProgram;
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{MissedTickBehavior, interval};
use windows::Data::Xml::Dom::{XmlDocument, XmlElement};
use windows::Foundation::TypedEventHandler;
use windows::UI::Notifications::{
    NotificationSetting, ToastNotification, ToastNotificationManager, ToastNotificationPriority,
};
use windows::core::{HSTRING, IInspectable};

use super::{DesktopError, DesktopFailure, NotificationClick};
use crate::APP_ID;
use crate::context::Context;
use crate::dialogs::{self, DialogRequest};
use crate::raw::{self, Helper};
use crate::values::{
    ChosenFiles, FileChooserRequest, Notification, NotificationKey, NotificationPriority,
    OpenLinkRequest,
};

pub(super) const MISSING: &str = "Windows does not know Asya Connect as an installed program, so it \
     does not do this for it";

/// How many dialogs may be open at once.
const MAX_DIALOGS: usize = 4;
/// How long opening a link may take; Windows may ask the user for a browser.
const LINK_LIMIT: Duration = Duration::from_secs(120);
/// How often a helper is looked at.
const LOOK: Duration = Duration::from_secs(2);
/// After how many of these times without a window that answers it counts as hanging. Opening a dialog
/// takes a moment too; whoever is not patient may give it up then, and nothing is lost for who is.
const LOOKS: u32 = 5;
/// The group of all our toasts.
const GROUP: &str = "AsyaConnect";
/// How many toasts are remembered for a click. There are fewer keys than that.
const MAX_TOASTS: usize = 64;

/// What the services need: on Windows, the program that shows the dialogs.
#[derive(Debug, Clone)]
pub struct DesktopParts(UnconfinedProgram);

impl DesktopParts {
    /// `program` is `asya-connect-dialogs.exe` beside the running program, opened and checked as the
    /// worker's is, so that nobody can change it or put another in its place. It is not confined, which
    /// its type says: a worker's program is not taken here.
    pub fn dialogs(program: UnconfinedProgram) -> Self {
        Self(program)
    }
}

#[derive(Debug)]
pub(super) struct Desktop {
    program: UnconfinedProgram,
    dialogs: Arc<Semaphore>,
    windows: Windows,
    toasts: Arc<Toasts>,
}

impl Desktop {
    pub(super) async fn start(
        _context: &Context,
        parts: DesktopParts,
        clicks: mpsc::Sender<NotificationClick>,
    ) -> Result<Self, DesktopError> {
        Ok(Self {
            program: parts.0,
            dialogs: Arc::new(Semaphore::new(MAX_DIALOGS)),
            windows: Windows::default(),
            toasts: Arc::new(Toasts {
                clicks,
                shown: Mutex::default(),
            }),
        })
    }

    pub(super) async fn choose_files(
        &self,
        request: FileChooserRequest,
    ) -> Result<Option<ChosenFiles>, DesktopError> {
        self.dialog(&DialogRequest::Choose(request)).await
    }

    pub(super) async fn open_link(&self, request: OpenLinkRequest) -> Result<(), DesktopError> {
        let request = DialogRequest::OpenLink(request);
        match tokio::time::timeout(LINK_LIMIT, self.dialog(&request)).await {
            Ok(result) => result.map(|_| ()),
            Err(_elapsed) => Err(DesktopFailure::TimedOut.into()),
        }
    }

    /// Starts the helper for one request. It ends with this call, also when the call is dropped.
    async fn dialog(&self, request: &DialogRequest) -> Result<Option<ChosenFiles>, DesktopError> {
        let _turn = self
            .dialogs
            .try_acquire()
            .map_err(|_| DesktopFailure::Busy)?;
        // Before the helper, which can switch the window off as soon as it runs.
        let window = self.windows.belongs(parent(request));
        let program = self.program.clone();
        let (channel, helper) = tokio::task::spawn_blocking(move || start(&program))
            .await
            .map_err(|_| DesktopFailure::Failed)??;
        let id = helper.id;
        let _running = Running {
            helper: Some(helper),
            window: window.clone(),
        };
        let answer = dialogs::ask(channel, request);
        tokio::pin!(answer);
        let mut looks = interval(LOOK);
        looks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut silence = Silence::default();
        loop {
            tokio::select! {
                answer = &mut answer => return answer,
                _ = looks.tick(), if window.is_some() => {
                    if silence.looked(raw::shows_living_window(id)) && let Some(window) = &window {
                        window.switch_on();
                    }
                }
            }
        }
    }

    pub(super) async fn notify(&self, notification: Notification) -> Result<(), DesktopError> {
        let toasts = Arc::clone(&self.toasts);
        tokio::task::spawn_blocking(move || toasts.show(&notification).map_err(sort))
            .await
            .map_err(|_| DesktopFailure::Failed)?
    }

    pub(super) async fn withdraw(&self, key: NotificationKey) -> Result<(), DesktopError> {
        let toasts = Arc::clone(&self.toasts);
        tokio::task::spawn_blocking(move || toasts.withdraw(&key).map_err(sort))
            .await
            .map_err(|_| DesktopFailure::Failed)?
    }

    /// Dialogs end with the calls that wait for them.
    pub(super) async fn shutdown(self) {}
}

/// The window that the dialog belongs to.
fn parent(request: &DialogRequest) -> Option<NonZeroU32> {
    match request {
        DialogRequest::Choose(request) => request.parent(),
        DialogRequest::OpenLink(request) => request.parent(),
    }?
    .windows_handle()
}

/// How many helpers each window has that may have switched it off.
#[derive(Debug, Clone, Default)]
struct Windows(Arc<Mutex<HashMap<NonZeroU32, usize>>>);

impl Windows {
    fn belongs(&self, window: Option<NonZeroU32>) -> Option<Arc<Belongs>> {
        let window = window?;
        *self.lock().entry(window).or_default() += 1;
        Some(Arc::new(Belongs {
            windows: self.clone(),
            window,
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<NonZeroU32, usize>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One helper fewer; whether that was the window's last.
    fn left(&self, window: NonZeroU32) -> bool {
        let mut windows = self.lock();
        let Some(count) = windows.get_mut(&window) else {
            return false;
        };
        *count -= 1;
        let last = *count == 0;
        if last {
            windows.remove(&window);
        }
        last
    }
}

/// One helper's claim on a window. The last one that goes switches the window on.
#[derive(Debug)]
struct Belongs {
    windows: Windows,
    window: NonZeroU32,
}

impl Belongs {
    /// On a thread of its own, as it waits for the window's thread, which may be waiting for ours.
    fn switch_on(&self) {
        let window = self.window;
        apart(move || raw::enable_window(window));
    }
}

impl Drop for Belongs {
    fn drop(&mut self) {
        if self.windows.left(self.window) {
            self.switch_on();
        }
    }
}

/// A helper and the window it may have switched off. Dropping it ends the helper, and only then lets go
/// of the window.
struct Running {
    helper: Option<Helper>,
    window: Option<Arc<Belongs>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let (helper, window) = (self.helper.take(), self.window.take());
        apart(move || {
            if let Some(helper) = helper {
                helper.end();
            }
            drop(window);
        });
    }
}

/// Runs something that blocks beside whoever asks for it, also without a runtime. What it holds is
/// dropped here and now if there is no thread to be had.
fn apart(work: impl FnOnce() + Send + 'static) {
    let _ = std::thread::Builder::new()
        .name("connect-dialog".to_owned())
        .spawn(work);
}

/// Counts how long a helper has shown nothing that answers.
#[derive(Debug, Default)]
struct Silence(u32);

impl Silence {
    /// One look at it; `true` at the moment when it counts as hanging, once for each time it does.
    fn looked(&mut self, living: bool) -> bool {
        self.0 = if living { 0 } else { self.0.saturating_add(1) };
        // The first look comes at once.
        self.0 == LOOKS + 1
    }
}

fn start(program: &UnconfinedProgram) -> Result<(Channel, Helper), DesktopError> {
    let failed = |error: io::Error| {
        let code = error.raw_os_error().unwrap_or_default();
        DesktopError::with_code(DesktopFailure::NotStarted, i64::from(code))
    };
    let (mut channel, child) = Channel::pair().map_err(|_| DesktopFailure::Failed)?;
    let helper = {
        // While the helper's end can be inherited nothing else may start, and the helper must not get
        // a worker's.
        let _starting = asya_connect_sandbox::starting();
        // By the resolved path; and what a path leads to is not believed: the helper runs, and
        // something is sent to it, only if it is the file that was checked. It inherits its end of the
        // channel before that, and a helper that never runs does nothing with it.
        raw::start_helper(program.start_path(), child.raw_handle(), |process| {
            program.runs_in(process).map_err(io::Error::other)
        })
    }
    .map_err(failed)?;
    let process = helper
        .process
        .as_handle()
        .try_clone_to_owned()
        .map_err(failed)?;
    channel
        .bind_peer(PeerProcess::from_raw(Some(process)))
        .map_err(|_| DesktopFailure::Failed)?;
    // The user just clicked in our window, so we may come to the front; the dialog needs to.
    let _ = raw::allow_foreground(helper.id);
    Ok((channel, helper))
}

/// What Windows answered when it did not show a toast.
enum ToastError {
    Off,
    System(windows::core::Error),
}

impl From<windows::core::Error> for ToastError {
    fn from(error: windows::core::Error) -> Self {
        Self::System(error)
    }
}

/// `HRESULT_FROM_WIN32(ERROR_NOT_FOUND)`: no shortcut has our ID, or no toast that key.
const NOT_FOUND: i32 = 0x8007_0490_u32.cast_signed();

fn sort(error: ToastError) -> DesktopError {
    match error {
        ToastError::Off => DesktopFailure::Denied.into(),
        ToastError::System(error) => {
            let failure = if error.code().0 == NOT_FOUND {
                DesktopFailure::Missing
            } else {
                DesktopFailure::Failed
            };
            DesktopError::with_code(failure, i64::from(error.code().0))
        }
    }
}

#[derive(Debug)]
struct Toasts {
    clicks: mpsc::Sender<NotificationClick>,
    /// Those shown last, by key. A toast that is let go of may say nothing when it is clicked.
    shown: Mutex<HashMap<String, ToastNotification>>,
}

impl Toasts {
    fn show(&self, notification: &Notification) -> Result<(), ToastError> {
        let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID))?;
        if notifier.Setting()? != NotificationSetting::Enabled {
            return Err(ToastError::Off);
        }
        let toast = ToastNotification::CreateToastNotification(&content(notification)?)?;
        let key = notification.key().as_str();
        toast.SetTag(&HSTRING::from(key))?;
        toast.SetGroup(&HSTRING::from(GROUP))?;
        if matches!(
            notification.priority(),
            NotificationPriority::High | NotificationPriority::Urgent
        ) {
            toast.SetPriority(ToastNotificationPriority::High)?;
        }
        let (clicks, clicked) = (self.clicks.clone(), notification.key().clone());
        toast.Activated(&TypedEventHandler::<ToastNotification, IInspectable>::new(
            move |_, _| {
                // A full queue has clicks enough to bring the window up.
                let _ = clicks.try_send(clicked.clone().into());
                Ok(())
            },
        ))?;
        notifier.Show(&toast)?;
        let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        if shown.len() >= MAX_TOASTS {
            shown.clear();
        }
        shown.insert(key.to_owned(), toast);
        Ok(())
    }

    fn withdraw(&self, key: &NotificationKey) -> Result<(), ToastError> {
        self.shown
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key.as_str());
        let removed = ToastNotificationManager::History()?.RemoveGroupedTagWithId(
            &HSTRING::from(key.as_str()),
            &HSTRING::from(GROUP),
            &HSTRING::from(APP_ID),
        );
        match removed {
            Ok(()) => Ok(()),
            // It is gone already, or none was ever shown.
            Err(error) if error.code().0 == NOT_FOUND => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

/// The toast: two texts, put in as text nodes, so nothing in them is ever read as XML.
fn content(notification: &Notification) -> windows::core::Result<XmlDocument> {
    let document = XmlDocument::new()?;
    let element = |name: &str| document.CreateElement(&HSTRING::from(name));
    let binding = element("binding")?;
    binding.SetAttribute(&HSTRING::from("template"), &HSTRING::from("ToastGeneric"))?;
    for text in [notification.title(), notification.body()] {
        if !text.is_empty() {
            let line = element("text")?;
            line.AppendChild(&document.CreateTextNode(&HSTRING::from(text))?)?;
            binding.AppendChild(&line)?;
        }
    }
    let visual = element("visual")?;
    visual.AppendChild(&binding)?;
    let toast: XmlElement = element("toast")?;
    toast.AppendChild(&visual)?;
    document.AppendChild(&toast)?;
    Ok(document)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::values::NotificationTopic;

    #[test]
    fn a_window_is_switched_on_by_its_last_helper_only() {
        let (one, other) = (NonZeroU32::MIN, NonZeroU32::MAX);
        let windows = Windows::default();
        // Kept from being dropped: these windows are made up.
        let claims = [one, one, other].map(|window| windows.belongs(Some(window)));
        assert!(!windows.left(one));
        assert!(windows.left(one));
        assert!(windows.left(other));
        assert!(windows.lock().is_empty());
        // And nothing is counted twice.
        assert!(!windows.left(one));
        drop(claims);
        assert!(windows.belongs(None).is_none());
    }

    #[test]
    fn a_helper_hangs_after_it_was_silent_for_a_while() {
        let mut silence = Silence::default();
        let looks = |silence: &mut Silence, living: &[bool]| -> usize {
            living
                .iter()
                .filter(|living| silence.looked(**living))
                .count()
        };
        let quiet = [false; LOOKS as usize];
        assert_eq!(looks(&mut silence, &quiet), 0);
        // A window that answers starts it anew.
        assert_eq!(looks(&mut silence, &[true]), 0);
        assert_eq!(looks(&mut silence, &quiet), 0);
        assert_eq!(looks(&mut silence, &[false]), 1);
        // Said once.
        assert_eq!(looks(&mut silence, &quiet), 0);
    }

    #[test]
    fn a_notifications_text_stays_text() -> Result<(), Box<dyn std::error::Error>> {
        let notification = Notification::new(
            NotificationKey::new(NotificationTopic::Transfer)?,
            "Upload \"done\" <b>",
            "one & two\n</text><image src='x'/>",
            NotificationPriority::Normal,
        )?;
        let xml = content(&notification)?.GetXml()?.to_string();
        assert_eq!(xml.matches("<text>").count(), 2, "{xml}");
        assert!(!xml.contains("<image") && !xml.contains("<b>"), "{xml}");
        assert!(xml.contains("ToastGeneric"), "{xml}");
        Ok(())
    }
}
