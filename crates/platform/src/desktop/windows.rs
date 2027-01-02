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

use std::collections::HashMap;
use std::io;
use std::os::windows::io::AsHandle as _;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asya_connect_ipc::{Channel, PeerProcess};
use asya_connect_sandbox::WorkerProgram;
use tokio::sync::{Semaphore, mpsc};
use windows::Data::Xml::Dom::{XmlDocument, XmlElement};
use windows::Foundation::TypedEventHandler;
use windows::UI::Notifications::{
    NotificationSetting, ToastNotification, ToastNotificationManager, ToastNotificationPriority,
};
use windows::core::{HSTRING, IInspectable};

use super::{DesktopError, DesktopFailure};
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
/// The group of all our toasts.
const GROUP: &str = "AsyaConnect";
/// How many toasts are remembered for a click. There are fewer keys than that.
const MAX_TOASTS: usize = 64;

/// What the services need: on Windows, the program that shows the dialogs.
#[derive(Debug, Clone)]
pub struct DesktopParts(WorkerProgram);

impl DesktopParts {
    /// `program` is `asya-connect-dialogs.exe` beside the running program, opened and checked as the
    /// worker's is, so that nobody can change it or put another in its place.
    pub fn dialogs(program: WorkerProgram) -> Self {
        Self(program)
    }
}

#[derive(Debug)]
pub(super) struct Desktop {
    program: WorkerProgram,
    dialogs: Arc<Semaphore>,
    toasts: Arc<Toasts>,
}

impl Desktop {
    pub(super) async fn start(
        _context: &Context,
        parts: DesktopParts,
        clicks: mpsc::Sender<NotificationKey>,
    ) -> Result<Self, DesktopError> {
        Ok(Self {
            program: parts.0,
            dialogs: Arc::new(Semaphore::new(MAX_DIALOGS)),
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
        let program = self.program.clone();
        let started = tokio::task::spawn_blocking(move || start(&program)).await;
        let (channel, _helper) = started.map_err(|_| DesktopFailure::Failed)??;
        dialogs::ask(channel, request).await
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

fn start(program: &WorkerProgram) -> Result<(Channel, Helper), DesktopError> {
    let failed = |error: io::Error| {
        let code = error.raw_os_error().unwrap_or_default();
        DesktopError::with_code(DesktopFailure::NotStarted, i64::from(code))
    };
    let (mut channel, child) = Channel::pair().map_err(|_| DesktopFailure::Failed)?;
    let helper = {
        // While the helper's end can be inherited nothing else may start, and the helper must not get
        // a worker's.
        let _starting = asya_connect_sandbox::starting();
        raw::start_helper(program.path(), child.raw_handle())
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
    clicks: mpsc::Sender<NotificationKey>,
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
                let _ = clicks.try_send(clicked.clone());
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

    #[test]
    fn a_notifications_text_stays_text() -> Result<(), Box<dyn std::error::Error>> {
        let notification = Notification::new(
            NotificationKey::new("transfer")?,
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
