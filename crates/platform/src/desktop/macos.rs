//! macOS: the system's own panels on the main thread, Notification Center, `NSWorkspace`.
//!
//! What it does not promise:
//!
//! - **The panel stays in the main process's hands.** macOS is expected to draw it in a process of its
//!   own, so that no other maker's code comes into ours ([`m6_show_panel`]).
//! - Its title is not shown, as macOS's panels have none; the title stands above the files instead. It
//!   has no list of filters: every file that any filter names can be chosen ([`super::words`]).
//! - Notifications need a bundle; a program started from a folder of the build has none
//!   ([`DesktopFailure::Missing`]).

use std::cell::Cell;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use block2::RcBlock;
use dispatch2::{DispatchQueue, MainThreadBound};
use objc2::MainThreadMarker;
use objc2::rc::Retained;
use objc2::runtime::Bool;
use objc2_app_kit::{
    NSApplication, NSModalResponse, NSModalResponseOK, NSOpenPanel, NSSavePanel, NSWorkspace,
};
use objc2_foundation::{NSArray, NSBundle, NSError, NSString, NSURL};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNMutableNotificationContent, UNNotificationRequest,
    UNUserNotificationCenter,
};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use super::{DesktopError, DesktopFailure, NotificationClick, words};
use crate::context::Context;
use crate::raw;
use crate::values::{
    ChooserKind, ChosenFiles, FileChooserRequest, Notification, NotificationKey, OpenLinkRequest,
    PortalPath,
};

pub(super) const MISSING: &str = "macOS does this only for a program in its Applications folder or \
     another bundle, and this copy of Asya Connect is in none";

/// How long opening a link, showing a notification, or any answer of the main loop may take.
const LIMIT: Duration = Duration::from_secs(30);
/// How long a panel is waited for until the main loop is asked again whether it runs.
const PULSE: Duration = Duration::from_secs(10);
/// How long the user may take to say whether Asya Connect may notify.
const PERMISSION_LIMIT: Duration = Duration::from_secs(300);

/// What the services need: on macOS, nothing but that the program's main loop runs.
#[derive(Debug, Clone, Copy, Default)]
pub struct DesktopParts;

#[derive(Debug)]
pub(super) struct Desktop;

/// What the user chose; `None` if they dismissed the panel. A file without a path that can be told is
/// `None` too.
type Chosen = Option<Vec<Option<String>>>;

impl Desktop {
    pub(super) async fn start(
        _context: &Context,
        _parts: DesktopParts,
        clicks: mpsc::Sender<NotificationClick>,
    ) -> Result<Self, DesktopError> {
        // Without a bundle there are no notifications, and nothing to hear from them.
        if let Ok(center) = m6_notification_center() {
            raw::send_clicks(&center, clicks);
        }
        Ok(Self)
    }

    pub(super) async fn choose_files(
        &self,
        request: FileChooserRequest,
    ) -> Result<Option<ChosenFiles>, DesktopError> {
        let kind = request.kind();
        let (sender, answer) = oneshot::channel();
        let panel = PanelGuard::default();
        let slot = Arc::clone(&panel.0);
        DispatchQueue::main().exec_async(move || m6_show_panel(&request, &slot, sender));
        let Some(paths) = while_it_lives(answer, main_loop_pulse, PULSE, LIMIT).await? else {
            return Ok(None);
        };
        let paths = paths
            .into_iter()
            .map(|path| path.and_then(|path| PortalPath::new(path).ok()))
            .collect::<Option<Vec<_>>>()
            .ok_or(DesktopFailure::NotLocal)?;
        let too_many = paths.len() > crate::values::MAX_CHOSEN_FILES;
        ChosenFiles::new(kind, paths).map(Some).map_err(|_| {
            if too_many {
                DesktopFailure::TooManyFiles
            } else {
                DesktopFailure::InvalidAnswer
            }
            .into()
        })
    }

    pub(super) async fn notify(&self, notification: Notification) -> Result<(), DesktopError> {
        let allowed = m6_ask_permission()?;
        match timeout(PERMISSION_LIMIT, allowed).await {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => return Err(DesktopFailure::Denied.into()),
            Ok(Err(_)) => return Err(DesktopFailure::Failed.into()),
            Err(_elapsed) => return Err(DesktopFailure::TimedOut.into()),
        }
        let shown = m6_add_notification(&notification)?;
        match timeout(LIMIT, shown).await {
            Ok(Ok(None)) => Ok(()),
            Ok(Ok(Some(code))) => Err(DesktopError::with_code(DesktopFailure::Failed, code as i64)),
            Ok(Err(_)) => Err(DesktopFailure::Failed.into()),
            Err(_elapsed) => Err(DesktopFailure::TimedOut.into()),
        }
    }

    pub(super) async fn withdraw(&self, key: NotificationKey) -> Result<(), DesktopError> {
        let center = m6_notification_center()?;
        let names = NSArray::from_retained_slice(&[NSString::from_str(key.as_str())]);
        center.removePendingNotificationRequestsWithIdentifiers(&names);
        center.removeDeliveredNotificationsWithIdentifiers(&names);
        Ok(())
    }

    pub(super) async fn open_link(&self, request: OpenLinkRequest) -> Result<(), DesktopError> {
        let (sender, answer) = oneshot::channel();
        DispatchQueue::main().exec_async(move || {
            let link = NSString::from_str(request.link().as_str());
            let opened = NSURL::URLWithString(&link)
                .is_some_and(|url| NSWorkspace::sharedWorkspace().openURL(&url));
            let _ = sender.send(opened);
        });
        match timeout(LIMIT, answer).await {
            Ok(Ok(true)) => Ok(()),
            Ok(_) => Err(DesktopFailure::Failed.into()),
            Err(_elapsed) => Err(DesktopFailure::TimedOut.into()),
        }
    }

    /// Panels close with the calls that wait for them.
    pub(super) async fn shutdown(self) {}
}

// --- The panel -----------------------------------------------------------------------------------

/// Waits for an answer that only a person gives, so without a limit, but no longer than whoever shows
/// the question lives: `pulse` asks it for a sign, `every` so often, which has to come within `limit`.
/// Without that, a call would wait for ever once the program's main loop has ended.
async fn while_it_lives<T>(
    mut answer: oneshot::Receiver<T>,
    pulse: impl Fn() -> oneshot::Receiver<()>,
    every: Duration,
    limit: Duration,
) -> Result<T, DesktopFailure> {
    loop {
        tokio::select! {
            biased;
            // Ended without an answer: nothing could be shown.
            answer = &mut answer => return answer.map_err(|_| DesktopFailure::Failed),
            sign = timeout(limit, pulse()) => {
                if !matches!(sign, Ok(Ok(()))) {
                    return Err(DesktopFailure::TimedOut);
                }
            }
        }
        if let Ok(answer) = timeout(every, &mut answer).await {
            return answer.map_err(|_| DesktopFailure::Failed);
        }
    }
}

/// Comes as soon as the main loop gets to it. An open panel does not keep it from that.
fn main_loop_pulse() -> oneshot::Receiver<()> {
    let (sender, sign) = oneshot::channel();
    DispatchQueue::main().exec_async(move || {
        let _ = sender.send(());
    });
    sign
}

/// Where the panel of one call is.
#[derive(Default)]
enum Panel {
    /// Not shown yet.
    #[default]
    Waiting,
    Open(MainThreadBound<Retained<NSSavePanel>>),
    /// Answered, or nobody waits for it any more.
    Over,
}

type PanelSlot = Arc<Mutex<Panel>>;

fn replace(slot: &PanelSlot, panel: Panel) -> Panel {
    std::mem::replace(
        &mut *slot.lock().unwrap_or_else(PoisonError::into_inner),
        panel,
    )
}

/// Closes the panel when nobody waits for it any more.
#[derive(Default)]
struct PanelGuard(PanelSlot);

impl Drop for PanelGuard {
    fn drop(&mut self) {
        if let Panel::Open(panel) = replace(&self.0, Panel::Over) {
            DispatchQueue::main().exec_async(move || {
                if let Some(main) = MainThreadMarker::new() {
                    raw::cancel_panel(panel.get(main), main);
                }
            });
        }
    }
}

/// Shows the panel, as a sheet of the main window if the request has it as its parent. Runs on the
/// main thread; `sender` gets what the user chose, or is dropped if nothing could be shown.
///
/// **Rests on M6**: that macOS draws this panel in a process of its own (`com.apple.appkit.xpc.
/// openAndSavePanelService`). If it does not, the panel has to move to a helper as on Windows.
fn m6_show_panel(request: &FileChooserRequest, slot: &PanelSlot, sender: oneshot::Sender<Chosen>) {
    let Some(main) = MainThreadMarker::new() else {
        return;
    };
    let kind = request.kind();
    let open = (kind != ChooserKind::SaveFile).then(|| {
        let panel = NSOpenPanel::openPanel(main);
        let folder = kind == ChooserKind::OpenFolder;
        panel.setCanChooseDirectories(folder);
        panel.setCanChooseFiles(!folder);
        panel.setAllowsMultipleSelection(kind == ChooserKind::OpenFiles);
        panel
    });
    let panel: Retained<NSSavePanel> = match &open {
        Some(open) => Retained::into_super(open.clone()),
        None => NSSavePanel::savePanel(main),
    };
    prepare(&panel, request);
    {
        let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*slot, Panel::Over) {
            return;
        }
        *slot = Panel::Open(MainThreadBound::new(panel.clone(), main));
    }

    let (ending, sender) = (Arc::clone(slot), Cell::new(Some(sender)));
    let shown = panel.clone();
    let done = RcBlock::new(move |response: NSModalResponse| {
        replace(&ending, Panel::Over);
        let chosen = (response == NSModalResponseOK).then(|| match &open {
            Some(open) => open
                .URLs()
                .to_vec()
                .iter()
                .map(|url| path_of(url))
                .collect(),
            None => vec![shown.URL().and_then(|url| path_of(&url))],
        });
        if let Some(sender) = sender.take() {
            let _ = sender.send(chosen);
        }
    });
    let window = request
        .parent()
        .filter(|parent| parent.is_macos_main())
        .and_then(|_| NSApplication::sharedApplication(main).mainWindow());
    match window {
        Some(window) => panel.beginSheetModalForWindow_completionHandler(&window, &done),
        None => panel.beginWithCompletionHandler(&done),
    }
}

fn prepare(panel: &NSSavePanel, request: &FileChooserRequest) {
    let text = NSString::from_str;
    panel.setMessage(Some(&text(request.title())));
    if let Some(label) = request.accept_label() {
        panel.setPrompt(Some(&text(&words::button(label))));
    }
    if let Some(folder) = request.current_folder() {
        panel.setDirectoryURL(Some(&NSURL::fileURLWithPath(&text(folder.as_str()))));
    }
    if let Some(name) = request.suggested_name() {
        panel.setNameFieldStringValue(&text(name));
    }
    panel.setCanCreateDirectories(request.kind() != ChooserKind::OpenFile);
    if request.kind() != ChooserKind::OpenFolder
        && let Some(extensions) = words::extensions(request.filters())
    {
        let extensions: Vec<_> = extensions.into_iter().map(text).collect();
        // Its successor wants types that the system knows, and ours are not among them: it would hide
        // every connection file.
        #[allow(deprecated)]
        panel.setAllowedFileTypes(Some(&NSArray::from_retained_slice(&extensions)));
    }
}

fn path_of(url: &NSURL) -> Option<String> {
    if !url.isFileURL() {
        return None;
    }
    Some(url.path()?.to_string())
}

// --- Notifications -------------------------------------------------------------------------------

/// Notification Center, if this program may ask for it: without a bundle the call ends the program.
///
/// **Rests on M6**: that it works for a bundle with an ad-hoc signature. If it does not, every
/// notification is an error, which Asya Connect says once.
fn m6_notification_center() -> Result<Retained<UNUserNotificationCenter>, DesktopError> {
    if NSBundle::mainBundle().bundleIdentifier().is_none() {
        return Err(DesktopFailure::Missing.into());
    }
    Ok(UNUserNotificationCenter::currentNotificationCenter())
}

/// Asks whether Asya Connect may notify. The system asks the user the first time, and answers by
/// itself from then on.
fn m6_ask_permission() -> Result<oneshot::Receiver<bool>, DesktopError> {
    let (sender, answer) = oneshot::channel();
    let sender = Cell::new(Some(sender));
    let done = RcBlock::new(move |allowed: Bool, _: *mut NSError| {
        if let Some(sender) = sender.take() {
            let _ = sender.send(allowed.as_bool());
        }
    });
    m6_notification_center()?
        .requestAuthorizationWithOptions_completionHandler(UNAuthorizationOptions::Alert, &done);
    Ok(answer)
}

/// Shows a notification now; its key is its name, so it takes the place of an older one. The answer is
/// the number of an error, if there was one.
fn m6_add_notification(
    notification: &Notification,
) -> Result<oneshot::Receiver<Option<isize>>, DesktopError> {
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(notification.title()));
    content.setBody(&NSString::from_str(notification.body()));
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
        &NSString::from_str(notification.key().as_str()),
        &content,
        None,
    );
    let (sender, answer) = oneshot::channel();
    let sender = Cell::new(Some(sender));
    let done = RcBlock::new(move |error: *mut NSError| {
        if let Some(sender) = sender.take() {
            let _ = sender.send(raw::error_code(error));
        }
    });
    m6_notification_center()?.addNotificationRequest_withCompletionHandler(&request, Some(&done));
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHORT: Duration = Duration::from_millis(20);

    fn living() -> oneshot::Receiver<()> {
        let (sender, sign) = oneshot::channel();
        let _ = sender.send(());
        sign
    }

    #[tokio::test]
    async fn a_person_may_think_for_long() {
        let (sender, answer) = oneshot::channel();
        let waiting = tokio::spawn(while_it_lives(answer, living, SHORT, SHORT));
        // Many times both limits.
        tokio::time::sleep(SHORT * 10).await;
        assert!(!waiting.is_finished());
        sender.send(7).unwrap();
        assert_eq!(waiting.await.unwrap(), Ok(7));
    }

    #[tokio::test]
    async fn nobody_waits_for_a_main_loop_that_has_ended() {
        let (_sender, answer) = oneshot::channel::<()>();
        // Takes what it is asked and never gets to it.
        let asked = Mutex::new(Vec::new());
        let dead = || {
            let (sender, sign) = oneshot::channel();
            asked.lock().unwrap().push(sender);
            sign
        };
        let waited = while_it_lives(answer, dead, SHORT, SHORT).await;
        assert_eq!(waited, Err(DesktopFailure::TimedOut));
    }

    #[tokio::test]
    async fn a_panel_that_cannot_be_shown_is_a_failure() {
        let (sender, answer) = oneshot::channel::<()>();
        drop(sender);
        let waited = while_it_lives(answer, living, SHORT, SHORT).await;
        assert_eq!(waited, Err(DesktopFailure::Failed));
    }
}
