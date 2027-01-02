//! Asya Connect on the desktop, through `asya_connect_platform`: one instance per session, the
//! desktop's light or dark and its contrast, requests from later starts, notifications, file dialogs,
//! the lock of the screen, and being asked to end.
//!
//! Everything here runs on the core's Tokio runtime. What reaches the window goes through the
//! [`Window`] that [`Desktop::follow`] is given (the program queues it to the Qt thread), so this module
//! knows nothing of Qt and is tested without it. What a system does in its own way is in
//! `desktop/{linux,windows,macos}.rs`:
//!
//! | | Linux | Windows | macOS |
//! | --- | --- | --- | --- |
//! | Light, dark, contrast | the Settings portal, through the portal helper | Qt ([`Desktop::look_feed`]) | Qt |
//! | File dialogs, links | the portals, through the portal helper | the dialogs program | this process |
//! | Notifications | the portal, through the portal helper | toasts of this process | this process |
//! | The lock of the screen | the buses | messages to our window ([`WindowFeed`]) | the system's notices |
//! | Without the single instance | runs alone, if there is no session bus | runs alone | does not start |

use std::sync::Arc;
use std::time::Duration;

use asya_connect_platform::PlatformContext;
use asya_connect_platform::appearance::{Appearance, AppearanceFeed, Theme};
use asya_connect_platform::desktop::{
    DesktopError, DesktopFailure, DesktopParts, DesktopServices, NotificationClick,
};
use asya_connect_platform::instance::{
    self, ActivationRequest, Claim, ClaimOptions, InstanceError, InstanceEvent, Primary, Request,
    StopAccepting, UntrustedLink,
};
use asya_connect_platform::session_lock::{
    LockHeard, SessionLockError, SessionLockEvent, SessionLockWatch,
};
use asya_connect_platform::values::ParentWindow;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

mod dialog;
mod notifications;
mod services;
mod termination;
#[cfg(not(target_os = "linux"))]
mod toolkit;
#[cfg(not(target_os = "linux"))]
mod user;

#[cfg_attr(target_os = "linux", path = "desktop/linux.rs")]
#[cfg_attr(target_os = "macos", path = "desktop/macos.rs")]
#[cfg_attr(windows, path = "desktop/windows.rs")]
mod sys;

pub use dialog::{Choice, FileDialogs};
pub use notifications::Notifications;
pub use services::Services;
pub use sys::Place;
pub use termination::Termination;

/// How long the first frame waits for the desktop to say whether it is light or dark before drawing
/// with the default theme (on Linux the portal may be being started by the bus).
pub const APPEARANCE_TIMEOUT: Duration = Duration::from_secs(3);

/// What the settings say while nothing tells Asya Connect that the screen was locked.
pub const LOCK_NOT_HEARD: &str = "This computer does not tell Asya Connect when its screen is \
                                  locked, so the vault does not lock with it. It still locks after \
                                  its own time without use.";

/// What the settings say while it is not known yet whether it will be told.
pub const LOCK_IF_REPORTED: &str = "The vault locks with the screen only if this desktop reports \
                                    it, and it has not reported a lock yet. In any case the vault \
                                    locks after its own time without use.";

/// What the settings say while nothing tells Asya Connect that the computer goes to sleep.
pub const SLEEP_NOT_HEARD: &str = "This computer does not tell Asya Connect when it goes to sleep, so \
                                   the vault may stay open meanwhile. It still locks after its own \
                                   time without use.";

/// What the settings say while it may not be told.
pub const SLEEP_IF_REPORTED: &str = "This computer may not tell Asya Connect when it goes to sleep; the \
                                     vault then stays open meanwhile. It still locks after its own \
                                     time without use.";

/// What the settings say about how well the lock of the screen is heard; nothing when it is.
#[must_use]
pub fn lock_words(heard: LockHeard) -> &'static str {
    match heard {
        LockHeard::Heard => "",
        LockHeard::IfReported => LOCK_IF_REPORTED,
        LockHeard::NotHeard => LOCK_NOT_HEARD,
    }
}

/// The same of the computer going to sleep.
#[must_use]
pub fn sleep_words(heard: LockHeard) -> &'static str {
    match heard {
        LockHeard::Heard => "",
        LockHeard::IfReported => SLEEP_IF_REPORTED,
        LockHeard::NotHeard => SLEEP_NOT_HEARD,
    }
}

/// Whether a link that Asya Connect is started for comes only once its event loop runs, and not on the
/// command line.
pub const LINKS_COME_LATER: bool = sys::LINKS_COME_LATER;

/// Locks the vault, in the core. Called on one of the core's threads each time the screen was locked or
/// the computer goes to sleep, before the window hears of it and also when there is no window any more.
/// The vault is locked when it returns; a change that is being written ends first.
pub type LockVault = Arc<dyn Fn() + Send + Sync>;

/// Why something below did not work, as its maker says it.
type Cause = Box<dyn std::error::Error + Send + Sync>;

/// Where and how [`start`] looks for the desktop.
#[derive(Debug, Clone)]
pub struct StartOptions {
    /// The user's desktop, or what stands for it in tests.
    pub place: Place,
    /// How long to wait for the desktop's look.
    pub appearance_timeout: Duration,
    /// How the single-instance claim behaves.
    pub claim: ClaimOptions,
}

impl Default for StartOptions {
    fn default() -> Self {
        Self {
            place: Place::default(),
            appearance_timeout: APPEARANCE_TIMEOUT,
            claim: ClaimOptions::default(),
        }
    }
}

/// Why Asya Connect does not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// Another Asya Connect runs but could not take the request (it hangs, is busy, refused it, or the
    /// name belongs to another program).
    #[error(transparent)]
    Instance(#[from] InstanceError),
    /// There is no telling whether another one runs. Not on Linux, where a system without a session
    /// bus has nowhere to ask.
    #[error("Asya Connect cannot find out whether it is running already: {0}")]
    NoContext(#[source] Cause),
}

/// The outcome of starting on the desktop.
#[derive(Debug)]
pub enum Start {
    /// Another Asya Connect runs and took this start's request: this process exits.
    Forwarded,
    /// This process is Asya Connect: open the window.
    Run(Desktop),
}

/// What the running Asya Connect keeps of the desktop.
#[derive(Debug)]
pub struct Desktop {
    primary: Option<Primary>,
    /// Keeps the connection (and with it the single-instance name) for the whole run.
    context: Option<PlatformContext>,
    look: sys::Look,
}

impl Desktop {
    /// Whether this Asya Connect holds the single-instance name (false when it runs alone without
    /// one).
    #[must_use]
    pub fn is_instance(&self) -> bool {
        self.primary.is_some()
    }

    /// Where the system's services are found, for the vault's key in its credential store; `None` on a
    /// Linux without a session bus.
    #[must_use]
    pub fn context(&self) -> Option<PlatformContext> {
        self.context.clone()
    }

    /// The desktop's look now, or the default when it could not be asked.
    #[must_use]
    pub fn look(&self) -> Appearance {
        self.look.current()
    }

    /// The desktop's theme now, or the default.
    #[must_use]
    pub fn theme(&self) -> Theme {
        self.look().theme()
    }

    /// On Windows and macOS: where the look is to be put, now and at every change, as only the toolkit
    /// hears of it there.
    #[must_use]
    pub fn look_feed(&self) -> Option<AppearanceFeed> {
        self.look.feed()
    }
}

/// Tells the system which application this process is, where that is not read from a file (Windows).
/// Before its first window.
///
/// # Errors
///
/// The system's; its taskbar and its notifications then may not know Asya Connect.
pub fn identify() -> std::io::Result<()> {
    sys::identify()
}

/// Finds the desktop, settles which process is Asya Connect and reads the desktop's look. What is
/// missing is in the log, and the look is then the default.
///
/// # Errors
///
/// [`StartError`]: the user is told and this start fails.
pub async fn start(
    request: &ActivationRequest,
    options: &StartOptions,
) -> Result<Start, StartError> {
    let context = match sys::context(&options.place).await {
        Ok(context) => Some(context),
        Err(error) if sys::MAY_LACK_CONTEXT => {
            tracing::warn!("{error}; running alone with the default look");
            None
        }
        Err(error) => return Err(StartError::NoContext(error)),
    };

    let mut primary = None;
    if let Some(context) = &context {
        match instance::claim(context, request, &options.claim).await {
            Ok(Claim::Forwarded) => return Ok(Start::Forwarded),
            Ok(Claim::Primary(claimed)) => primary = Some(claimed),
            Err(error) if error.may_run_alone() => tracing::warn!(
                "{error}; running without it: a later start opens a window of its own"
            ),
            Err(error) => return Err(error.into()),
        }
    }

    let look = sys::Look::start(
        &options.place,
        context.is_some(),
        options.appearance_timeout,
    )
    .await;
    Ok(Start::Run(Desktop {
        primary,
        context,
        look,
    }))
}

/// [`start`], unless `quit` comes first (a signal asking Asya Connect to quit): then the start is
/// dropped where it is, nothing more is sent to a running Asya Connect, and the result is `None`.
///
/// # Errors
///
/// As [`start`].
pub async fn start_unless(
    request: &ActivationRequest,
    options: &StartOptions,
    quit: impl Future<Output = ()>,
) -> Result<Option<Start>, StartError> {
    tokio::select! {
        biased;
        () = quit => Ok(None),
        started = start(request, options) => started.map(Some),
    }
}

/// What the window hears. Called on the core's threads; each returns false once the window is gone,
/// which ends what calls it.
pub trait Window: Send + Sync + 'static {
    /// The desktop changed its theme or its contrast.
    fn look_changed(&self, look: Appearance) -> bool;
    /// A later start, or the desktop, asks for something.
    fn requested(&self, request: ActivationRequest) -> bool;
    /// The user clicked a notification of ours. To be shown, and nothing more.
    fn notification_clicked(&self, click: NotificationClick) -> bool;
    /// The screen was locked, and the vault with it ([`LockVault`]): what shows something of the vault
    /// goes. May come more than once.
    fn session_locked(&self) -> bool;
    /// How well the lock of the screen is heard from now on ([`lock_words`]).
    fn session_lock_heard(&self, heard: LockHeard) -> bool;
    /// How well it is heard from now on that the computer goes to sleep ([`sleep_words`]).
    fn sleep_heard(&self, heard: LockHeard) -> bool;
    /// Whether a file dialog is open, which the window then says.
    fn dialog_open(&self, open: bool) -> bool;
    /// Why notifications do not work, or `None`.
    fn notification_problem(&self, problem: Option<String>) -> bool;
}

/// No window: whatever comes ends there. For a start that ends before it has one.
#[derive(Debug)]
pub struct NoWindow;

impl Window for NoWindow {
    fn look_changed(&self, _look: Appearance) -> bool {
        false
    }

    fn requested(&self, _request: ActivationRequest) -> bool {
        false
    }

    fn notification_clicked(&self, _click: NotificationClick) -> bool {
        false
    }

    fn session_locked(&self) -> bool {
        false
    }

    fn session_lock_heard(&self, _heard: LockHeard) -> bool {
        false
    }

    fn sleep_heard(&self, _heard: LockHeard) -> bool {
        false
    }

    fn dialog_open(&self, _open: bool) -> bool {
        false
    }

    fn notification_problem(&self, _problem: Option<String>) -> bool {
        false
    }
}

/// What the window tells back, on Windows, where the lock of the screen and the computer's going to sleep
/// come as messages to it. Elsewhere these do nothing.
#[derive(Debug)]
pub struct WindowFeed(sys::WindowFeed);

impl WindowFeed {
    /// A native message to the window: its number and its `wParam`. Before the computer sleeps it returns
    /// once the vault was told to lock, or after a second.
    pub fn message(&self, number: u32, parameter: usize) {
        self.0.message(number, parameter);
    }

    /// The toolkit made the native window anew.
    ///
    /// # Errors
    ///
    /// [`SessionLockError`]: for now nothing tells when the screen is locked. The window hears of it
    /// too, and of its end ([`Window::session_lock_heard`]).
    pub fn window_changed(&self, window: Option<&ParentWindow>) -> Result<(), SessionLockError> {
        self.0.window_changed(window)
    }
}

impl Desktop {
    /// From now on, on `runtime`, what comes from the desktop goes to `window`, and the desktop's
    /// services start. `native` gives the window as the desktop knows it, where there is one; it is
    /// asked only on a system that needs it. To be called on the thread of the window, once it is shown.
    /// `lock_vault` does not depend on the window, nor on its thread.
    ///
    /// [`Following::quitter`] stops taking requests, and [`Following::stop`] gives the single-instance
    /// name up.
    pub fn follow(
        self,
        runtime: &tokio::runtime::Handle,
        window: Arc<dyn Window>,
        native: fn() -> Option<ParentWindow>,
        lock_vault: LockVault,
    ) -> Following {
        let Self {
            primary,
            context,
            look,
        } = self;
        let services = Services::default();
        let dialogs = FileDialogs::new(services.clone());
        let notifications = Notifications::new(services.clone());
        // The dialogs' and notifications' news, whatever becomes of the desktop below.
        let mut tasks = vec![
            runtime.spawn(pass_on(dialogs.open(), {
                let window = Arc::clone(&window);
                move |open| window.dialog_open(open)
            })),
            runtime.spawn(pass_on(notifications.problem(), {
                let window = Arc::clone(&window);
                move |problem| window.notification_problem(problem)
            })),
        ];

        // Also without a context: on Linux the system bus can tell of the lock without a session bus.
        let (window_feed, lock) = {
            let _runtime = runtime.enter();
            sys::lock_watch(context.clone(), native)
        };
        tasks.push(runtime.spawn(follow_lock(lock, lock_vault, Arc::clone(&window))));
        if let Some(context) = &context {
            tasks.push(runtime.spawn(serve_desktop(
                context.clone(),
                look.parts(),
                services.clone(),
                Arc::clone(&window),
            )));
        } else {
            services.settle(Err(DesktopFailure::Missing.into()));
        }
        // After its parts were taken: the services go on with what the look keeps running.
        tasks.push(runtime.spawn(follow_look(look, Arc::clone(&window))));

        let (quit, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let stop_accepting = primary.as_ref().map(Primary::stop_accepting_handle);
        let instance = primary.map(|primary| {
            let (quit, release) = (Arc::clone(&quit), Arc::clone(&release));
            runtime.spawn(serve_instance(primary, window, quit, release, context))
        });
        Following {
            quit,
            release,
            stop_accepting,
            instance,
            tasks,
            services,
            dialogs,
            notifications,
            feed: Some(WindowFeed(window_feed)),
        }
    }
}

/// Tells each value of `news` that is not the one it began with.
async fn pass_on<T: Clone>(mut news: watch::Receiver<T>, tell: impl Fn(T) -> bool) {
    while news.changed().await.is_ok() {
        let value = news.borrow_and_update().clone();
        if !tell(value) {
            break;
        }
    }
}

/// The look's own task. It lives as long as the program where the look keeps something running that
/// others use (the portal helper on Linux), also when no more changes come.
async fn follow_look(mut look: sys::Look, window: Arc<dyn Window>) {
    while let Some(appearance) = look.next().await {
        if !window.look_changed(appearance) {
            break;
        }
    }
    std::future::pending::<()>().await;
    drop(look);
}

/// Starts the services, then passes on the clicks on notifications.
async fn serve_desktop(
    context: PlatformContext,
    parts: impl Future<Output = Result<DesktopParts, DesktopError>>,
    services: Services,
    window: Arc<dyn Window>,
) {
    let started = match parts.await {
        Ok(parts) => DesktopServices::start(&context, parts).await,
        Err(error) => Err(error),
    };
    let mut clicks = match started {
        Ok((started, clicks)) => {
            services.settle(Ok(started));
            clicks
        }
        Err(error) => {
            tracing::warn!(
                detail = error.detail,
                "no file dialogs and no notifications: {error}"
            );
            services.settle(Err(error));
            return;
        }
    };
    while let Some(click) = clicks.next().await {
        if !window.notification_clicked(click) {
            break;
        }
    }
}

/// Locks the vault with the screen until Asya Connect ends, whatever becomes of the window.
async fn follow_lock(
    watch: impl Future<Output = SessionLockWatch>,
    lock_vault: LockVault,
    window: Arc<dyn Window>,
) {
    let mut watch = watch.await;
    let mut sleep = watch.sleep_heard();
    tell_heard(watch.heard(), &*window);
    let mut told = *sleep.borrow_and_update();
    tell_sleep(told, &*window);
    loop {
        let event = tokio::select! {
            // A lock before all else.
            biased;
            event = watch.next() => event,
            // What tells of it can go before the last event is read.
            Ok(()) = sleep.changed() => {
                let heard = *sleep.borrow_and_update();
                if heard != told {
                    told = heard;
                    tell_sleep(heard, &*window);
                }
                continue;
            }
        };
        let Some(event) = event else {
            break;
        };
        match event {
            SessionLockEvent::Locked => {
                lock_vault();
                window.session_locked();
            }
            SessionLockEvent::Heard(heard) => tell_heard(heard, &*window),
            // The vault stays locked; the user opens it.
            SessionLockEvent::Unlocked => {}
        }
    }
    if watch.heard() != LockHeard::NotHeard {
        tell_heard(LockHeard::NotHeard, &*window);
    }
    if told != LockHeard::NotHeard {
        tell_sleep(LockHeard::NotHeard, &*window);
    }
}

fn tell_sleep(heard: LockHeard, window: &dyn Window) {
    match heard {
        LockHeard::Heard => tracing::info!("the computer's going to sleep is heard"),
        LockHeard::IfReported | LockHeard::NotHeard => tracing::warn!(
            ?heard,
            "the computer may go to sleep without telling: the vault is then locked only by its own time"
        ),
    }
    window.sleep_heard(heard);
}

fn tell_heard(heard: LockHeard, window: &dyn Window) {
    match heard {
        LockHeard::Heard => tracing::info!("the lock of the screen is heard"),
        LockHeard::IfReported => {
            tracing::info!("the lock of the screen is heard only if the desktop reports it");
        }
        LockHeard::NotHeard => tracing::warn!(
            "nothing tells when the screen is locked: only the vault's own time limit locks it"
        ),
    }
    window.session_lock_heard(heard);
}

/// The running desktop side, until Asya Connect quits.
#[derive(Debug)]
pub struct Following {
    quit: Arc<Notify>,
    release: Arc<Notify>,
    stop_accepting: Option<StopAccepting>,
    instance: Option<JoinHandle<()>>,
    tasks: Vec<JoinHandle<()>>,
    services: Services,
    dialogs: FileDialogs,
    notifications: Notifications,
    feed: Option<WindowFeed>,
}

/// Says that Asya Connect is quitting; cheap to clone, callable from any thread.
#[derive(Debug, Clone)]
pub struct Quitter {
    quit: Arc<Notify>,
    stop_accepting: Option<StopAccepting>,
}

impl Quitter {
    /// Asya Connect is quitting: from the moment this returns, later starts are told so and wait,
    /// instead of handing their request to a window that is closing. They become Asya Connect once
    /// [`Following::stop`] has given the name up, and not before: until then this one still writes what
    /// the next one reads (the Undos kept for later).
    pub fn quit(&self) {
        // At once, on the caller's thread: no start may be accepted between the window's
        // close and the instance task waking up.
        if let Some(stop_accepting) = &self.stop_accepting {
            stop_accepting.stop();
        }
        // A stored permit: works whether or not the instance task is waiting right now.
        self.quit.notify_one();
    }
}

impl Following {
    /// What starts the quit from elsewhere (the window's close, a signal).
    #[must_use]
    pub fn quitter(&self) -> Quitter {
        Quitter {
            quit: Arc::clone(&self.quit),
            stop_accepting: self.stop_accepting.clone(),
        }
    }

    /// The links the program opens in a browser.
    #[must_use]
    pub fn services(&self) -> Services {
        self.services.clone()
    }

    /// The file dialogs.
    #[must_use]
    pub fn dialogs(&self) -> FileDialogs {
        self.dialogs.clone()
    }

    /// The notifications.
    #[must_use]
    pub fn notifications(&self) -> Notifications {
        self.notifications.clone()
    }

    /// Where the window's native messages go; once.
    pub fn take_window_feed(&mut self) -> Option<WindowFeed> {
        self.feed.take()
    }

    /// Quits (if that has not started) and waits until the name is given up and the services ended. To
    /// be called once nothing is written any more.
    pub async fn stop(self) {
        self.quitter().quit();
        self.release.notify_one();
        if let Some(instance) = self.instance {
            // A panic in the task has been reported by the runtime already.
            let _ = instance.await;
        }
        self.services.stop().await;
        for task in self.tasks {
            task.abort();
        }
    }
}

/// Serves requests from later starts until Asya Connect quits or the bus goes, and gives the name up
/// once it is told to.
async fn serve_instance(
    mut primary: Primary,
    window: Arc<dyn Window>,
    quit: Arc<Notify>,
    release: Arc<Notify>,
    context: Option<PlatformContext>,
) {
    // The connection lives as long as the instance serves requests.
    let _context = context;
    loop {
        tokio::select! {
            // Quitting wins over a request that is ready at the same time: that one is
            // returned by `release` as not handled.
            biased;
            () = quit.notified() => break,
            event = primary.next_event() => match event {
                Some(InstanceEvent::Request(request)) => {
                    log_request(&request.request);
                    if !window.requested(request) {
                        break;
                    }
                }
                Some(InstanceEvent::NameLost) => tracing::warn!(
                    "Asya Connect is not known as the running one any more: a later start will open \
                     a second window"
                ),
                None => return,
            },
        }
    }
    // The window may be gone without anybody having said that Asya Connect quits.
    primary.stop_accepting_handle().stop();
    release.notified().await;
    match primary.release().await {
        // Each of these starts was told its request was handed over; the window is closing,
        // so there is nothing left to show them in. Said in the log.
        Ok(pending) if !pending.is_empty() => tracing::info!(
            count = pending.len(),
            "Asya Connect quit with requests from later starts it had not handled yet"
        ),
        Ok(_) => tracing::info!("the next start opens a window of its own"),
        Err(error) => tracing::warn!("{error}"),
    }
}

/// What the window does for a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// Bring the window to the front.
    pub raise: bool,
    /// Links for the connect dialog to fill itself in with. They never connect by themselves.
    pub links: Vec<UntrustedLink>,
}

/// Decides what a request does. Starting Asya Connect again brings the window forward; a link does too,
/// and goes to the connect dialog.
#[must_use]
pub fn respond(request: &Request) -> Response {
    match request {
        Request::Activate => Response {
            raise: true,
            links: Vec::new(),
        },
        Request::Open(links) => Response {
            raise: true,
            links: links.clone(),
        },
        Request::Action(action) => match *action {},
    }
}

/// Logs a request. Links come from outside (a browser, another program) and may hold a password
/// (`ssh://user:password@host`): the log gets how many there were and whether the first one is of a
/// kind that Asya Connect knows.
pub(crate) fn log_request(request: &Request) {
    match request {
        Request::Activate => tracing::info!("a later start asked for the window"),
        Request::Open(links) => tracing::info!(
            count = links.len(),
            scheme = links.first().map(UntrustedLink::scheme).unwrap_or_default(),
            "links for the connect dialog"
        ),
        Request::Action(action) => match *action {},
    }
}

/// The X11 startup notification message that ends the launch with `id` (the freedesktop
/// Startup Notification protocol: `remove: ID="…"`, with `"` and `\` escaped by a backslash).
#[must_use]
pub fn startup_remove_message(id: &str) -> String {
    let mut message = String::with_capacity(id.len() + 16);
    message.push_str("remove: ID=\"");
    for c in id.chars() {
        if c == '"' || c == '\\' {
            message.push('\\');
        }
        message.push(c);
    }
    message.push('"');
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activation_raises_the_window() {
        assert_eq!(
            respond(&Request::Activate),
            Response {
                raise: true,
                links: Vec::new()
            }
        );
    }

    /// The links come out as they went in, and nothing in the answer could connect.
    #[test]
    fn links_go_to_the_dialog_and_nowhere_else() {
        let links = vec![UntrustedLink::new("ssh://example.test").unwrap()];
        let Response {
            raise,
            links: shown,
        } = respond(&Request::Open(links.clone()));
        assert!(raise);
        assert_eq!(shown, links);
    }

    /// The settings stay quiet only when the lock is known to be heard.
    #[test]
    fn each_answer_about_the_lock_has_its_own_words() {
        assert_eq!(lock_words(LockHeard::Heard), "");
        assert_eq!(lock_words(LockHeard::IfReported), LOCK_IF_REPORTED);
        assert_eq!(lock_words(LockHeard::NotHeard), LOCK_NOT_HEARD);
        assert_eq!(sleep_words(LockHeard::Heard), "");
        assert_eq!(sleep_words(LockHeard::IfReported), SLEEP_IF_REPORTED);
        assert_eq!(sleep_words(LockHeard::NotHeard), SLEEP_NOT_HEARD);
    }

    #[test]
    fn startup_message_quotes_the_id() {
        assert_eq!(
            startup_remove_message("kwin-123_TIME456"),
            "remove: ID=\"kwin-123_TIME456\""
        );
        assert_eq!(
            startup_remove_message("a\"b\\c d"),
            "remove: ID=\"a\\\"b\\\\c d\""
        );
    }
}
