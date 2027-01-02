//! `Shell`: the QML singleton of the main window. It holds a [`ShellState`], copies what the
//! window shows into properties, and turns the window's input into calls on that state.

use std::pin::Pin;
use std::sync::{Mutex, OnceLock, PoisonError};

use asya_connect_platform::appearance::{Appearance, Contrast};
use asya_connect_platform::desktop::NotificationClick;
use asya_connect_platform::instance::{ActivationRequest, PlatformData};
use asya_connect_platform::session_lock::LockHeard;
use asya_connect_platform::values::ParentWindow;
use cxx_qt::{CxxQtThread, CxxQtType, Threading};
use cxx_qt_lib::{QString, QStringList};

use crate::bridge::qtglue;
use crate::desktop::{self, FileDialogs, Following, Notifications, Services};
use crate::system;
use crate::view::appearance::Theme;
use crate::view::shell::{
    PANE_STEP, ShellState, WINDOW_MIN_HEIGHT, WINDOW_MIN_WIDTH, WindowCommand,
};

/// The QObject declaration (generated into C++ and Rust by cxx-qt).
#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        /// Qt's string.
        type QString = cxx_qt_lib::QString;

        include!("cxx-qt-lib/qstringlist.h");
        /// Qt's list of strings.
        type QStringList = cxx_qt_lib::QStringList;
    }

    #[auto_cxx_name]
    extern "RustQt" {
        /// The main window's state, for the QML side. Every property is read-only there.
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(bool, dark, READ, NOTIFY)]
        #[qproperty(bool, framed, READ, NOTIFY)]
        #[qproperty(bool, resizable, READ, NOTIFY)]
        #[qproperty(bool, restorable, READ, NOTIFY)]
        #[qproperty(QString, maximize_label, READ, NOTIFY)]
        #[qproperty(bool, pane_visible, READ, NOTIFY)]
        #[qproperty(i32, pane_width, READ, NOTIFY)]
        #[qproperty(QString, pane_width_text, READ, NOTIFY)]
        #[qproperty(QString, sessions_label, READ, NOTIFY)]
        #[qproperty(QString, title, READ, CONSTANT)]
        #[qproperty(i32, pane_step, READ, CONSTANT)]
        #[qproperty(i32, minimum_width, READ, CONSTANT)]
        #[qproperty(i32, minimum_height, READ, CONSTANT)]
        #[qproperty(bool, high_contrast, READ, NOTIFY)]
        #[qproperty(bool, dialog_open, READ, NOTIFY)]
        #[qproperty(QString, notification_problem, READ, NOTIFY)]
        #[qproperty(QString, session_lock_problem, READ, NOTIFY)]
        #[qproperty(QString, sleep_problem, READ, NOTIFY)]
        #[qproperty(QString, system, READ, CONSTANT)]
        #[qproperty(bool, system_frame, READ, CONSTANT)]
        #[qproperty(bool, buttons_at_left, READ, CONSTANT)]
        #[qproperty(bool, menu_bar, READ, CONSTANT)]
        #[qproperty(QString, shortcut_prefix, READ, CONSTANT)]
        #[qproperty(QString, shortcut_text, READ, CONSTANT)]
        type Shell = super::ShellRust;

        /// The window should maximise itself.
        #[qsignal]
        fn maximize_window(self: Pin<&mut Shell>);

        /// The window should return to its normal size.
        #[qsignal]
        fn restore_window(self: Pin<&mut Shell>);

        /// Links from another program, for the connect dialog to fill itself in with: untrusted,
        /// printable ASCII. Nothing connects before the user says so in that dialog.
        #[qsignal]
        fn links_opened(self: Pin<&mut Shell>, links: QStringList);

        /// The user clicked a notification; `target` is what it was about, as its sender named it.
        /// To be shown, and nothing more.
        #[qsignal]
        fn notification_clicked(self: Pin<&mut Shell>, target: QString);

        /// The computer's screen was locked, and the vault with it. May come more than once.
        #[qsignal]
        fn session_locked(self: Pin<&mut Shell>);

        /// Gives up the desktop's file dialog that is open (`dialogOpen`).
        #[qinvokable]
        fn give_up_dialog(self: &Shell);

        /// The pane toggle was used.
        #[qinvokable]
        fn toggle_pane(self: Pin<&mut Shell>);

        /// The pane's resize handle was dragged; `x` is the pointer's distance from the pane's
        /// left edge, in logical pixels.
        #[qinvokable]
        fn drag_pane_to(self: Pin<&mut Shell>, x: f64);

        /// Left or Right on the resize handle: a negative or positive number of steps.
        #[qinvokable]
        fn step_pane(self: Pin<&mut Shell>, steps: i32);

        /// Home on the resize handle.
        #[qinvokable]
        fn pane_to_minimum(self: Pin<&mut Shell>);

        /// End on the resize handle.
        #[qinvokable]
        fn pane_to_maximum(self: Pin<&mut Shell>);

        /// The window's width, whenever it changes.
        #[qinvokable]
        fn report_window_width(self: Pin<&mut Shell>, width: f64);

        /// The window's state, whenever the window system changes it.
        #[qinvokable]
        fn report_window_state(self: Pin<&mut Shell>, maximized: bool, full_screen: bool);

        /// The maximise button, or a double click on the title bar.
        #[qinvokable]
        fn toggle_maximized(self: Pin<&mut Shell>);

        /// Asked when the window is about to close; false keeps it open. True starts quitting:
        /// later starts wait from then on.
        #[qinvokable]
        fn may_close(self: &Shell) -> bool;
    }

    impl cxx_qt::Initialize for Shell {}
    impl cxx_qt::Threading for Shell {}
}

/// What the `Shell` starts with, known before the QML engine creates it.
#[derive(Clone, Copy, Debug)]
pub struct StartupLook {
    /// The desktop's look at start (or the default when it could not be asked).
    pub desktop: Appearance,
    /// The theme `--color-scheme` forced, if any.
    pub forced: Option<Theme>,
}

/// Set once before the QML engine starts; read when it creates the `Shell`.
static STARTUP_LOOK: OnceLock<StartupLook> = OnceLock::new();

/// The `Shell` the QML engine created last, for events from the core's threads. The program
/// has one; the QML tests create one per test file, and the latest is the live one.
static SHELL_THREAD: Mutex<Option<CxxQtThread<qobject::Shell>>> = Mutex::new(None);

/// What closing the window starts in the core (telling later starts to wait).
static QUIT_HOOK: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// What the interface asks of the desktop.
struct DesktopParts {
    services: Services,
    dialogs: FileDialogs,
    notifications: Notifications,
}

static DESKTOP: OnceLock<DesktopParts> = OnceLock::new();

/// Gives the interface the desktop's services. Only the first call counts.
pub fn set_desktop(following: &Following) {
    let _ = DESKTOP.set(DesktopParts {
        services: following.services(),
        dialogs: following.dialogs(),
        notifications: following.notifications(),
    });
}

/// The links opened in a browser; `None` before the window is there.
#[must_use]
pub fn services() -> Option<Services> {
    DESKTOP.get().map(|desktop| desktop.services.clone())
}

/// The desktop's file dialogs; `None` before the window is there.
#[must_use]
pub fn dialogs() -> Option<FileDialogs> {
    DESKTOP.get().map(|desktop| desktop.dialogs.clone())
}

/// The desktop's notifications; `None` before the window is there.
#[must_use]
pub fn notifications() -> Option<Notifications> {
    DESKTOP.get().map(|desktop| desktop.notifications.clone())
}

/// The main window, for a file dialog to belong to. On the Qt thread, for each dialog anew.
#[must_use]
pub fn parent_window() -> Option<ParentWindow> {
    parent_from(&qtglue::ffi::main_window_id())
}

/// The window named as `main_window_id` says.
fn parent_from(id: &str) -> Option<ParentWindow> {
    if id == "macos:main" {
        return Some(ParentWindow::macos_main());
    }
    match id.strip_prefix("windows:") {
        Some(number) => ParentWindow::windows(number.parse().ok()?).ok(),
        None => ParentWindow::parse(id).ok(),
    }
}

/// The window, for what comes from the desktop: each call is queued to the Qt thread.
pub struct ShellWindow(CxxQtThread<qobject::Shell>);

impl ShellWindow {
    /// Through this handle.
    #[must_use]
    pub fn new(shell: CxxQtThread<qobject::Shell>) -> Self {
        Self(shell)
    }

    fn queue(&self, call: impl FnOnce(Pin<&mut qobject::Shell>) + Send + 'static) -> bool {
        self.0.queue(call).is_ok()
    }
}

impl desktop::Window for ShellWindow {
    fn look_changed(&self, look: Appearance) -> bool {
        self.queue(move |shell| shell.set_desktop_look(look))
    }

    fn requested(&self, request: ActivationRequest) -> bool {
        self.queue(move |shell| shell.handle_request(&request))
    }

    fn notification_clicked(&self, click: NotificationClick) -> bool {
        self.queue(move |shell| shell.handle_click(&click))
    }

    fn session_locked(&self) -> bool {
        self.queue(|shell| shell.session_locked())
    }

    fn session_lock_heard(&self, heard: LockHeard) -> bool {
        self.queue(move |shell| shell.set_session_lock_heard(heard))
    }

    fn sleep_heard(&self, heard: LockHeard) -> bool {
        self.queue(move |shell| shell.set_sleep_heard(heard))
    }

    fn dialog_open(&self, open: bool) -> bool {
        self.queue(move |mut shell| {
            if shell.as_ref().rust().dialog_open != open {
                shell.as_mut().rust_mut().dialog_open = open;
                shell.dialog_open_changed();
            }
        })
    }

    fn notification_problem(&self, problem: Option<String>) -> bool {
        self.queue(move |mut shell| {
            let problem = QString::from(problem.as_deref().unwrap_or_default());
            if shell.as_ref().rust().notification_problem != problem {
                shell.as_mut().rust_mut().notification_problem = problem;
                shell.notification_problem_changed();
            }
        })
    }
}

/// Records the look the `Shell` starts with. Only the first call counts: there is one start
/// per process.
pub fn set_startup_look(look: StartupLook) {
    let _ = STARTUP_LOOK.set(look);
}

/// The handle through which the core's threads reach the `Shell`, once QML has created it.
#[must_use]
pub fn shell_thread() -> Option<CxxQtThread<qobject::Shell>> {
    SHELL_THREAD
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Sets what an accepted close starts in the core. Only the first call counts.
pub fn set_quit_hook(hook: Box<dyn Fn() + Send + Sync>) {
    let _ = QUIT_HOOK.set(hook);
}

impl cxx_qt::Initialize for qobject::Shell {
    fn initialize(self: Pin<&mut Self>) {
        *SHELL_THREAD.lock().unwrap_or_else(PoisonError::into_inner) = Some(self.qt_thread());
    }
}

/// The Rust side of `Shell`: the state, and the values its properties last showed.
pub struct ShellRust {
    state: ShellState,
    dark: bool,
    framed: bool,
    resizable: bool,
    restorable: bool,
    maximize_label: QString,
    pane_visible: bool,
    pane_width: i32,
    pane_width_text: QString,
    sessions_label: QString,
    title: QString,
    pane_step: i32,
    minimum_width: i32,
    minimum_height: i32,
    high_contrast: bool,
    dialog_open: bool,
    notification_problem: QString,
    session_lock_problem: QString,
    sleep_problem: QString,
    system: QString,
    system_frame: bool,
    buttons_at_left: bool,
    menu_bar: bool,
    shortcut_prefix: QString,
    shortcut_text: QString,
}

impl Default for ShellRust {
    fn default() -> Self {
        let look = STARTUP_LOOK.get().copied().unwrap_or(StartupLook {
            desktop: Appearance::FALLBACK,
            forced: None,
        });
        let state = ShellState::new(look.desktop.theme(), look.forced);
        let here = system::HERE;
        Self {
            dark: state.dark(),
            framed: state.framed(),
            resizable: state.resizable(),
            restorable: state.maximize_toggle() == WindowCommand::Restore,
            maximize_label: QString::from(state.maximize_label()),
            pane_visible: state.pane_visible(),
            pane_width: to_i32(state.pane_width()),
            pane_width_text: QString::from(state.pane_width_text().as_str()),
            sessions_label: QString::from(state.sessions_label().as_str()),
            title: QString::from(crate::DISPLAY_NAME),
            pane_step: to_i32(PANE_STEP),
            minimum_width: to_i32(WINDOW_MIN_WIDTH),
            minimum_height: to_i32(WINDOW_MIN_HEIGHT),
            high_contrast: look.desktop.contrast == Contrast::High,
            dialog_open: false,
            notification_problem: QString::default(),
            session_lock_problem: QString::default(),
            sleep_problem: QString::default(),
            system: QString::from(here.name),
            system_frame: here.system_frame,
            buttons_at_left: here.buttons_at_left,
            menu_bar: here.menu_bar,
            shortcut_prefix: QString::from(here.shortcut_prefix),
            shortcut_text: QString::from(here.shortcut_text),
            state,
        }
    }
}

/// What ends the launcher's startup notification, if it began one.
fn startup_remove(data: &PlatformData) -> String {
    data.startup_id
        .as_deref()
        .map(desktop::startup_remove_message)
        .unwrap_or_default()
}

/// Brings the window to the front with the launcher's data.
fn raise(data: &PlatformData) {
    let missed = qtglue::ffi::activate_main_window(
        data.activation_token.as_deref().unwrap_or_default(),
        data.startup_id.as_deref().unwrap_or_default(),
        &startup_remove(data),
    );
    if !missed.is_empty() {
        tracing::info!("the window was raised without the launcher's token: {missed}");
    }
}

/// Pixel sizes are small; one past `i32::MAX` cannot happen, and would show as the maximum.
fn to_i32(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

impl qobject::Shell {
    /// Copies the state into the properties, telling QML about each one that changed.
    fn sync(mut self: Pin<&mut Self>) {
        let state = self.as_ref().rust().state.clone();
        let dark = state.dark();
        let framed = state.framed();
        let resizable = state.resizable();
        let restorable = state.maximize_toggle() == WindowCommand::Restore;
        let maximize_label = QString::from(state.maximize_label());
        let pane_visible = state.pane_visible();
        let pane_width = to_i32(state.pane_width());
        let pane_width_text = QString::from(state.pane_width_text().as_str());
        let sessions_label = QString::from(state.sessions_label().as_str());

        macro_rules! update {
            ($field:ident, $value:expr, $notify:ident) => {
                if self.as_ref().rust().$field != $value {
                    self.as_mut().rust_mut().$field = $value;
                    self.as_mut().$notify();
                }
            };
        }
        update!(dark, dark, dark_changed);
        update!(framed, framed, framed_changed);
        update!(resizable, resizable, resizable_changed);
        update!(restorable, restorable, restorable_changed);
        update!(maximize_label, maximize_label, maximize_label_changed);
        update!(pane_visible, pane_visible, pane_visible_changed);
        update!(pane_width, pane_width, pane_width_changed);
        update!(pane_width_text, pane_width_text, pane_width_text_changed);
        update!(sessions_label, sessions_label, sessions_label_changed);
    }

    /// Runs `change` on the state, then updates the properties.
    fn change(mut self: Pin<&mut Self>, change: impl FnOnce(&mut ShellState)) {
        change(&mut self.as_mut().rust_mut().state);
        self.sync();
    }

    /// The desktop's light or dark preference changed.
    pub fn set_desktop_theme(self: Pin<&mut Self>, theme: Theme) {
        self.change(|state| {
            state.set_desktop_theme(theme);
        });
    }

    /// The desktop's look changed: light or dark, or its contrast.
    pub fn set_desktop_look(mut self: Pin<&mut Self>, look: Appearance) {
        let high = look.contrast == Contrast::High;
        if self.as_ref().rust().high_contrast != high {
            self.as_mut().rust_mut().high_contrast = high;
            self.as_mut().high_contrast_changed();
        }
        self.set_desktop_theme(look.theme());
    }

    /// How well the lock of the screen is heard; what is missing of it the settings say.
    pub fn set_session_lock_heard(mut self: Pin<&mut Self>, heard: LockHeard) {
        let problem = QString::from(desktop::lock_words(heard));
        if self.as_ref().rust().session_lock_problem != problem {
            self.as_mut().rust_mut().session_lock_problem = problem;
            self.session_lock_problem_changed();
        }
    }

    /// The same of the computer going to sleep.
    pub fn set_sleep_heard(mut self: Pin<&mut Self>, heard: LockHeard) {
        let problem = QString::from(desktop::sleep_words(heard));
        if self.as_ref().rust().sleep_problem != problem {
            self.as_mut().rust_mut().sleep_problem = problem;
            self.sleep_problem_changed();
        }
    }

    /// The user clicked a notification of ours: the window comes to the front and shows what it was
    /// about, if that is still known.
    pub fn handle_click(mut self: Pin<&mut Self>, click: &NotificationClick) {
        raise(&click.platform_data);
        let target = notifications().and_then(|notifications| notifications.target(&click.key));
        if let Some(target) = target {
            self.as_mut()
                .notification_clicked(QString::from(target.as_str()));
        }
    }

    fn give_up_dialog(&self) {
        if let Some(dialogs) = dialogs() {
            dialogs.give_up();
        }
    }

    /// A later start, or the desktop, asked the running Asya Connect for something.
    pub fn handle_request(self: Pin<&mut Self>, request: &ActivationRequest) {
        let response = desktop::respond(&request.request);
        if response.raise {
            raise(&request.platform_data);
        } else {
            qtglue::ffi::end_startup_notification(&startup_remove(&request.platform_data));
        }
        if !response.links.is_empty() {
            let links = response
                .links
                .iter()
                .map(|link| QString::from(link.to_string().as_str()))
                .collect::<QStringList>();
            self.links_opened(links);
        }
    }

    fn toggle_pane(self: Pin<&mut Self>) {
        self.change(ShellState::toggle_pane);
    }

    fn drag_pane_to(self: Pin<&mut Self>, x: f64) {
        self.change(|state| state.drag_pane_to(x));
    }

    fn step_pane(self: Pin<&mut Self>, steps: i32) {
        self.change(|state| state.step_pane(steps));
    }

    fn pane_to_minimum(self: Pin<&mut Self>) {
        self.change(ShellState::pane_to_minimum);
    }

    fn pane_to_maximum(self: Pin<&mut Self>) {
        self.change(ShellState::pane_to_maximum);
    }

    fn report_window_width(self: Pin<&mut Self>, width: f64) {
        self.change(|state| state.set_window_width(width));
    }

    fn report_window_state(self: Pin<&mut Self>, maximized: bool, full_screen: bool) {
        self.change(|state| state.set_window_state(maximized, full_screen));
    }

    fn toggle_maximized(self: Pin<&mut Self>) {
        match self.as_ref().rust().state.maximize_toggle() {
            WindowCommand::Maximize => self.maximize_window(),
            WindowCommand::Restore => self.restore_window(),
        }
    }

    fn may_close(&self) -> bool {
        let allowed = self.rust().state.may_close();
        if allowed && let Some(quit) = QUIT_HOOK.get() {
            quit();
        }
        allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_is_known_by_its_systems_own_name() {
        assert_eq!(parent_from("macos:main"), Some(ParentWindow::macos_main()));
        assert_eq!(
            parent_from("windows:4660"),
            ParentWindow::windows(4660).ok()
        );
        assert_eq!(
            parent_from("x11:1e00007"),
            Some(ParentWindow::x11(0x1e0_0007))
        );
        assert_eq!(
            parent_from("wayland:abc-1"),
            ParentWindow::wayland("abc-1").ok()
        );
        for none in ["", "windows:", "windows:0", "windows:x", "x11:", "other:1"] {
            assert_eq!(parent_from(none), None, "{none:?}");
        }
    }
}
