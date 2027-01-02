//! Asya Connect, the executable: the window (Qt Quick through cxx-qt) and its bridge to the core.
//!
//! The interface only draws and reports input. What it shows is decided in [`view`]; the
//! QObjects in [`bridge`] copy that into properties and turn input into calls on it;
//! [`desktop`] connects the running program to the desktop (single instance, light or dark). What
//! Linux, Windows and macOS do each in their own way is in files of their own: `process`, `desktop`,
//! [`system`], `console` and `raw` here, and `cpp/platform_*.cpp`.

pub mod bridge;
pub mod cli;
mod console;
pub mod desktop;
pub mod library;
pub mod password;
pub mod process;
mod raw;
pub mod settings;
pub mod sources;
pub mod system;
pub mod vault;
pub mod view;

use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use cxx_qt_lib::{QGuiApplication, QQmlApplicationEngine};

use crate::bridge::qtglue;
use crate::settings::Preferences;
use crate::vault::Keeper;
use asya_connect_platform::PlatformContext;
use asya_connect_platform::instance::{ActivationRequest, PlatformData, Request};

pub use asya_connect_platform::APP_ID;

/// The name people and screen readers see, and the window's title.
pub const DISPLAY_NAME: &str = "Asya Connect";

/// The sources' tasks: they begin once the settings say which there are, and end with the program.
#[derive(Default)]
enum Reading {
    #[default]
    NotYet,
    Running(library::Library),
    /// Nothing begins any more.
    Ended,
}

type Library = Arc<Mutex<Reading>>;

/// How long, at exit, giving the single-instance name up and the core's tasks may take.
const SHUTDOWN_GRACE: Duration = Duration::from_millis(500);

/// How long, at exit, the sources' tasks may take to finish deleted items and to bring back
/// those whose Undo was asked for (`library::Library::shutdown`). Longer than the rest: a
/// source on a network share answers at its server's pace, and an Undo must not be lost to a
/// short timer. A local folder takes milliseconds. Shorter than the 5 seconds after which Windows takes
/// a program for hung (`HungAppTimeout`) and ends it, when the user signs out and this runs inside the
/// answer to its message. What is not done by then is kept on this computer and done at the next start,
/// so there is no reason to hold the signing out up (`ShutdownBlockReasonCreate`).
///
/// The vault closes beside them, not after them ([`VAULT_GRACE`]): they wait for different files, so
/// neither takes the other's time, and both are over within these 4 seconds.
const LIBRARY_GRACE: Duration = Duration::from_secs(4);

/// How long, at exit, the vault may take to save what was not saved, in the same 4 seconds: 3.5 for a
/// change that is being written and the last save, and the rest to write down that nobody saw how it ended
/// ([`Keeper::close`]). `OwnVault::close` alone would take 4, and leave no time for that.
const VAULT_GRACE: Duration = Duration::from_millis(3900);

/// How long after Asya Connect was asked for a running one is waited for with a link, on a system that
/// hands links over only once the program runs ([`desktop::LINKS_COME_LATER`]).
const LINK_PATIENCE: Duration = Duration::from_secs(1);

/// Runs the program with the process's command line; returns its exit status.
pub fn run() -> ExitCode {
    // Before anything else, with one thread: nothing may attach to the process or dump it
    // from here on (ARCHITECTURE section 2.1).
    let unprotected = match process::harden() {
        Ok(missing) => missing,
        Err(error) => {
            console::fail(&error.to_string());
            return ExitCode::FAILURE;
        }
    };

    let options = match cli::parse(std::env::args_os().skip(1)) {
        Ok(cli::Command::Run(options)) => options,
        Ok(cli::Command::CheckIsolation) => return check_isolation(unprotected),
        Ok(cli::Command::Help) => return console::answer(cli::USAGE),
        Ok(cli::Command::Version) => {
            return console::answer(concat!("Asya Connect ", env!("CARGO_PKG_VERSION"), "\n"));
        }
        Err(error) => {
            console::fail(&format!("{error}\n\n{}", cli::USAGE));
            return ExitCode::from(2);
        }
    };

    // Still with one thread: it changes the environment Qt reads when the application object
    // is created, and takes the launcher's tokens out of it, so they are read here first.
    // Nothing writes the environment after this.
    let mut request = ActivationRequest::activate_from_environment();
    if !options.links.is_empty() {
        request.request = Request::Open(options.links);
    }
    qtglue::ffi::prepare_platform();

    start_log(unprotected);
    // Every watched source may hold files open, and every session does.
    if let Err(error) = asya_connect_core::raise_open_files_limit() {
        tracing::warn!("Asya Connect could not raise its open files limit: {error}");
    }
    if let Err(error) = desktop::identify() {
        tracing::warn!("the taskbar and notifications may not know Asya Connect: {error}");
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        // Linux keeps the first 15 bytes of a thread's name (TASK_COMM_LEN).
        .thread_name("connect-core")
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            console::fail(&format!("Asya Connect cannot start its core: {error}"));
            return ExitCode::FAILURE;
        }
    };

    // From here on SIGTERM and SIGINT (on Windows: the console) close Asya Connect the way its Close
    // button does.
    let termination = match desktop::Termination::install(runtime.handle()) {
        Ok(termination) => Some(termination),
        Err(error) => {
            tracing::warn!("Asya Connect cannot close cleanly when it is told to end: {error}");
            None
        }
    };

    // Before any window: a later start hands its request to the running Asya Connect and ends here.
    // A signal while this runs ends the start where it is.
    let start_options = desktop::StartOptions::default();
    let mut app = None;
    let desktop = loop {
        let started = runtime.block_on(async {
            match &termination {
                Some(termination) => {
                    desktop::start_unless(&request, &start_options, termination.wait()).await
                }
                None => desktop::start(&request, &start_options).await.map(Some),
            }
        });
        match started {
            Ok(None) => return ExitCode::SUCCESS,
            Ok(Some(desktop::Start::Forwarded)) => {
                // The window is in front by now. A link that this start is for may still be coming, and
                // is handed over in a second round.
                if !desktop::LINKS_COME_LATER || request.request != Request::Activate {
                    return ExitCode::SUCCESS;
                }
                app = Some(new_application());
                let links = bridge::native::wait_for_links(LINK_PATIENCE);
                if links.is_empty() {
                    return ExitCode::SUCCESS;
                }
                request = ActivationRequest {
                    request: Request::Open(links),
                    platform_data: PlatformData::default(),
                };
            }
            Ok(Some(desktop::Start::Run(desktop))) => break desktop,
            Err(error) => {
                console::fail(&error.to_string());
                return ExitCode::FAILURE;
            }
        }
    };

    let (code, following, untold) = if termination
        .as_ref()
        .is_some_and(desktop::Termination::requested)
    {
        // Asked to quit before there was a window: there is nothing to show.
        let following = desktop.follow(
            runtime.handle(),
            Arc::new(desktop::NoWindow),
            || None,
            // No vault was made, so there is none to lock.
            Arc::new(|| {}),
        );
        (ExitCode::SUCCESS, Some(following), None)
    } else {
        run_window(
            app.unwrap_or_else(new_application),
            desktop,
            &request,
            options.color_scheme,
            &runtime,
            termination.as_ref(),
        )
    };
    // The last thing: until then a later start waits. What it reads, this one has written.
    if let Some(following) = following
        && runtime
            .block_on(async { tokio::time::timeout(SHUTDOWN_GRACE, following.stop()).await })
            .is_err()
    {
        tracing::warn!("Asya Connect did not give its name up in time; it goes with the process");
    }
    // Nothing is left to tell it at the next start, so it is said now. On Windows that is a box, which
    // stays until it is closed: only now, when a later start waits for nothing any more.
    if let Some(lost) = untold {
        console::fail(&lost);
    }
    runtime.shutdown_timeout(SHUTDOWN_GRACE);
    code
}

/// Starts the log, and says in it what of the process's own protection is missing.
fn start_log(unprotected: impl IntoIterator<Item = impl std::fmt::Display>) {
    // The only subscriber of the process; if one were set already, that one keeps logging.
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
    for missing in unprotected {
        tracing::warn!("{missing}");
    }
}

/// `--check-isolation`: what it found goes to the standard output, and the log beside it to the error
/// stream. No Qt, no window, source, vault or name on the bus.
fn check_isolation(unprotected: impl IntoIterator<Item = impl std::fmt::Display>) -> ExitCode {
    start_log(unprotected);
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            console::fail(&format!("Asya Connect cannot start its core: {error}"));
            return ExitCode::from(view::isolation::EXIT_NONE);
        }
    };
    let checked = runtime.block_on(asya_connect_core::check_isolation());
    runtime.shutdown_timeout(SHUTDOWN_GRACE);
    match checked {
        Ok(isolation) => console::answer_with(
            &view::isolation::report(&isolation),
            view::isolation::exit_status(isolation.level()),
        ),
        Err(error) => {
            console::fail(&view::isolation::failure(&error));
            ExitCode::from(view::isolation::EXIT_NONE)
        }
    }
}

/// Makes Qt's application object: once, on the main thread.
///
/// Qt is told the program's name and nothing else of the command line, which may hold a hostile link. It
/// takes its own options from there (`-platformpluginpath` loads code), also behind `--`
/// (`QGuiApplicationPrivate::createPlatformIntegration`). `cli` refuses what is no link of ours before;
/// this holds also if it ever let one through.
pub(crate) fn new_application() -> cxx::UniquePtr<QGuiApplication> {
    let program = std::env::args_os().next().unwrap_or_default();
    let app = qtglue::ffi::make_application(program.to_string_lossy().as_bytes());
    qtglue::ffi::set_identity(APP_ID, DISPLAY_NAME);
    qtglue::ffi::watch_application();
    app
}

/// Makes the user's own vault, locked, and gives it to the interface. It hears what the user does in our
/// windows from now on, and follows the settings.
fn start_vault(
    context: Option<PlatformContext>,
    folders: Option<asya_connect_fs::Folders>,
    preferences: &Preferences,
    runtime: &tokio::runtime::Handle,
) -> Keeper {
    // Without a folder there are no settings, and nothing to say of them.
    let troubles = folders
        .as_ref()
        .map(settings::file)
        .map(settings::Troubles::new);
    let vault_file = folders
        .as_ref()
        .map(|folders| folders.data.join(vault::VAULT_FILE));
    let keeper = Keeper::start(
        vault::Options {
            context,
            folder: folders.map(|folders| folders.data),
            // The settings are read in the background. Until then the careful default holds, and the vault
            // is locked anyway.
            policy: settings::lock_policy(None),
            on_loss: Box::new(|loss| {
                tell(view::message::Message::vault_loss(loss.words()));
            }),
        },
        runtime,
    );
    bridge::vault::set_keeper(keeper.clone());
    bridge::security::start(
        preferences.clone(),
        vault_file,
        // The local state is not opened by the program yet: until it is, nothing offers to allow weaker
        // isolation, and no session starts without every wall.
        None,
        runtime,
    );
    bridge::native::on_use({
        let keeper = keeper.clone();
        Arc::new(move || keeper.used())
    });
    bridge::native::on_activated({
        let preferences = preferences.clone();
        Arc::new(move || preferences.look_again())
    });
    runtime.spawn(follow_settings(
        preferences.clone(),
        keeper.clone(),
        troubles,
        |words| tell(view::message::Message::plain(words, true)),
    ));
    keeper
}

/// Shows `message` at the bottom of the window.
fn tell(message: view::message::Message) {
    let shown = bridge::tree::tree_thread()
        .is_some_and(|tree| tree.queue(move |tree| tree.show_message(message)).is_ok());
    if !shown {
        tracing::warn!("there is no window to show a message in");
    }
}

/// Gives the settings on, each time they are different, and hands what is wrong with them to `tell`.
async fn follow_settings(
    preferences: Preferences,
    keeper: Keeper,
    mut troubles: Option<settings::Troubles>,
    tell: impl Fn(String),
) {
    let mut changes = preferences.changes();
    loop {
        let loaded = changes.borrow_and_update().clone();
        keeper.set_policy(settings::lock_policy(loaded.as_ref()));
        if let (Some(troubles), Some(loaded)) = (&mut troubles, &loaded)
            && let Some(words) = troubles.news(loaded)
        {
            tell(words);
        }
        if changes.changed().await.is_err() {
            return;
        }
    }
}

/// Opens the window and runs Qt's event loop until it closes. What is returned last still has to be said.
fn run_window(
    mut app: cxx::UniquePtr<QGuiApplication>,
    desktop: desktop::Desktop,
    request: &ActivationRequest,
    color_scheme: Option<view::appearance::Theme>,
    runtime: &tokio::runtime::Runtime,
    termination: Option<&desktop::Termination>,
) -> (ExitCode, Option<desktop::Following>, Option<String>) {
    // Where the desktop's look comes through Qt, it is known now: before the window is made, so that
    // its first frame is right.
    if let Some(feed) = desktop.look_feed() {
        bridge::native::follow_look(feed);
    }
    bridge::shell::set_startup_look(bridge::shell::StartupLook {
        desktop: desktop.look(),
        forced: color_scheme,
    });
    if !qtglue::ffi::qt_private_api_matches() {
        // The dynamic linker refuses another minor version's private symbols, so this is a
        // second line only: the activation code checks it again and then leaves the token out.
        tracing::warn!(
            "this Qt is not the version Asya Connect was built for; windows come up without the \
             launcher's activation token"
        );
    }

    let failed = qtglue::ffi::load_fonts();
    if !failed.is_empty() {
        // The bundled fonts are compiled in; if they do not load, the build is broken, and
        // drawing with whatever the system has would hide that.
        console::fail(&format!("the bundled fonts did not load: {failed}"));
        return (ExitCode::FAILURE, None, None);
    }

    let mut engine = QQmlApplicationEngine::new();
    let loaded = engine.as_mut().is_some_and(qtglue::ffi::load_main_window);
    let Some(shell) = bridge::shell::shell_thread().filter(|_| loaded) else {
        console::fail("the window did not load (Qt's messages say why)");
        return (ExitCode::FAILURE, None, None);
    };

    let folders = asya_connect_fs::Folders::of_user();
    let preferences = Preferences::start(folders.clone(), settings::LOOK_EVERY, runtime.handle());
    // Before the desktop is followed, so that the first lock of the screen finds it.
    let keeper = start_vault(
        desktop.context(),
        folders.clone(),
        &preferences,
        runtime.handle(),
    );
    // The sources are read as soon as the settings say which; the tree shows their sections while they are.
    let library = Library::default();
    runtime.spawn(start_library(
        folders,
        preferences,
        Arc::clone(&library),
        runtime.handle().clone(),
    ));

    // The first size comes from the screen the window will open on; then it is shown, with
    // the launcher's startup ID set first on X11.
    let (width, height) = view::shell::initial_window_size(
        qtglue::ffi::main_window_available_width(),
        qtglue::ffi::main_window_available_height(),
    );
    qtglue::ffi::show_main_window(
        to_i32(width),
        to_i32(height),
        request
            .platform_data
            .startup_id
            .as_deref()
            .unwrap_or_default(),
    );
    tracing::info!(width, height, "the window is open");
    // This start's own request, with the launcher's token: the window comes to the front and
    // the launcher stops showing "starting". Queued, so it runs on the event loop once the
    // window's surface exists.
    let own = request.clone();
    if shell
        .queue(move |shell| shell.handle_request(&own))
        .is_err()
    {
        tracing::warn!("the window went away before it was shown");
    }

    let window = Arc::new(bridge::shell::ShellWindow::new(shell.clone()));
    let mut following = desktop.follow(
        runtime.handle(),
        window,
        bridge::shell::parent_window,
        Arc::new({
            let keeper = keeper.clone();
            move || keeper.session_locked()
        }),
    );
    bridge::shell::set_desktop(&following);
    if let Some(feed) = following.take_window_feed() {
        bridge::native::follow_window(feed);
    }
    bridge::native::on_link({
        let shell = shell.clone();
        Box::new(move |link, handled| {
            let request = ActivationRequest {
                request: Request::Open(vec![link]),
                platform_data: PlatformData::default(),
            };
            desktop::log_request(&request.request);
            let _ = shell.queue(move |shell| {
                shell.handle_request(&request);
                drop(handled);
            });
        })
    });
    // From the moment the window closes (its button, the window manager, a signal) later starts wait.
    let quitter = following.quitter();
    bridge::shell::set_quit_hook(Box::new({
        let quitter = quitter.clone();
        move || {
            quitter.quit();
            tracing::info!("the window closes; a later start waits from now on");
        }
    }));
    if let Some(termination) = termination {
        termination.on_close(move || shell.queue(|_| qtglue::ffi::close_main_window()).is_ok());
    }
    // As the event loop ends, not after it: when the user signs out of Windows, Qt comes this far and
    // the process may then be ended before `exec` returns.
    let untold: Arc<Mutex<Option<String>>> = Arc::default();
    bridge::native::on_quitting({
        let library = Arc::clone(&library);
        let (keeper, untold) = (keeper.clone(), Arc::clone(&untold));
        let runtime = runtime.handle().clone();
        Box::new(move || {
            quitter.quit();
            let lost = end(&library, &keeper, &runtime);
            *untold.lock().unwrap_or_else(PoisonError::into_inner) = lost;
        })
    });

    let code = app.as_mut().map_or(1, QGuiApplication::exec);
    // The window goes before the application object it belongs to.
    drop(engine);
    drop(app);
    // Done already, unless the event loop never began.
    let lost = end(&library, &keeper, runtime.handle());
    let untold = untold.lock().unwrap_or_else(PoisonError::into_inner).take();
    (
        ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Some(following),
        lost.or(untold),
    )
}

/// Ends what writes the user's files, once: the sources' tasks and the vault, beside each other. Returns what
/// has to be said at once, as it could not be kept for the next start.
fn end(library: &Library, keeper: &Keeper, runtime: &tokio::runtime::Handle) -> Option<String> {
    runtime.block_on(async {
        let ((), lost) = tokio::join!(end_library(library), keeper.close(VAULT_GRACE));
        lost.map(|loss| loss.words())
    })
}

/// Ends the sources' tasks, once: deleted items whose Undo was still offered are removed for good;
/// those whose Undo was asked for are brought back, or kept to be brought back at the next start.
async fn end_library(library: &Library) {
    let reading = std::mem::replace(
        &mut *library.lock().unwrap_or_else(PoisonError::into_inner),
        Reading::Ended,
    );
    let Reading::Running(library) = reading else {
        return;
    };
    if library.shutdown(LIBRARY_GRACE).await {
        tracing::info!("the sources are closed");
    } else {
        tracing::warn!("a source did not finish in time; its deleted items are swept later");
    }
}

/// Reads the sources of the settings, once these can be used, and hands the tree its requests channel. Then
/// follows the list for as long as the program runs. Where there is none to read, the tree says why.
async fn start_library(
    folders: Option<asya_connect_fs::Folders>,
    preferences: Preferences,
    library: Library,
    runtime: tokio::runtime::Handle,
) {
    let Some(tree) = bridge::tree::tree_thread() else {
        tracing::error!("the window has no connection tree");
        return;
    };
    let says = {
        let tree = tree.clone();
        move |why: &'static str| {
            let _ = tree.queue(move |tree| tree.set_no_source(why.to_owned()));
        }
    };
    let (Some(folders), Some(default)) = (folders, asya_connect_sources::default_location()) else {
        says(library::NO_DATA_FOLDER);
        return;
    };
    let file = settings::file(&folders);
    // From before the first look, so that no change after it is missed.
    let mut changes = preferences.changes();
    let listed = sources::of_settings(&preferences, &file, &default, &says).await;
    let Some(sources::Listed { sources, trouble }) = listed else {
        return;
    };
    if let Some(words) = trouble {
        tell(view::message::Message::plain(words, true));
    }
    let sink: library::Sink = {
        let tree = tree.clone();
        Arc::new(move |event| tree.queue(move |tree| tree.handle_event(event)).is_ok())
    };
    // Undos that could not be done at the last closing, kept in Asya Connect's private data folder.
    let kept = library::Kept::new(folders.data);
    {
        // Held until they run, so that an end that comes now ends them too.
        let mut reading = library.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*reading, Reading::Ended) {
            return;
        }
        let running = library::Library::start(&runtime, Vec::new(), Some(kept), sink);
        let client = running.client();
        *reading = Reading::Running(running);
        // Nothing the tree sends before this needs the tasks: there are none.
        let _ = tree.queue(move |tree| tree.attach(client));
    }
    let mut now = Some(sources::Now {
        sources,
        whole: true,
    });
    loop {
        if let Some(now) = now.take() {
            let why = sources::why_none(changes.borrow().as_ref());
            let show = |sections: Vec<library::Section>| {
                if sections.is_empty() {
                    says(why);
                } else {
                    let _ = tree.queue(move |tree| tree.list_sources(sections));
                }
            };
            if !list_sources(&library, now, show) {
                return;
            }
        }
        if changes.changed().await.is_err() {
            return;
        }
        now = sources_now(&preferences, &mut changes, &file, &default).await;
    }
}

/// Gives the sources' tasks another list; `false` once they ended.
fn list_sources(
    library: &Library,
    now: sources::Now,
    show: impl FnOnce(Vec<library::Section>),
) -> bool {
    let mut reading = library.lock().unwrap_or_else(PoisonError::into_inner);
    let Reading::Running(library) = &mut *reading else {
        return false;
    };
    library.set_sources(now.sources, now.whole, show);
    true
}

/// What the settings say of the sources after a change; `None` when they say nothing.
async fn sources_now(
    preferences: &Preferences,
    changes: &mut tokio::sync::watch::Receiver<Option<asya_connect_settings::Loaded>>,
    file: &std::path::Path,
    default: &std::path::Path,
) -> Option<sources::Now> {
    let usable = changes
        .borrow_and_update()
        .as_ref()
        .is_some_and(|loaded| loaded.unusable.is_none());
    let store = preferences.store().filter(|_| usable)?;
    let (file, default) = (file.to_owned(), default.to_owned());
    // The store's own, not what was told: that may be from before this program entered the first source.
    let now =
        tokio::task::spawn_blocking(move || sources::now(&store.current(), &file, &default)).await;
    now.unwrap_or_else(|error| {
        if error.is_panic() {
            tracing::error!("the sources could not be listed");
        }
        None
    })
}

/// Window sizes are small; one past `i32::MAX` cannot happen, and would show as the maximum.
fn to_i32(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

#[cfg(test)]
mod tests {
    use asya_connect_core::LockPolicy;

    use super::*;

    const PROMPTLY: Duration = Duration::from_secs(20);

    /// What the user sets reaches the vault, and what is wrong is told, from the first read on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_vault_follows_the_settings() {
        let home = tempfile::tempdir().unwrap();
        let folders = asya_connect_fs::Folders::below(home.path());
        std::fs::create_dir_all(&folders.settings).unwrap();
        let file = settings::file(&folders);
        std::fs::write(&file, "[security]\nlock_after = 5\n").unwrap();
        let runtime = tokio::runtime::Handle::current();
        let hour = Duration::from_secs(3600);
        let preferences = Preferences::start(Some(folders), hour, &runtime);
        // No vault is needed to see what it is told.
        let keeper = Keeper::start(
            vault::Options {
                context: None,
                folder: None,
                policy: LockPolicy::default(),
                on_loss: Box::new(|_| {}),
            },
            &runtime,
        );
        let (sender, mut told) = tokio::sync::mpsc::unbounded_channel();
        let (heard, mut news) = tokio::sync::mpsc::unbounded_channel();
        keeper.listen(Box::new(move |new| heard.send(new).is_ok()));
        let following = runtime.spawn(follow_settings(
            preferences.clone(),
            keeper.clone(),
            Some(settings::Troubles::new(file.clone())),
            move |words| sender.send(words).unwrap(),
        ));
        let mut locks_after = async |minutes: u64| {
            let wanted = Some(Duration::from_secs(minutes * 60));
            let found = async {
                while keeper.view().lock_after != wanted {
                    news.recv().await.unwrap();
                }
            };
            tokio::time::timeout(PROMPTLY, found).await.unwrap();
        };
        locks_after(5).await;
        assert!(told.try_recv().is_err());

        std::fs::write(&file, "[security]\nlock_after = \"made up\"\n").unwrap();
        preferences.look_again();
        let words = tokio::time::timeout(PROMPTLY, told.recv()).await.unwrap();
        assert!(words.unwrap().starts_with("1 setting can't be read"));
        locks_after(15).await;

        std::fs::write(&file, "[security]\nlock_after = 7\n").unwrap();
        preferences.look_again();
        locks_after(7).await;
        following.abort();
    }

    /// The user writes another source into the settings, and takes the first one out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_sources_follow_the_settings() {
        let home = tempfile::tempdir().unwrap();
        let folders = asya_connect_fs::Folders::below(home.path());
        std::fs::create_dir_all(&folders.settings).unwrap();
        let file = settings::file(&folders);
        let (default, team) = (home.path().join("connections"), home.path().join("team"));
        let entry = |last: u8, name: &str, folder: &std::path::Path| {
            format!(
                "[[source]]\nid = \"0193b2c4-0000-7000-8000-00000000000{last}\"\nname = \"{name}\"\n\
                 folder = '{}'\n",
                folder.display()
            )
        };
        let (mine, other) = (entry(1, "Mine", &default), entry(2, "Team", &team));
        std::fs::write(&file, &mine).unwrap();
        let runtime = tokio::runtime::Handle::current();
        let preferences = Preferences::start(Some(folders), Duration::from_secs(3600), &runtime);
        let mut changes = preferences.changes();
        // Whether it was before this or comes now.
        let read = changes.wait_for(Option::is_some);
        drop(tokio::time::timeout(PROMPTLY, read).await.unwrap().unwrap());
        let (sender, _events) = tokio::sync::mpsc::unbounded_channel();
        let sink: library::Sink = Arc::new(move |event| sender.send(event).is_ok());
        let library = Library::default();
        *library.lock().unwrap() =
            Reading::Running(library::Library::start(&runtime, Vec::new(), None, sink));

        // What the tree shows once the file says `text`; `None` when nothing changes.
        let mut after = async |text: &str| {
            if text != mine {
                std::fs::write(&file, text).unwrap();
                preferences.look_again();
                let changed = tokio::time::timeout(PROMPTLY, changes.changed()).await;
                changed.unwrap().unwrap();
            }
            let now = sources_now(&preferences, &mut changes, &file, &default).await?;
            let mut shown = Vec::new();
            assert!(list_sources(&library, now, |sections| {
                shown = sections.into_iter().map(|s| (s.source, s.name)).collect();
            }));
            Some(shown)
        };
        let of = |sources: &[(usize, &str)]| {
            let named = sources.iter().map(|(at, name)| (*at, (*name).to_owned()));
            Some(named.collect::<Vec<_>>())
        };
        assert_eq!(after(&mine).await, of(&[(0, "Mine")]));
        let both = format!("{mine}{other}");
        assert_eq!(after(&both).await, of(&[(0, "Mine"), (1, "Team")]));
        // Damaged: everything stays as it is.
        assert_eq!(after("[[source\n").await, None);
        assert_eq!(after(&other).await, of(&[(1, "Team")]));

        end_library(&library).await;
        let now = sources::Now {
            sources: Vec::new(),
            whole: true,
        };
        let mut begun = false;
        assert!(!list_sources(&library, now, |_| begun = true));
        assert!(!begun);
    }
}
