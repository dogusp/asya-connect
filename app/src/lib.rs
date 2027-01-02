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
pub mod process;
mod raw;
pub mod settings;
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

type Library = Arc<Mutex<Option<library::Library>>>;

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

/// How long, at exit, the vault may take to save what was not saved, in the same 4 seconds: up to 3 for a
/// change that is being written (`OwnVault::close`), and the rest to write down that something was lost.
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

    // The only subscriber of the process; if one were set already, that one keeps logging.
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();

    for missing in unprotected {
        tracing::warn!("{missing}");
    }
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

    let (code, following) = if termination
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
        (ExitCode::SUCCESS, Some(following))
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
    runtime.shutdown_timeout(SHUTDOWN_GRACE);
    code
}

/// Makes Qt's application object: once, on the main thread.
fn new_application() -> cxx::UniquePtr<QGuiApplication> {
    let app = QGuiApplication::new();
    qtglue::ffi::set_identity(APP_ID, DISPLAY_NAME);
    qtglue::ffi::watch_application();
    app
}

/// Makes the user's own vault, locked, and gives it to the interface. It hears what the user does in our
/// windows from now on, and follows the settings.
fn start_vault(context: Option<PlatformContext>, runtime: &tokio::runtime::Handle) -> Keeper {
    let folders = asya_connect_fs::Folders::of_user();
    let preferences = Preferences::start(folders.clone(), settings::LOOK_EVERY, runtime);
    // Without a folder there are no settings, and nothing to say of them.
    let troubles = folders
        .as_ref()
        .map(settings::file)
        .map(settings::Troubles::new);
    let keeper = Keeper::start(
        vault::Options {
            context,
            folder: folders.map(|folders| folders.data),
            // The settings are read in the background. Until then the careful default holds, and the vault
            // is locked anyway.
            policy: settings::lock_policy(None),
            on_loss: Box::new(|loss| {
                tell(view::message::Message::vault_loss(loss.text.clone()));
            }),
        },
        runtime,
    );
    bridge::vault::set_keeper(keeper.clone());
    bridge::native::on_use({
        let keeper = keeper.clone();
        Arc::new(move || keeper.used())
    });
    bridge::native::on_activated({
        let preferences = preferences.clone();
        Arc::new(move || preferences.look_again())
    });
    runtime.spawn(follow_settings(preferences, keeper.clone(), troubles));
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

/// Gives the settings on, each time they are different, and tells the user what is wrong with them.
async fn follow_settings(
    preferences: Preferences,
    keeper: Keeper,
    mut troubles: Option<settings::Troubles>,
) {
    let mut changes = preferences.changes();
    loop {
        let loaded = changes.borrow_and_update().clone();
        keeper.set_policy(settings::lock_policy(loaded.as_ref()));
        if let (Some(troubles), Some(loaded)) = (&mut troubles, &loaded)
            && let Some(words) = troubles.news(loaded)
        {
            tell(view::message::Message::plain(words, true));
        }
        if changes.changed().await.is_err() {
            return;
        }
    }
}

/// Opens the window and runs Qt's event loop until it closes.
fn run_window(
    mut app: cxx::UniquePtr<QGuiApplication>,
    desktop: desktop::Desktop,
    request: &ActivationRequest,
    color_scheme: Option<view::appearance::Theme>,
    runtime: &tokio::runtime::Runtime,
    termination: Option<&desktop::Termination>,
) -> (ExitCode, Option<desktop::Following>) {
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
        return (ExitCode::FAILURE, None);
    }

    let mut engine = QQmlApplicationEngine::new();
    let loaded = engine.as_mut().is_some_and(qtglue::ffi::load_main_window);
    let Some(shell) = bridge::shell::shell_thread().filter(|_| loaded) else {
        console::fail("the window did not load (Qt's messages say why)");
        return (ExitCode::FAILURE, None);
    };

    // Before the desktop is followed, so that the first lock of the screen finds it.
    let keeper = start_vault(desktop.context(), runtime.handle());
    // The sources are read from now on; the tree shows their sections while they are.
    let library: Library = Arc::new(Mutex::new(start_library(runtime.handle())));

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
    // Nothing is left to tell it at the next start, so it is said now.
    let untold = untold.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(lost) = lost.or(untold) {
        console::fail(&lost);
    }
    (
        ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Some(following),
    )
}

/// Ends what writes the user's files, once: the sources' tasks and the vault, beside each other. Returns what
/// has to be said at once, as it could not be kept for the next start.
fn end(library: &Library, keeper: &Keeper, runtime: &tokio::runtime::Handle) -> Option<String> {
    runtime.block_on(async {
        let ((), lost) = tokio::join!(end_library(library), keeper.close(VAULT_GRACE));
        lost.map(|loss| loss.text)
    })
}

/// Ends the sources' tasks, once: deleted items whose Undo was still offered are removed for good;
/// those whose Undo was asked for are brought back, or kept to be brought back at the next start.
async fn end_library(library: &Library) {
    let library = library
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    let Some(library) = library else {
        return;
    };
    if library.shutdown(LIBRARY_GRACE).await {
        tracing::info!("the sources are closed");
    } else {
        tracing::warn!("a source did not finish in time; its deleted items are swept later");
    }
}

/// Starts reading the sources (for now the default one) and hands the tree its requests
/// channel. `None` when there is no tree, or no folder for the default source (the tree then
/// says so).
fn start_library(runtime: &tokio::runtime::Handle) -> Option<library::Library> {
    let Some(tree) = bridge::tree::tree_thread() else {
        tracing::error!("the window has no connection tree");
        return None;
    };
    let Some(root) = asya_connect_sources::default_location() else {
        let _ = tree.queue(|tree| tree.set_no_source(library::NO_DATA_FOLDER.to_owned()));
        return None;
    };
    let sources = vec![library::SourceConfig {
        name: library::DEFAULT_SOURCE_NAME.to_owned(),
        root,
        default: true,
    }];
    let shown = sources
        .iter()
        .map(|source| {
            view::snapshot::SourceSnapshot::empty(
                source.name.clone(),
                view::snapshot::Availability::Reading,
            )
        })
        .collect();
    // The sections first, so the tasks' first snapshots, queued after this, find them.
    if tree.queue(move |tree| tree.set_sources(shown)).is_err() {
        return None;
    }
    let sink: library::Sink = {
        let tree = tree.clone();
        std::sync::Arc::new(move |event| tree.queue(move |tree| tree.handle_event(event)).is_ok())
    };
    // Undos that could not be done at the last closing, kept in Asya Connect's private data folder.
    let kept = asya_connect_fs::Folders::of_user().map(|folders| library::Kept::new(folders.data));
    let library = library::Library::start(runtime, sources, kept, sink);
    let client = library.client();
    // Nothing the tree sends before this needs the tasks: they are reading.
    let _ = tree.queue(move |tree| tree.attach(client));
    Some(library)
}

/// Window sizes are small; one past `i32::MAX` cannot happen, and would show as the maximum.
fn to_i32(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}
