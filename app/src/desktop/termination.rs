//! Being asked to end from outside the window: `SIGTERM` and `SIGINT` on Linux and macOS
//! (`termination/unix.rs`), the console's events on Windows (`termination/windows.rs`). They ask Asya
//! Connect to quit the way the window's Close button does. Installed as soon as the core's runtime
//! exists, so one that comes before the window does is kept and acted on once the window is there (or
//! the window is never opened).
//!
//! The end of the user's session on Windows, and Quit from the Dock on a Mac, come through Qt instead
//! and not through here. Qt does not close the window then: it ends the event loop, and says so first
//! (`aboutToQuit`, `bridge::native::on_quitting`). On Windows that is the answer to `WM_ENDSESSION`, and
//! the process may be ended as soon as it was given.

use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::Notify;

#[cfg_attr(unix, path = "termination/unix.rs")]
#[cfg_attr(windows, path = "termination/windows.rs")]
mod sys;

/// One request to end.
struct Asked {
    /// What it was, for the log.
    name: &'static str,
    /// What the process ends with if it has to end at once: as if nothing had handled it.
    status: i32,
}

/// See the module.
#[derive(Clone)]
pub struct Termination {
    state: Arc<Mutex<State>>,
    requested: Arc<Notify>,
}

#[derive(Default)]
struct State {
    requested: bool,
    close: Option<Box<dyn FnMut() -> bool + Send>>,
}

impl std::fmt::Debug for Termination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Termination")
            .field("requested", &self.requested())
            .finish_non_exhaustive()
    }
}

impl Termination {
    /// Installs the handlers on `runtime`; from now on a request no longer ends the process
    /// at once.
    ///
    /// # Errors
    ///
    /// The error of installing a handler.
    pub fn install(runtime: &tokio::runtime::Handle) -> std::io::Result<Self> {
        let _context = runtime.enter();
        let mut requests = sys::Requests::new()?;
        let termination = Self {
            state: Arc::new(Mutex::new(State::default())),
            requested: Arc::new(Notify::new()),
        };
        let handler = termination.clone();
        runtime.spawn(async move {
            while let Some(Asked { name, status }) = requests.next().await {
                if handler.requested() {
                    // Asked again while quitting (a quit that hangs, Ctrl+C twice): the user
                    // means it, so the process ends now, as it would have without a handler.
                    tracing::warn!("{name} again: Asya Connect ends at once");
                    crate::raw::exit_at_once(status);
                }
                tracing::info!("{name}: Asya Connect is quitting");
                handler.request();
            }
        });
        Ok(termination)
    }

    /// Waits until Asya Connect is asked to quit; at once if it was already.
    pub async fn wait(&self) {
        let notified = self.requested.notified();
        if self.requested() {
            return;
        }
        notified.await;
    }

    /// Whether Asya Connect was asked to quit.
    #[must_use]
    pub fn requested(&self) -> bool {
        self.lock().requested
    }

    /// From now on a request calls `close` (which closes the window, and returns false once
    /// the window is gone); called at once if one came already.
    pub fn on_close(&self, close: impl FnMut() -> bool + Send + 'static) {
        let mut state = self.lock();
        state.close = Some(Box::new(close));
        if state.requested {
            Self::run_close(&mut state);
        }
    }

    fn request(&self) {
        let mut state = self.lock();
        state.requested = true;
        Self::run_close(&mut state);
        drop(state);
        self.requested.notify_waiters();
    }

    fn run_close(state: &mut State) {
        if let Some(close) = state.close.as_mut()
            && !close()
        {
            state.close = None;
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // The state stays valid whatever panicked while holding it: two plain fields.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
