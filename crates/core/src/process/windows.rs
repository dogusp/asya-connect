//! Windows: the process itself, which the system's thread pool waits for.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::Arc;

use asya_connect_broker::SharedFolder;
use asya_connect_sandbox::{EndSignal, GrantedFolder};
use tokio::sync::watch;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Threading::{
    INFINITE, RegisterWaitForSingleObject, UnregisterWaitEx, WT_EXECUTEONLYONCE,
};

/// The system's wait.
#[derive(Debug)]
struct Wait(HANDLE);

// SAFETY: it names a wait object of this process. Any thread may unregister it, and it is given to
// nothing but `UnregisterWaitEx`, once.
unsafe impl Send for Wait {}
// SAFETY: as above; a shared reference to it allows nothing.
unsafe impl Sync for Wait {}

/// The end of a process, to wait for.
#[derive(Debug)]
pub(super) struct Ended {
    wait: Wait,
    /// True from the end on. The system's wait has a pointer to it.
    over: Arc<watch::Sender<bool>>,
    /// Must stay open for as long as the system waits for it, so it goes last.
    _process: EndSignal,
}

/// Called by a thread of the system's, once.
unsafe extern "system" fn has_ended(context: *mut c_void, _timed_out: bool) {
    // SAFETY: `context` is the sender of the `Ended` this was registered for, which is not freed
    // before `UnregisterWaitEx` said that this has returned, or never.
    let over = unsafe { &*context.cast::<watch::Sender<bool>>() };
    over.send_replace(true);
}

impl Ended {
    /// `signal` is the process, with the right to wait for it.
    pub(super) fn watch(signal: EndSignal) -> io::Result<Self> {
        let over = Arc::new(watch::Sender::new(false));
        let mut wait: HANDLE = null_mut();
        // SAFETY: the place for the answer and the process handle are valid for the call; the handle
        // stays open and `over` stays where it is until the wait was unregistered (`drop`), and
        // `has_ended` has the signature that is asked for.
        let registered = unsafe {
            RegisterWaitForSingleObject(
                &raw mut wait,
                signal.as_raw_handle(),
                Some(has_ended),
                Arc::as_ptr(&over).cast(),
                INFINITE,
                WT_EXECUTEONLYONCE,
            )
        };
        if registered == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            wait: Wait(wait),
            over,
            _process: signal,
        })
    }

    /// Returns once the process has ended, and at once every time after that.
    pub(super) async fn wait(&self) -> io::Result<()> {
        self.over
            .subscribe()
            .wait_for(|over| *over)
            .await
            .map(drop)
            .map_err(io::Error::other)
    }
}

impl Drop for Ended {
    fn drop(&mut self) {
        // SAFETY: the wait was registered by `watch` and is unregistered only here. With
        // `INVALID_HANDLE_VALUE` this returns when `has_ended` has returned or can no longer be
        // called; that only sets a flag, so it is a moment.
        if unsafe { UnregisterWaitEx(self.wait.0, INVALID_HANDLE_VALUE) } == 0 {
            // The system may still call it: what it would look at must then stay.
            std::mem::forget(Arc::clone(&self.over));
        }
    }
}

/// None: a worker here can be let into no folder (docs/PORT.md 3.3).
pub(super) fn granted(_: &[SharedFolder]) -> Result<Vec<GrantedFolder>, (PathBuf, io::Error)> {
    Ok(Vec::new())
}

pub(super) fn raise_open_files_limit() -> io::Result<()> {
    Ok(())
}
