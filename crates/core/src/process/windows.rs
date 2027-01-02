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
    watched: Arc<Watched>,
}

/// What the system's wait uses: it must stay for as long as that is registered.
#[derive(Debug)]
struct Watched {
    /// True from the end on. The system's wait has a pointer to this.
    over: watch::Sender<bool>,
    /// What it waits for.
    process: EndSignal,
}

/// Called by a thread of the system's, once.
unsafe extern "system" fn has_ended(context: *mut c_void, _timed_out: bool) {
    // SAFETY: `context` is the `Watched` of the `Ended` this was registered for, which is not freed
    // before `UnregisterWaitEx` said that this has returned, or never.
    let watched = unsafe { &*context.cast::<Watched>() };
    watched.over.send_replace(true);
}

impl Ended {
    /// `signal` is the process, with the right to wait for it.
    pub(super) fn watch(signal: EndSignal) -> io::Result<Self> {
        let watched = Arc::new(Watched {
            over: watch::Sender::new(false),
            process: signal,
        });
        let mut wait: HANDLE = null_mut();
        // SAFETY: the place for the answer and the process handle are valid for the call; the handle
        // stays open and `watched` stays where it is until the wait was unregistered (`drop`), and
        // `has_ended` has the signature that is asked for.
        let registered = unsafe {
            RegisterWaitForSingleObject(
                &raw mut wait,
                watched.process.as_raw_handle(),
                Some(has_ended),
                Arc::as_ptr(&watched).cast(),
                INFINITE,
                WT_EXECUTEONLYONCE,
            )
        };
        if registered == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            wait: Wait(wait),
            watched,
        })
    }

    /// Returns once the process has ended, and at once every time after that.
    pub(super) async fn wait(&self) -> io::Result<()> {
        self.watched
            .over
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
            // The system may still wait for the process and call it: what it waits for and what it
            // would look at must then stay. The handle's number must not become another object's.
            std::mem::forget(Arc::clone(&self.watched));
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// A thread that ends when it is told to: it can be waited for as a process can.
    fn thread() -> (std::sync::mpsc::Sender<()>, EndSignal) {
        let (end, told) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let _ = told.recv();
        });
        (end, thread.into())
    }

    #[tokio::test]
    async fn an_end_is_noticed_and_then_nothing_stays() {
        let (end, signal) = thread();
        let ended = Ended::watch(signal).unwrap();
        let watched = Arc::downgrade(&ended.watched);
        assert!(!*ended.watched.over.borrow());
        drop(end);
        tokio::time::timeout(Duration::from_secs(20), ended.wait())
            .await
            .unwrap()
            .unwrap();
        drop(ended);
        assert!(watched.upgrade().is_none());
    }

    #[test]
    fn what_the_system_may_still_use_stays() {
        let (_end, signal) = thread();
        let watched = Arc::new(Watched {
            over: watch::Sender::new(false),
            process: signal,
        });
        let left = Arc::downgrade(&watched);
        // No wait at all, so taking it back fails.
        drop(Ended {
            wait: Wait(null_mut()),
            watched,
        });
        let left = left.upgrade().unwrap();
        assert_eq!(Arc::strong_count(&left), 2, "what was kept, and this one");
        // Its handle is still that of a thread which has not ended.
        assert!(left.process.try_clone().is_ok());
    }
}
