//! Handles that close themselves.
//!
//! A handle lives as long as anything uses it, and a request that waits to be sent uses it too. So none
//! is sent after the handle was closed, which would be worse than a fault of form (draft section 6):
//! OpenSSH's server gives the number to the next file, and a write that came late would land there.

use std::fmt;
use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Waker};

use crate::wire::Length;

/// An open file or folder on the server. Dropping the last owner has it closed.
pub(crate) struct Handle {
    bytes: Vec<u8>,
    closed: AtomicBool,
    closing: Arc<Closing>,
}

impl fmt::Debug for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handle")
            .field("bytes", &Length(&self.bytes))
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl Handle {
    pub(crate) fn new(bytes: &[u8], closing: &Arc<Closing>) -> Self {
        Handle {
            bytes: bytes.to_vec(),
            closed: AtomicBool::new(false),
            closing: Arc::clone(closing),
        }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The request that closes it is on its way.
    pub(crate) fn set_closed(&self) {
        self.closed.store(true, Ordering::Release);
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.closed.load(Ordering::Acquire) {
            self.closing.add(mem::take(&mut self.bytes));
        }
    }
}

/// Handles nobody uses any more, for the client to close. There are never more than the server gave, and
/// it gives one only for a request.
#[derive(Default)]
pub(crate) struct Closing(Mutex<Left>);

#[derive(Default)]
struct Left {
    handles: Vec<Vec<u8>>,
    waker: Option<Waker>,
}

impl Closing {
    fn add(&self, handle: Vec<u8>) {
        let waker = {
            let mut left = self.left();
            left.handles.push(handle);
            left.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Those there are; the task is woken when there are more.
    pub(crate) fn take(&self, context: &Context<'_>) -> Vec<Vec<u8>> {
        let mut left = self.left();
        left.waker = Some(context.waker().clone());
        mem::take(&mut left.handles)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.left().handles.is_empty()
    }

    fn left(&self) -> MutexGuard<'_, Left> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
