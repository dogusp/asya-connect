//! Ending a conversation with a key from another thread.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Ends [`add`](crate::add) or [`open`](crate::open) from any thread. Clones share one state, and a
/// cancelled one stays cancelled: make a new one for every attempt.
#[derive(Debug, Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    /// A handle that is not cancelled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ends the operation, which then returns [`FidoError::Cancelled`](crate::FidoError::Cancelled) within
    /// about a second. The key is told too, so that it stops asking for a touch. An open
    /// [`Conversation::pin`](crate::Conversation::pin) is the caller's to end.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Whether it was cancelled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}
