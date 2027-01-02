//! A window for the tests: what it hears comes back through channels.

use std::sync::Arc;

use asya_connect::desktop::{Desktop, Following, LockVault, Window};
use asya_connect_platform::appearance::Appearance;
use asya_connect_platform::desktop::NotificationClick;
use asya_connect_platform::instance::ActivationRequest;
use asya_connect_platform::session_lock::LockHeard;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

/// What is told about the lock of the screen, in the order it comes, from the core and the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    /// The core was told to lock the vault.
    Vault,
    /// The window was told of the lock.
    Window,
    /// The window was told how well the lock is heard.
    Heard(LockHeard),
    /// The window was told how well it is heard that the computer goes to sleep.
    Sleep(LockHeard),
}

struct Told {
    looks: UnboundedSender<Appearance>,
    requests: UnboundedSender<ActivationRequest>,
    clicks: UnboundedSender<NotificationClick>,
    locks: UnboundedSender<Lock>,
}

impl Window for Told {
    fn look_changed(&self, look: Appearance) -> bool {
        self.looks.send(look).is_ok()
    }

    fn requested(&self, request: ActivationRequest) -> bool {
        self.requests.send(request).is_ok()
    }

    fn notification_clicked(&self, click: NotificationClick) -> bool {
        self.clicks.send(click).is_ok()
    }

    fn session_locked(&self) -> bool {
        self.locks.send(Lock::Window).is_ok()
    }

    fn session_lock_heard(&self, heard: LockHeard) -> bool {
        self.locks.send(Lock::Heard(heard)).is_ok()
    }

    fn sleep_heard(&self, heard: LockHeard) -> bool {
        self.locks.send(Lock::Sleep(heard)).is_ok()
    }

    fn dialog_open(&self, _open: bool) -> bool {
        true
    }

    fn notification_problem(&self, _problem: Option<String>) -> bool {
        true
    }
}

/// What the window was told.
pub struct Ears {
    pub looks: UnboundedReceiver<Appearance>,
    pub requests: UnboundedReceiver<ActivationRequest>,
    pub clicks: UnboundedReceiver<NotificationClick>,
    pub locks: UnboundedReceiver<Lock>,
}

/// Locks nothing.
pub fn no_vault() -> LockVault {
    Arc::new(|| {})
}

/// Follows the desktop as the program does, with a window that reports here.
pub fn follow_all(desktop: Desktop) -> (Following, Ears) {
    let (looks, look_rx) = unbounded_channel();
    let (requests, request_rx) = unbounded_channel();
    let (clicks, click_rx) = unbounded_channel();
    let (locks, lock_rx) = unbounded_channel();
    let vault = locks.clone();
    let following = desktop.follow(
        &tokio::runtime::Handle::current(),
        Arc::new(Told {
            looks,
            requests,
            clicks,
            locks,
        }),
        || None,
        Arc::new(move || {
            let _ = vault.send(Lock::Vault);
        }),
    );
    let ears = Ears {
        looks: look_rx,
        requests: request_rx,
        clicks: click_rx,
        locks: lock_rx,
    };
    (following, ears)
}

/// [`follow_all`], for the tests about looks and requests.
pub fn follow(
    desktop: Desktop,
) -> (
    Following,
    UnboundedReceiver<Appearance>,
    UnboundedReceiver<ActivationRequest>,
) {
    let (following, ears) = follow_all(desktop);
    (following, ears.looks, ears.requests)
}
