//! A window for the tests: what it hears comes back through channels.

use std::sync::Arc;

use asya_connect::desktop::{Desktop, Following, Window};
use asya_connect_platform::appearance::Appearance;
use asya_connect_platform::desktop::NotificationClick;
use asya_connect_platform::instance::ActivationRequest;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

struct Told {
    looks: UnboundedSender<Appearance>,
    requests: UnboundedSender<ActivationRequest>,
}

impl Window for Told {
    fn look_changed(&self, look: Appearance) -> bool {
        self.looks.send(look).is_ok()
    }

    fn requested(&self, request: ActivationRequest) -> bool {
        self.requests.send(request).is_ok()
    }

    fn notification_clicked(&self, _click: NotificationClick) -> bool {
        true
    }

    fn session_locked(&self) -> bool {
        true
    }

    fn session_lock_heard(&self, _heard: bool) -> bool {
        true
    }

    fn dialog_open(&self, _open: bool) -> bool {
        true
    }

    fn notification_problem(&self, _problem: Option<String>) -> bool {
        true
    }
}

/// Follows the desktop as the program does, with a window that reports here.
pub fn follow(
    desktop: Desktop,
) -> (
    Following,
    UnboundedReceiver<Appearance>,
    UnboundedReceiver<ActivationRequest>,
) {
    let (looks, look_rx) = unbounded_channel();
    let (requests, request_rx) = unbounded_channel();
    let following = desktop.follow(
        &tokio::runtime::Handle::current(),
        Arc::new(Told { looks, requests }),
        || None,
    );
    (following, look_rx, request_rx)
}
