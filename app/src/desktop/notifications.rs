//! Notifications, and what a click on one leads to.
//!
//! A notification is known by its key alone; what it was about (a tab, a transfer) stays here. A click
//! only shows that, it never does anything, and a key nobody knows (a notification of an earlier run)
//! shows the window. Who sends one keeps its key, to replace it or take it back.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use asya_connect_platform::desktop::{DesktopError, DesktopFailure};
use asya_connect_platform::values::{Notification, NotificationKey};
use tokio::sync::watch;

use super::Services;

/// How many notifications are remembered; beyond that the oldest are forgotten, and a click on one
/// shows the window only.
const MAX_REMEMBERED: usize = 256;

#[derive(Debug, Default)]
struct Book(VecDeque<(NotificationKey, String)>);

impl Book {
    fn remember(&mut self, key: NotificationKey, target: String) {
        self.forget(&key);
        if self.0.len() >= MAX_REMEMBERED {
            self.0.pop_front();
        }
        self.0.push_back((key, target));
    }

    fn forget(&mut self, key: &NotificationKey) {
        self.0.retain(|(known, _)| known != key);
    }

    fn target(&self, key: &NotificationKey) -> Option<String> {
        let (_, target) = self.0.iter().find(|(known, _)| known == key)?;
        Some(target.clone())
    }
}

/// See the module. Cheap to clone; all clones share what they know.
#[derive(Clone, Debug)]
pub struct Notifications {
    services: Services,
    book: Arc<Mutex<Book>>,
    problem: Arc<watch::Sender<Option<String>>>,
}

impl Notifications {
    /// Through `services`.
    #[must_use]
    pub fn new(services: Services) -> Self {
        Self {
            services,
            book: Arc::default(),
            problem: Arc::new(watch::Sender::new(None)),
        }
    }

    /// Shows `notification`, in the place of one with the same key. `target` is what a click on it
    /// shows, in words of the interface's own (an id of a tab); never anything a server sent. Returns
    /// whether the desktop took it; if not, [`problem`](Self::problem) says why, once.
    pub async fn show(&self, notification: Notification, target: String) -> bool {
        let key = notification.key().clone();
        // First: the click may be faster than the answer.
        self.lock().remember(key.clone(), target);
        let result = self.services.notify(notification).await;
        self.shown(&key, result)
    }

    fn shown(&self, key: &NotificationKey, result: Result<(), DesktopError>) -> bool {
        let problem = match &result {
            Ok(()) => None,
            // These say nothing about the next one.
            Err(error)
                if matches!(
                    error.failure,
                    DesktopFailure::Busy | DesktopFailure::Cancelled
                ) =>
            {
                self.lock().forget(key);
                return false;
            }
            Err(error) => {
                self.lock().forget(key);
                tracing::info!(
                    detail = error.detail,
                    "a notification was not shown: {error}"
                );
                Some(format!("Notifications cannot be shown: {error}."))
            }
        };
        self.problem.send_if_modified(|known| {
            let new = *known != problem;
            *known = problem;
            new
        });
        result.is_ok()
    }

    /// Takes a notification back: it is not true any more, or the user saw it in the window.
    pub async fn withdraw(&self, key: NotificationKey) {
        self.lock().forget(&key);
        if let Err(error) = self.services.withdraw(key).await {
            tracing::debug!("a notification was not taken back: {error}");
        }
    }

    /// What a click on the notification with this key shows; `None` for the window alone.
    #[must_use]
    pub fn target(&self, key: &NotificationKey) -> Option<String> {
        self.lock().target(key)
    }

    /// Why notifications do not work, as a sentence for the settings; `None` while they do, or while
    /// none was sent.
    #[must_use]
    pub fn problem(&self) -> watch::Receiver<Option<String>> {
        self.problem.subscribe()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_platform::values::{NotificationPriority, NotificationTopic};

    use super::*;

    fn key() -> NotificationKey {
        NotificationKey::new(NotificationTopic::SessionLost).unwrap()
    }

    #[test]
    fn the_book_keeps_the_latest_and_no_more_than_it_may() {
        let mut book = Book::default();
        let (first, second) = (key(), key());
        book.remember(first.clone(), "tab 1".to_owned());
        book.remember(second.clone(), "tab 2".to_owned());
        book.remember(first.clone(), "tab 3".to_owned());
        assert_eq!(book.target(&first).as_deref(), Some("tab 3"));
        assert_eq!(book.0.len(), 2);
        for _ in 0..MAX_REMEMBERED {
            book.remember(key(), String::new());
        }
        assert_eq!(book.0.len(), MAX_REMEMBERED);
        assert_eq!(book.target(&first), None);
        assert_eq!(book.target(&second), None);
    }

    #[tokio::test]
    async fn without_a_desktop_the_reason_is_told_once() {
        let services = Services::default();
        services.settle(Err(DesktopFailure::Missing.into()));
        let notifications = Notifications::new(services);
        let mut problem = notifications.problem();
        let key = key();
        let lost = || {
            Notification::new(
                key.clone(),
                "Connection lost",
                "web-01",
                NotificationPriority::Normal,
            )
            .unwrap()
        };
        assert!(!notifications.show(lost(), "tab 1".to_owned()).await);
        assert!(problem.has_changed().unwrap());
        assert!(
            problem
                .borrow_and_update()
                .as_deref()
                .is_some_and(|text| text.starts_with("Notifications cannot be shown: "))
        );
        assert_eq!(notifications.target(&key), None);
        assert!(!notifications.show(lost(), "tab 1".to_owned()).await);
        assert!(!problem.has_changed().unwrap(), "said already");
    }

    #[test]
    fn a_notification_that_works_again_clears_the_reason() {
        let notifications = Notifications::new(Services::default());
        let key = key();
        assert!(!notifications.shown(&key, Err(DesktopFailure::Denied.into())));
        assert!(notifications.problem().borrow().is_some());
        // Too many at once is no reason to say that they do not work, nor that they do.
        assert!(!notifications.shown(&key, Err(DesktopFailure::Busy.into())));
        assert!(notifications.problem().borrow().is_some());
        assert!(notifications.shown(&key, Ok(())));
        assert!(notifications.problem().borrow().is_none());
    }
}
