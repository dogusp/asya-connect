//! The desktop's services for the rest of the program: there from the start, used as soon as they
//! run, and an error in plain words where a desktop has none.

use std::sync::Arc;

use asya_connect_platform::desktop::{DesktopError, DesktopFailure, DesktopServices};
use asya_connect_platform::values::{
    ChosenFiles, FileChooserRequest, Notification, NotificationKey, OpenLinkRequest,
};
use tokio::sync::watch;

#[derive(Clone, Debug)]
enum State {
    Starting,
    Running(Arc<DesktopServices>),
    Missing(DesktopError),
}

/// File dialogs, notifications and links of the desktop. Cheap to clone. Every call waits while the
/// services start, and fails at once where there are none or Asya Connect is quitting.
#[derive(Clone, Debug)]
pub struct Services(Arc<watch::Sender<State>>);

impl Default for Services {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(State::Starting)))
    }
}

impl Services {
    /// They run now, or there are none.
    pub(super) fn settle(&self, services: Result<DesktopServices, DesktopError>) {
        let settled = match services {
            Ok(services) => State::Running(Arc::new(services)),
            Err(error) => State::Missing(error),
        };
        self.0.send_if_modified(|state| {
            // Not after `stop`.
            let starting = matches!(state, State::Starting);
            if starting {
                *state = settled;
            }
            starting
        });
    }

    /// Ends them: what waits for an answer fails, and nothing new begins.
    pub(super) async fn stop(&self) {
        let before = self
            .0
            .send_replace(State::Missing(DesktopFailure::Cancelled.into()));
        // While a call still holds them they end with it.
        if let State::Running(services) = before
            && let Some(services) = Arc::into_inner(services)
        {
            services.shutdown().await;
        }
    }

    async fn running(&self) -> Result<Arc<DesktopServices>, DesktopError> {
        let mut changes = self.0.subscribe();
        let state = match changes
            .wait_for(|state| !matches!(state, State::Starting))
            .await
        {
            Ok(state) => state.clone(),
            Err(_closed) => return Err(DesktopFailure::Cancelled.into()),
        };
        match state {
            State::Running(services) => Ok(services),
            State::Missing(error) => Err(error),
            State::Starting => Err(DesktopFailure::NotStarted.into()),
        }
    }

    /// Lets the user choose files or a folder; `None` when they close the dialog. Through
    /// [`FileDialogs`](super::FileDialogs), so that the window says that it waits.
    ///
    /// # Errors
    ///
    /// [`DesktopError`].
    pub(super) async fn choose_files(
        &self,
        request: FileChooserRequest,
    ) -> Result<Option<ChosenFiles>, DesktopError> {
        self.running().await?.choose_files(request).await
    }

    pub(super) async fn notify(&self, notification: Notification) -> Result<(), DesktopError> {
        self.running().await?.notify(notification).await
    }

    pub(super) async fn withdraw(&self, key: NotificationKey) -> Result<(), DesktopError> {
        self.running().await?.withdraw_notification(key).await
    }

    /// Opens a link in the user's browser.
    ///
    /// # Errors
    ///
    /// [`DesktopError`].
    pub async fn open_link(&self, request: OpenLinkRequest) -> Result<(), DesktopError> {
        self.running().await?.open_link(request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn who_asks_early_waits_and_hears_why_there_are_none() {
        let services = Services::default();
        let asked = tokio::spawn({
            let services = services.clone();
            async move { services.running().await }
        });
        tokio::task::yield_now().await;
        assert!(!asked.is_finished());
        services.settle(Err(DesktopFailure::Missing.into()));
        assert_eq!(
            asked.await.unwrap().unwrap_err().failure,
            DesktopFailure::Missing
        );
    }

    #[tokio::test]
    async fn nothing_begins_after_the_end() {
        let services = Services::default();
        services.stop().await;
        // They were still starting when Asya Connect quit.
        services.settle(Err(DesktopFailure::Missing.into()));
        assert_eq!(
            services.running().await.unwrap_err().failure,
            DesktopFailure::Cancelled
        );
    }
}
