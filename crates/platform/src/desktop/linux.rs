//! Linux: everything goes through the portal helper, a process of its own that the core starts and
//! starts again ([`crate::portal`]). This asks it for whichever helper runs at the moment.
//!
//! Only a click on a notification takes another way: the desktop tells it to the owner of our bus name
//! ([`crate::instance`]). So clicks come only while this process is the instance.

use std::fmt;
use std::sync::Arc;

use tokio::sync::mpsc;

use super::{DesktopError, DesktopFailure, NotificationClick};
use crate::context::{Context, Listening};
use crate::portal::{CallError, PortalClient};
use crate::values::{
    ChosenFiles, FileChooserRequest, Notification, NotificationKey, OpenLinkRequest, PortalFailure,
};

pub(super) const MISSING: &str = "the desktop has no portal for this (xdg-desktop-portal)";

/// What the services need: on Linux, whoever knows the portal helper that runs.
#[derive(Clone)]
pub struct DesktopParts(Arc<dyn Fn() -> Option<PortalClient> + Send + Sync>);

impl DesktopParts {
    /// `client` is asked at every call, and says `None` while no helper runs.
    pub fn portal(client: impl Fn() -> Option<PortalClient> + Send + Sync + 'static) -> Self {
        Self(Arc::new(client))
    }

    fn client(&self) -> Option<PortalClient> {
        (self.0)()
    }
}

impl fmt::Debug for DesktopParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DesktopParts(..)")
    }
}

#[derive(Debug)]
pub(super) struct Desktop {
    parts: DesktopParts,
    _clicks: Listening,
}

impl Desktop {
    pub(super) async fn start(
        context: &Context,
        parts: DesktopParts,
        clicks: mpsc::Sender<NotificationClick>,
    ) -> Result<Self, DesktopError> {
        Ok(Self {
            parts,
            _clicks: context.clicks.listen(clicks),
        })
    }

    fn client(&self) -> Result<PortalClient, DesktopError> {
        self.parts
            .client()
            .ok_or_else(|| DesktopFailure::NotStarted.into())
    }

    pub(super) async fn choose_files(
        &self,
        request: FileChooserRequest,
    ) -> Result<Option<ChosenFiles>, DesktopError> {
        Ok(self.client()?.choose_files(request).await?)
    }

    pub(super) async fn notify(&self, notification: Notification) -> Result<(), DesktopError> {
        Ok(self.client()?.notify(notification).await?)
    }

    pub(super) async fn withdraw(&self, key: NotificationKey) -> Result<(), DesktopError> {
        Ok(self.client()?.withdraw_notification(key).await?)
    }

    pub(super) async fn open_link(&self, request: OpenLinkRequest) -> Result<(), DesktopError> {
        Ok(self.client()?.open_link(request).await?)
    }

    /// The helper belongs to whoever started it.
    pub(super) async fn shutdown(self) {}
}

impl From<CallError> for DesktopError {
    fn from(error: CallError) -> Self {
        let failure = match &error {
            CallError::Portal(error) => match error.failure {
                PortalFailure::Missing => DesktopFailure::Missing,
                PortalFailure::NotStarted => DesktopFailure::NotStarted,
                PortalFailure::Denied => DesktopFailure::Denied,
                PortalFailure::Unsupported => DesktopFailure::Unsupported,
                PortalFailure::Cancelled => DesktopFailure::Cancelled,
                PortalFailure::TimedOut => DesktopFailure::TimedOut,
                PortalFailure::InvalidAnswer => DesktopFailure::InvalidAnswer,
                PortalFailure::NotLocal => DesktopFailure::NotLocal,
                PortalFailure::TooManyFiles => DesktopFailure::TooManyFiles,
                PortalFailure::Ended | PortalFailure::Failed => DesktopFailure::Failed,
            },
            CallError::HelperGone => DesktopFailure::NotStarted,
            CallError::Busy => DesktopFailure::Busy,
            CallError::TimedOut => DesktopFailure::TimedOut,
        };
        let detail = match error {
            CallError::Portal(error) => error.dbus_error.map(|name| name.as_str().to_owned()),
            _ => None,
        };
        Self { failure, detail }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::Clicks;
    use crate::values::{DbusErrorName, PortalError};

    #[test]
    fn a_portals_failure_keeps_its_meaning_and_its_name() {
        let refused = PortalError {
            failure: PortalFailure::Denied,
            dbus_error: DbusErrorName::new("org.freedesktop.portal.Error.NotAllowed"),
        };
        let error = DesktopError::from(CallError::Portal(refused));
        assert_eq!(error.failure, DesktopFailure::Denied);
        assert_eq!(
            error.detail.as_deref(),
            Some("org.freedesktop.portal.Error.NotAllowed")
        );
        let gone = DesktopError::from(CallError::HelperGone);
        assert_eq!(gone.failure, DesktopFailure::NotStarted);
    }

    #[test]
    fn without_a_helper_there_is_no_client() {
        let desktop = Desktop {
            parts: DesktopParts::portal(|| None),
            _clicks: Clicks::default().listen(mpsc::channel(1).0),
        };
        assert_eq!(
            desktop.client().map(|_| ()).map_err(|e| e.failure),
            Err(DesktopFailure::NotStarted)
        );
    }
}
