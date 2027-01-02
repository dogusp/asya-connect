//! Linux: the session bus, and the way of a click on a notification from
//! [`crate::instance`], which hears of it, to [`crate::desktop`], which passes it on.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::mpsc;

use super::{Cause, PlatformContext};
use crate::bus::{BusAddress, SessionBus};
use crate::desktop::NotificationClick;

#[derive(Debug, Clone)]
pub(crate) struct Context {
    pub(crate) bus: SessionBus,
    pub(crate) clicks: Clicks,
}

impl Context {
    fn on(bus: SessionBus) -> Self {
        Self {
            bus,
            clicks: Clicks::default(),
        }
    }
}

/// Where clicks on notifications go: to the desktop services that run, if they do.
#[derive(Debug, Clone, Default)]
pub(crate) struct Clicks(Arc<Mutex<Option<mpsc::Sender<NotificationClick>>>>);

impl Clicks {
    /// From now on clicks go to `sender`, until the answer is dropped.
    pub(crate) fn listen(&self, sender: mpsc::Sender<NotificationClick>) -> Listening {
        *self.lock() = Some(sender.clone());
        Listening {
            clicks: self.clone(),
            sender,
        }
    }

    /// Passes a click on, without waiting. It comes back if nobody listens. That too many wait is no
    /// error: those are enough to bring the window to the front.
    pub(crate) fn send(&self, click: NotificationClick) -> Result<(), NotificationClick> {
        match &*self.lock() {
            None => Err(click),
            Some(sender) => match sender.try_send(click) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
                Err(mpsc::error::TrySendError::Closed(click)) => Err(click),
            },
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<mpsc::Sender<NotificationClick>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Somebody who listens for clicks.
#[derive(Debug)]
pub(crate) struct Listening {
    clicks: Clicks,
    sender: mpsc::Sender<NotificationClick>,
}

impl Drop for Listening {
    fn drop(&mut self) {
        let mut current = self.clicks.lock();
        // Not if somebody else listens by now.
        if current
            .as_ref()
            .is_some_and(|sender| sender.same_channel(&self.sender))
        {
            *current = None;
        }
    }
}

impl Context {
    pub(super) async fn open(_state: &Path, _name: Option<&str>) -> Result<Self, Cause> {
        let bus = SessionBus::connect(&BusAddress::Session).await?;
        Ok(Self::on(bus))
    }
}

impl From<SessionBus> for PlatformContext {
    /// For a bus that was connected otherwise: by another address, or with another time limit.
    fn from(bus: SessionBus) -> Self {
        Self(Context::on(bus))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::values::{NotificationKey, NotificationTopic, ValueError};

    fn click() -> Result<NotificationClick, ValueError> {
        NotificationKey::new(NotificationTopic::Transfer).map(NotificationClick::from)
    }

    #[test]
    fn clicks_go_to_whoever_listens_now() -> Result<(), ValueError> {
        let clicks = Clicks::default();
        let (early, one, two, three, late) = (click()?, click()?, click()?, click()?, click()?);
        assert_eq!(clicks.send(early.clone()), Err(early));
        let (sender, mut first) = mpsc::channel(1);
        let listening = clicks.listen(sender);
        assert_eq!(clicks.send(one.clone()), Ok(()));
        // No room for it, which is no error.
        assert_eq!(clicks.send(two), Ok(()));
        assert_eq!(first.try_recv().ok(), Some(one));

        let (sender, mut second) = mpsc::channel(1);
        let again = clicks.listen(sender);
        // The first one goes and leaves the second alone.
        drop(listening);
        assert_eq!(clicks.send(three.clone()), Ok(()));
        assert_eq!(second.try_recv().ok(), Some(three));
        assert!(first.try_recv().is_err());
        drop(again);
        assert_eq!(clicks.send(late.clone()), Err(late));
        Ok(())
    }
}
