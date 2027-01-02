//! Linux: the session bus says who runs, and everything asked of the desktop goes through the portal
//! helper (`asya_connect_core::PortalHelper`): the portals refuse a caller that is not dumpable, as this
//! process is.

use std::path::PathBuf;
use std::time::Duration;

use asya_connect_core::{PortalHelper, PortalHelperConfig, PortalHelperEvent, locate_worker};
use asya_connect_platform::appearance::{Appearance, AppearanceFeed};
use asya_connect_platform::desktop::{DesktopError, DesktopFailure, DesktopParts};
use asya_connect_platform::session_lock::{SessionLockError, SessionLockWatch};
use asya_connect_platform::values::ParentWindow;
use asya_connect_platform::{BusAddress, PlatformContext, SessionBus};
use asya_connect_sandbox::WorkerProgram;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::Cause;

/// Links are on the command line.
pub(super) const LINKS_COME_LATER: bool = false;

/// A system may have no session bus (a window manager started by hand, a container).
pub(super) const MAY_LACK_CONTEXT: bool = true;

/// The bus, and the program the portal helper is started from.
#[derive(Debug, Clone)]
pub struct Place {
    bus: BusAddress,
    worker: Option<PathBuf>,
}

impl Default for Place {
    fn default() -> Self {
        Self {
            bus: BusAddress::Session,
            worker: None,
        }
    }
}

impl Place {
    /// A bus of the tests' own, and the worker's program when it does not lie where the running
    /// program's is looked for.
    #[must_use]
    pub fn on_bus(bus: BusAddress, worker: Option<PathBuf>) -> Self {
        Self { bus, worker }
    }
}

pub(super) async fn context(place: &Place) -> Result<PlatformContext, Cause> {
    Ok(SessionBus::connect(&place.bus).await?.into())
}

/// The portal helper that runs, and what it said last.
#[derive(Debug)]
struct Running {
    helper: PortalHelper,
    events: mpsc::Receiver<PortalHelperEvent>,
    /// Whether the log says already that the desktop has no light or dark.
    told: bool,
}

/// The look, and the helper it comes from. Dropping it stops the helper.
#[derive(Debug)]
pub(super) struct Look {
    current: Appearance,
    running: Option<Running>,
    /// Why there is no helper.
    missing: Option<String>,
}

impl Look {
    /// Starts the helper and waits up to `patience` for what it reads. It goes on later if it takes
    /// longer.
    pub(super) async fn start(place: &Place, on_bus: bool, patience: Duration) -> Self {
        let mut look = Self {
            current: Appearance::FALLBACK,
            running: None,
            missing: None,
        };
        if !on_bus {
            return look;
        }
        match Running::start(place).await {
            Ok(running) => look.running = Some(running),
            Err(error) => {
                tracing::warn!(
                    "the portal helper does not run, so there are no file dialogs and no \
                     notifications, and the look is the default: {error}"
                );
                look.missing = Some(error.to_string());
                return look;
            }
        }
        let deadline = Instant::now() + patience;
        while let Some(running) = &mut look.running {
            let Ok(Some(event)) = tokio::time::timeout_at(deadline, running.events.recv()).await
            else {
                tracing::info!("the desktop did not say in time whether it is light or dark");
                break;
            };
            // A helper that could not start is tried again, which the first frame does not wait for.
            let over = !matches!(event, PortalHelperEvent::AppearanceChanged(_));
            if let Some(appearance) = running.hear(event) {
                look.current = appearance;
            }
            if over {
                break;
            }
        }
        look
    }

    pub(super) fn current(&self) -> Appearance {
        self.current
    }

    pub(super) fn feed(&self) -> Option<AppearanceFeed> {
        None
    }

    pub(super) async fn next(&mut self) -> Option<Appearance> {
        loop {
            let running = self.running.as_mut()?;
            let event = running.events.recv().await?;
            if let Some(appearance) = running.hear(event)
                && appearance != self.current
            {
                self.current = appearance;
                return Some(appearance);
            }
        }
    }

    pub(super) fn parts(
        &self,
    ) -> impl Future<Output = Result<DesktopParts, DesktopError>> + Send + use<> {
        std::future::ready(match &self.running {
            Some(running) => Ok(DesktopParts::portal(running.helper.clients())),
            None => Err(DesktopError {
                failure: DesktopFailure::NotStarted,
                detail: self.missing.clone(),
            }),
        })
    }
}

impl Running {
    async fn start(place: &Place) -> Result<Self, Cause> {
        let bus = place
            .bus
            .resolve()
            .ok_or("the address of the session bus is not text")?;
        let worker = place.worker.clone();
        let worker = tokio::task::spawn_blocking(move || -> Result<WorkerProgram, Cause> {
            let path = match worker {
                Some(path) => path,
                None => locate_worker()?,
            };
            Ok(WorkerProgram::open(path)?)
        })
        .await??;
        let (helper, events) = PortalHelper::start(worker, bus, PortalHelperConfig::default())?;
        Ok(Self {
            helper,
            events,
            told: false,
        })
    }

    /// Writes an event to the log; what it says of the look comes back.
    fn hear(&mut self, event: PortalHelperEvent) -> Option<Appearance> {
        match event {
            PortalHelperEvent::Started {
                pid,
                isolation,
                appearance,
                ..
            } => {
                tracing::debug!(pid, ?isolation, "the portal helper runs");
                if let Some(error) = &appearance.unavailable {
                    tracing::warn!("{error}");
                    // What was known before is still the best that is known.
                    return None;
                }
                if !appearance.color_scheme_offered && !self.told {
                    self.told = true;
                    tracing::info!(
                        "the desktop's Settings portal has no light or dark setting; using the default"
                    );
                }
                Some(appearance.appearance)
            }
            PortalHelperEvent::AppearanceChanged(appearance) => Some(appearance),
            PortalHelperEvent::Stopped {
                end,
                start_error,
                exit,
                retry_in,
            } => {
                tracing::warn!(
                    ?end,
                    start_error,
                    ?exit,
                    ?retry_in,
                    "the portal helper stopped; it is started again"
                );
                None
            }
            PortalHelperEvent::Unavailable { reason } => {
                tracing::warn!("{reason}");
                None
            }
            // Kinds added later.
            _ => None,
        }
    }
}

/// The desktop knows us by our desktop file, which the window names.
pub(super) fn identify() -> std::io::Result<()> {
    Ok(())
}

/// Nothing comes through the window here.
#[derive(Debug, Default)]
pub(super) struct WindowFeed;

impl WindowFeed {
    pub(super) fn message(&self, _number: u32, _parameter: usize) {}

    pub(super) fn window_changed(
        &self,
        _window: Option<&ParentWindow>,
    ) -> Result<(), SessionLockError> {
        Ok(())
    }
}

pub(super) fn lock_watch(
    context: Option<PlatformContext>,
    _window: fn() -> Option<ParentWindow>,
) -> (WindowFeed, impl Future<Output = SessionLockWatch> + Send) {
    (WindowFeed, async move {
        SessionLockWatch::start(context.as_ref()).await
    })
}
