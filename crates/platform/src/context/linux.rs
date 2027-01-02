//! Linux: the session bus.

use std::path::Path;

use super::{Cause, PlatformContext};
use crate::bus::{BusAddress, SessionBus};

#[derive(Debug, Clone)]
pub(crate) struct Context {
    pub(crate) bus: SessionBus,
}

impl Context {
    pub(super) async fn open(_state: &Path, _name: Option<&str>) -> Result<Self, Cause> {
        let bus = SessionBus::connect(&BusAddress::Session).await?;
        Ok(Self { bus })
    }
}

impl From<SessionBus> for PlatformContext {
    /// For a bus that was connected otherwise: by another address, or with another time limit.
    fn from(bus: SessionBus) -> Self {
        Self(Context { bus })
    }
}
