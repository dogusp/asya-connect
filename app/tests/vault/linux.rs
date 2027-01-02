//! Linux: a session bus of the tests' own, on which there is no Secret Service.

use asya_connect_platform::{BusAddress, PlatformContext, SessionBus};

use super::AnyResult;
use crate::common::PrivateBus;

pub(super) struct Apart(PrivateBus);

impl Apart {
    pub(super) fn start() -> AnyResult<Self> {
        PrivateBus::start().map(Self)
    }

    pub(super) async fn context(&self) -> AnyResult<PlatformContext> {
        let address = BusAddress::Address(self.0.address().to_owned());
        Ok(SessionBus::connect(&address).await?.into())
    }
}
