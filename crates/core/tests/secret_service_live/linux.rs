//! Linux: the private bus that the variable names.

use std::path::Path;

use asya_connect_platform::secret_service::SecretService;
use asya_connect_platform::{BusAddress, PlatformContext, SessionBus};

/// `None` when no private bus is named.
pub(crate) async fn context(_state: &Path) -> Option<PlatformContext> {
    let address = std::env::var("ASYA_CONNECT_KEYRING_BUS").ok()?;
    // As the main process: not dumpable, so a service that looks the caller up in /proc (its
    // executable, its command line) is tested the way Asya Connect calls it.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable).unwrap();
    let bus = SessionBus::connect(&BusAddress::Address(address))
        .await
        .unwrap();
    // GNOME Keyring, `ksecretd` and KeePassXC all support the encrypted session.
    let session = SecretService::open(&bus).await.unwrap();
    assert!(session.is_encrypted());
    Some(bus.into())
}
