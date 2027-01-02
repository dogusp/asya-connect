//! macOS and Windows: the system looks names up in a service of its own, so no helper is needed
//! (docs/PORT.md 3.4 and 6.1).

use asya_connect_broker::SystemResolver;

use super::SessionManager;

impl SessionManager {
    /// What looks up names for the broker, for the whole program.
    pub fn resolver(&self) -> SystemResolver {
        SystemResolver::new()
    }
}
