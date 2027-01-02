//! Linux: the broker looks names up in a helper, which is the same program as the workers.

use asya_connect_broker::{ResolverHelper, SystemResolver};
use asya_connect_worker::Invocation;

use super::SessionManager;

impl SessionManager {
    /// What looks up names for the broker, for the whole program: one helper per lookup, started from
    /// the same program as the session workers, in its resolver role (ARCHITECTURE 2.3).
    pub fn resolver(&self) -> SystemResolver {
        SystemResolver::new(self.resolver_helper())
    }

    /// How that helper is started.
    pub fn resolver_helper(&self) -> ResolverHelper {
        ResolverHelper::new(self.worker.clone(), Invocation::resolver().to_args())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::program;
    use super::*;
    use crate::session::SessionConfig;

    #[test]
    fn the_resolver_helper_is_the_worker_in_its_resolver_role() {
        let program = program();
        let path = program.path().to_owned();
        let manager = SessionManager::new(program, SessionConfig::default()).expect("it is valid");
        let helper = manager.resolver_helper();
        assert_eq!(helper.program_path(), path);
        assert_eq!(helper.args(), [std::ffi::OsString::from("resolver")]);
    }
}
