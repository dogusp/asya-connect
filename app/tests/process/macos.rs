//! macOS. That no debugger attaches is not asked here: the system's own tools for it need a person's leave.

use asya_connect::process;
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

#[test]
fn hardening_leaves_no_core_dumps() {
    assert!(process::harden().expect("hardening").is_empty());
    let limit = getrlimit(Resource::Core);
    assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
    if !rustix::process::getuid().is_root() {
        let raised = Rlimit {
            current: Some(4096),
            maximum: Some(4096),
        };
        assert!(setrlimit(Resource::Core, raised).is_err());
    }
}
