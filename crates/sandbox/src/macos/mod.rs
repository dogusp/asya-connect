//! macOS: a Seatbelt profile that denies everything but the folders of the session (docs/PORT.md
//! section 5).
//!
//! What was measured and what was not: the lock without a folder holds
//! (`research/p1/macos-lock/RESULTS.md`). Three functions of the system carry it, of which Apple
//! documents one and calls it deprecated; each is looked up when it is needed, and where one is
//! missing nothing starts. What still has to be measured is behind a function of its own, named
//! after the program in docs/PORT.md section 11 that answers it (`m1_…`, `m2_…`).
//!
//! - In the main process: `program` (who may change the worker's program), `spawn` (starting,
//!   watching and ending a worker) and `inspect` (the system's word on its lock).
//! - In the worker: `hygiene`, then `lock`, which uses `parent`, `profile` and `tries`.

mod error;
#[path = "../unix/folder.rs"]
mod folder;
mod hygiene;
mod inspect;
mod lock;
mod parent;
mod profile;
mod program;
mod raw;
mod spawn;
mod tries;
mod watch;

pub use error::Error;
pub(crate) use folder::{open_folder, received_folder};
pub(crate) use hygiene::hygiene;
pub(crate) use lock::{lock, support};
pub use program::WorkerProgram;
pub(crate) use spawn::{Worker, start};
