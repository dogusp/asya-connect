//! Windows: an AppContainer, a restricted token, a job and mitigation policies (docs/PORT.md
//! section 3.2).
//!
//! Most of the lock is there before the worker's first instruction: the main process starts it in
//! it. What is left for the worker is to give up the better token its first thread needs to load
//! the program, and to find out whether everything is as it must be.
//!
//! **Nothing of this has been measured yet.** What rests on measurement W1
//! (`research/p1/windows-lock`) is behind a function of its own, named `w1_...`.
//!
//! - In the main process: `program` (who may change the programs that are started), `made` (the container
//!   and the two tokens, made once), `spawn` (starting, watching and ending a worker) and
//!   `inspect` (the system's word on its lock).
//! - In the worker: `hygiene`, then `lock`, which uses `tries`.
//! - Both: `parts` (what belongs to the lock) and `raw` (the system's calls).
//!
//! A worker finds its channel in its last argument, `--channel=<number>`: the value of the one
//! handle it inherited. It gets no folder; the main process opens files for it (docs/PORT.md 3.3).

mod command_line;
mod error;
mod folder;
mod hygiene;
mod inspect;
mod lock;
mod made;
mod parts;
mod program;
mod raw;
mod spawn;
mod tries;

pub use error::Error;
pub(crate) use folder::{open_folder, received_folder};
pub(crate) use hygiene::hygiene;
pub(crate) use lock::{lock, support};
pub use program::{UnconfinedProgram, WorkerProgram};
pub(crate) use spawn::{Worker, start};
