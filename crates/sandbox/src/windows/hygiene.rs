//! What a worker does for itself before anything else: no dialog when it crashes, and none of its
//! memory in the system's crash reports.
//!
//! Debuggers and memory dumps are kept out from the first instruction on, by the access lists the
//! worker is started with (`spawn`). What an administrator can still set up, docs/PORT.md section
//! 10 says.

use super::raw;
use crate::ProcessError;

/// See [`hygiene`](crate::hygiene).
pub(crate) fn hygiene() -> Result<(), ProcessError> {
    raw::no_error_dialogs();
    raw::no_memory_in_reports().map_err(|source| ProcessError::Hygiene {
        step: "keeping its memory out of crash reports",
        source,
    })
}
