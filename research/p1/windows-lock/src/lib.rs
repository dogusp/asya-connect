//! The lock of a Windows worker as docs/PORT.md section 3.2 describes it, in the order written there:
//! what the main process makes (`container`, `token`, `spawn`), what the worker does (`lock`), and the
//! channel between them (`pipe`). The other measurements of P1 on Windows use it too.
#![cfg(windows)]

pub mod container;
pub mod csrss;
pub mod handles;
pub mod layers;
pub mod lock;
pub mod pipe;
pub mod rights;
pub mod spawn;
pub mod token;
pub mod win;
