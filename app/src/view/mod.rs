//! What the interface shows, decided in plain Rust and tested without Qt (the `cxx-qt-bridge`
//! skill: each bridge object copies a view into its properties and sends what the view returns).

pub mod appearance;
pub mod asks;
pub mod isolation;
pub mod keys;
pub mod message;
pub mod rowdiff;
pub mod security;
pub mod shell;
pub mod snapshot;
pub mod tree;
pub mod vault;
pub mod when;
