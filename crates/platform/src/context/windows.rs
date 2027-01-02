//! Windows: the user and their session.

use std::path::Path;
use std::sync::Arc;

use super::Cause;
use crate::raw;

#[derive(Debug, Clone)]
pub(crate) struct Context {
    /// The user's security identifier, as text (`S-1-5-21-…`).
    pub(crate) user: Arc<str>,
    /// The number of the user's session: two people, or one who is signed in twice, have two.
    pub(crate) session: u32,
    /// What a separate run has behind every name, a hyphen first; empty for the user's own.
    pub(crate) suffix: Arc<str>,
}

impl Context {
    pub(super) async fn open(_state: &Path, name: Option<&str>) -> Result<Self, Cause> {
        Ok(Self {
            user: raw::own_user()?.into(),
            session: raw::own_session()?,
            suffix: name
                .map_or_else(String::new, |name| format!("-{name}"))
                .into(),
        })
    }
}
