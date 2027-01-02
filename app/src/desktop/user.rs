//! Windows and macOS: where the running Asya Connect is found. There is no bus to name; the system knows
//! the user.

use std::path::PathBuf;

use asya_connect_fs::Folders;
use asya_connect_platform::PlatformContext;

use super::Cause;

/// Which Asya Connect a start belongs to: the user's, or one apart from it for tests.
#[derive(Debug, Clone, Default)]
pub struct Place {
    separate: Option<(PathBuf, String)>,
}

impl Place {
    /// Apart from the user's: with its own folder for what it keeps, and known by `name`, letters and
    /// digits only.
    #[must_use]
    pub fn separate(state: PathBuf, name: impl Into<String>) -> Self {
        Self {
            separate: Some((state, name.into())),
        }
    }
}

pub(super) async fn context(place: &Place) -> Result<PlatformContext, Cause> {
    Ok(match &place.separate {
        Some((state, name)) => PlatformContext::separate(state, name).await?,
        None => {
            let folders = Folders::of_user().ok_or("the system names no home folder")?;
            PlatformContext::of_user(&folders.state).await?
        }
    })
}
