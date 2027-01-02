//! Windows and macOS: the user's own store, under names of this run.

use std::path::Path;

use asya_connect_platform::PlatformContext;

/// Always there.
pub(crate) async fn context(state: &Path) -> Option<PlatformContext> {
    let name = format!("Test{}", std::process::id());
    let context = PlatformContext::separate(state, &name).await;
    Some(context.unwrap())
}
