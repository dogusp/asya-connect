//! Windows and macOS: a credential store under a name of the tests' own, in which these tests keep nothing.

use asya_connect_platform::PlatformContext;

use super::AnyResult;

pub(super) struct Apart(tempfile::TempDir);

impl Apart {
    pub(super) fn start() -> AnyResult<Self> {
        Ok(Self(tempfile::tempdir()?))
    }

    pub(super) async fn context(&self) -> AnyResult<PlatformContext> {
        let name = format!("testvault{}", std::process::id());
        Ok(PlatformContext::separate(self.0.path(), &name).await?)
    }
}
