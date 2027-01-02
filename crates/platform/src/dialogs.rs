//! The dialogs helper of Windows, `asya-connect-dialogs`: what it is asked and what it answers, and
//! both ends of that conversation.
//!
//! Showing a file dialog, or opening a link, loads other makers' code into the process that does it
//! (shell extensions). In the main process that code would sit beside the open vault. So a small
//! program of its own does it: **it is not confined** (the user chooses among all their files), it
//! gets no secret, it is started for one dialog and ends after it, and **its answer is believed no more
//! than a server's**: bounded, decoded and checked here, by the main process.
//!
//! Nothing here depends on Windows, so the conversation is tested and fuzzed everywhere.

use std::time::Duration;

use asya_connect_ipc::{
    AsyncHelperClient, BoundedString, BoundedVec, Channel, Error, HelperEndpoint, HelperMessage,
};
use serde::{Deserialize, Serialize};

use crate::desktop::{DesktopError, DesktopFailure};
use crate::values::{
    ChooserKind, ChosenFiles, FileChooserRequest, MAX_CHOSEN_FILES, MAX_PATH_LEN, OpenLinkRequest,
    ParentWindow, PortalPath, ValueError,
};
use crate::wire_values::{WireChooser, WireOpenLink, bounded, bounded_vec};

pub mod words;

/// The version of these messages.
pub const PROTOCOL_VERSION: u32 = 1;

/// How long the helper may take from its start to its answer to the handshake. Windows may look a new
/// program over first.
const HANDSHAKE: Duration = Duration::from_secs(20);

/// What the helper's process ends with.
pub mod exit_code {
    /// It answered.
    pub const SUCCESS: u8 = 0;
    /// It was not started by Asya Connect (`EX_USAGE` of `sysexits.h`).
    pub const USAGE: u8 = 64;
    /// The conversation failed.
    pub const FAILED: u8 = 70;
}

/// What the helper is asked to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialogRequest {
    /// A file chooser.
    Choose(FileChooserRequest),
    /// A link in the user's browser.
    OpenLink(OpenLinkRequest),
}

/// What came of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialogAnswer {
    /// The user chose these.
    Files(ChosenFiles),
    /// The user dismissed the file chooser.
    Dismissed,
    /// The link was opened.
    Done,
    /// It did not work, and what Windows calls it (an `HRESULT`).
    Failed(DesktopFailure, i32),
}

/// To the helper.
#[derive(Debug, Serialize, Deserialize)]
enum ToDialogs {
    Choose {
        chooser: WireChooser,
        owner: Option<u32>,
    },
    OpenLink {
        link: WireOpenLink,
        owner: Option<u32>,
    },
}

impl HelperMessage for ToDialogs {
    fn name(&self) -> &'static str {
        match self {
            Self::Choose { .. } => "Choose",
            Self::OpenLink { .. } => "OpenLink",
        }
    }
}

/// From the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum FromDialogs {
    Files(BoundedVec<BoundedString<MAX_PATH_LEN>, MAX_CHOSEN_FILES>),
    Dismissed,
    Done,
    Failed { failure: DesktopFailure, code: i32 },
}

impl HelperMessage for FromDialogs {
    fn name(&self) -> &'static str {
        match self {
            Self::Files(_) => "Files",
            Self::Dismissed => "Dismissed",
            Self::Done => "Done",
            Self::Failed { .. } => "Failed",
        }
    }
}

impl From<&DialogRequest> for ToDialogs {
    fn from(request: &DialogRequest) -> Self {
        let owner = |parent: Option<&ParentWindow>| {
            parent
                .and_then(ParentWindow::windows_handle)
                .map(std::num::NonZeroU32::get)
        };
        match request {
            DialogRequest::Choose(request) => Self::Choose {
                chooser: request.into(),
                owner: owner(request.parent()),
            },
            DialogRequest::OpenLink(request) => Self::OpenLink {
                link: request.into(),
                owner: owner(request.parent()),
            },
        }
    }
}

impl ToDialogs {
    fn check(self) -> Result<DialogRequest, ValueError> {
        // The 32 bits go back as they came; `windows` takes them apart again.
        let window = |owner: u32| ParentWindow::windows(owner.cast_signed() as isize);
        Ok(match self {
            Self::Choose { chooser, owner } => {
                let mut request = chooser.check()?;
                if let Some(owner) = owner {
                    request = request.with_parent(window(owner)?);
                }
                DialogRequest::Choose(request)
            }
            Self::OpenLink { link, owner } => {
                let mut request = link.check()?;
                if let Some(owner) = owner {
                    request = request.with_parent(window(owner)?);
                }
                DialogRequest::OpenLink(request)
            }
        })
    }
}

impl From<&DialogAnswer> for FromDialogs {
    fn from(answer: &DialogAnswer) -> Self {
        match answer {
            DialogAnswer::Files(files) => Self::Files(bounded_vec(
                files.paths().iter().map(|p| bounded(p.as_str())).collect(),
            )),
            DialogAnswer::Dismissed => Self::Dismissed,
            DialogAnswer::Done => Self::Done,
            DialogAnswer::Failed(failure, code) => Self::Failed {
                failure: *failure,
                code: *code,
            },
        }
    }
}

impl FromDialogs {
    /// The answer to what was asked: files only for a chooser of `kind`, and only as many as that one
    /// gives; `Done` only for a link (`None`).
    fn check(self, kind: Option<ChooserKind>) -> Result<Option<ChosenFiles>, DesktopError> {
        let invalid = || DesktopError::from(DesktopFailure::InvalidAnswer);
        match (self, kind) {
            (Self::Files(paths), Some(kind)) => {
                let paths = paths
                    .into_inner()
                    .into_iter()
                    .map(|path| PortalPath::new(path.into_inner()))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| invalid())?;
                ChosenFiles::new(kind, paths)
                    .map(Some)
                    .map_err(|_| invalid())
            }
            (Self::Dismissed, Some(_)) | (Self::Done, None) => Ok(None),
            (Self::Failed { failure, code }, _) => {
                Err(DesktopError::with_code(failure, i64::from(code)))
            }
            (Self::Files(_) | Self::Dismissed, None) | (Self::Done, Some(_)) => Err(invalid()),
        }
    }
}

/// The main process's side: asks one thing and waits for the answer. Files for a chooser, `None` when
/// it was dismissed or a link was opened.
pub(crate) async fn ask(
    channel: Channel,
    request: &DialogRequest,
) -> Result<Option<ChosenFiles>, DesktopError> {
    let kind = match request {
        DialogRequest::Choose(request) => Some(request.kind()),
        DialogRequest::OpenLink(_) => None,
    };
    let client = AsyncHelperClient::<ToDialogs, FromDialogs>::handshake(
        channel,
        PROTOCOL_VERSION,
        HANDSHAKE,
    )
    .await
    .map_err(broken)?;
    client.send(&request.into()).map_err(broken)?;
    client.recv().await.map_err(broken)?.check(kind)
}

/// What a broken conversation means to the user.
fn broken(error: Error) -> DesktopError {
    match error {
        Error::Closed | Error::VersionMismatch { .. } => DesktopFailure::NotStarted,
        Error::Timeout => DesktopFailure::TimedOut,
        Error::Io(_) | Error::NoRuntime => DesktopFailure::Failed,
        _ => DesktopFailure::InvalidAnswer,
    }
    .into()
}

/// The helper's side: takes one request from `channel`, has `show` do it, answers, and waits until the
/// main process has read that.
///
/// # Errors
///
/// The channel's, and [`Error::Unexpected`] for a request that breaks the rules of
/// [`crate::values`]. The helper then ends without showing anything.
pub fn serve(
    channel: Channel,
    show: impl FnOnce(&DialogRequest) -> DialogAnswer,
) -> Result<(), Error> {
    let endpoint = HelperEndpoint::<ToDialogs, FromDialogs>::handshake(channel, PROTOCOL_VERSION)?;
    let request = endpoint.recv()?.check().map_err(|_| Error::Unexpected {
        expected: "a request within the limits",
        actual: "another one",
    })?;
    let answer = show(&request);
    endpoint.send(&(&answer).into())?;
    match endpoint.recv() {
        // It closes its end when it has the answer. There is no second request.
        Err(Error::Closed) | Ok(_) => Ok(()),
        Err(error) => Err(error),
    }
}

/// What the main process does with one message of the helper. For the fuzz target; never panics, and
/// what is accepted keeps the promises of [`ChosenFiles`].
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_answer(bytes: &[u8]) -> Result<(), &'static str> {
    let Ok(message) = FromDialogs::decode(bytes) else {
        return Ok(());
    };
    let encoded = message
        .encode()
        .map_err(|_| "a decoded message does not encode")?;
    if FromDialogs::decode(&encoded).ok().as_ref() != Some(&message) {
        return Err("a decoded message does not round-trip");
    }
    for kind in [
        None,
        Some(ChooserKind::OpenFile),
        Some(ChooserKind::OpenFiles),
        Some(ChooserKind::OpenFolder),
        Some(ChooserKind::SaveFile),
    ] {
        let Ok(Some(files)) = message.clone().check(kind) else {
            continue;
        };
        let most = if kind == Some(ChooserKind::OpenFiles) {
            MAX_CHOSEN_FILES
        } else {
            1
        };
        if kind.is_none() || files.paths().is_empty() || files.paths().len() > most {
            return Err("an accepted answer holds a number of paths its kind refuses");
        }
        for path in files.paths() {
            if PortalPath::new(path.as_str()).is_err() {
                return Err("an accepted path is not one");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::values::{FileFilter, FilterPattern, WebLink};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A file on this system.
    const FILE: &str = if cfg!(windows) {
        r"C:\made\up.rdp"
    } else {
        "/made/up.rdp"
    };

    /// What comes of `request` when the helper, on a thread of its own, answers `answer`.
    async fn talk(
        request: DialogRequest,
        answer: DialogAnswer,
    ) -> Result<(DialogRequest, Result<Option<ChosenFiles>, DesktopError>), Error> {
        let (main, helper) = Channel::pair()?;
        let helper = helper.into_channel()?;
        let (sender, seen) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            serve(helper, |request| {
                let _ = sender.send(request.clone());
                answer
            })
        });
        let result = ask(main, &request).await;
        let seen = seen.await.map_err(|_| Error::Closed)?;
        thread.join().map_err(|_| Error::Closed)??;
        Ok((seen, result))
    }

    fn chooser(kind: ChooserKind) -> Result<DialogRequest, ValueError> {
        Ok(DialogRequest::Choose(
            FileChooserRequest::new(kind, "Import connections")?
                .with_accept_label("_Import")?
                .with_filter(FileFilter::new(
                    "Remote Desktop",
                    vec![FilterPattern::glob("*.rdp")?],
                )?)?
                .with_parent(ParentWindow::windows(0x1_0203)?),
        ))
    }

    #[tokio::test]
    async fn a_request_arrives_whole_and_its_files_come_back() -> TestResult {
        let request = chooser(ChooserKind::OpenFile)?;
        let files = ChosenFiles::new(ChooserKind::OpenFile, vec![PortalPath::new(FILE)?])?;
        let (seen, result) = talk(request.clone(), DialogAnswer::Files(files.clone())).await?;
        assert_eq!(seen, request);
        assert_eq!(result, Ok(Some(files)));
        let (_, result) = talk(request, DialogAnswer::Dismissed).await?;
        assert_eq!(result, Ok(None));
        Ok(())
    }

    #[tokio::test]
    async fn a_link_is_opened_or_refused() -> TestResult {
        let link = WebLink::new("https://login.example.org/authorize?state=x")?;
        let request = DialogRequest::OpenLink(OpenLinkRequest::new(link));
        let (seen, result) = talk(request.clone(), DialogAnswer::Done).await?;
        assert_eq!((seen, result), (request.clone(), Ok(None)));
        let refused = DialogAnswer::Failed(DesktopFailure::Denied, 5);
        let (_, result) = talk(request, refused).await?;
        assert_eq!(
            result.map_err(|error| error.failure),
            Err(DesktopFailure::Denied)
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_helper_that_ends_is_reported() -> TestResult {
        let (main, helper) = Channel::pair()?;
        drop(helper);
        let result = ask(main, &chooser(ChooserKind::OpenFile)?).await;
        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn an_answer_is_believed_only_as_far_as_it_was_asked_for() {
        let files = |paths: &[&str]| {
            FromDialogs::Files(bounded_vec(paths.iter().map(|p| bounded(p)).collect()))
        };
        let invalid = Err(DesktopFailure::InvalidAnswer);
        let one = Some(ChooserKind::OpenFile);
        for (answer, kind) in [
            (files(&[FILE]), None),
            (files(&[FILE, FILE]), one),
            (files(&[]), one),
            (files(&["relative"]), one),
            (files(&[&format!("{FILE}\u{202e}")]), one),
            (FromDialogs::Done, one),
            (FromDialogs::Dismissed, None),
        ] {
            let checked = answer.clone().check(kind).map_err(|error| error.failure);
            assert_eq!(checked, invalid, "{answer:?}");
        }
    }

    #[test]
    fn a_request_outside_the_rules_is_not_shown() -> TestResult {
        let request = ToDialogs::from(&DialogRequest::OpenLink(OpenLinkRequest::new(
            WebLink::new("https://example.org/")?,
        )));
        let bytes = request.encode()?;
        // The same length, another scheme: what the helper never opens.
        let hostile: Vec<u8> = String::from_utf8_lossy(&bytes)
            .replace("https", "httpx")
            .into_bytes();
        assert_eq!(hostile.len(), bytes.len());
        assert!(ToDialogs::decode(&hostile)?.check().is_err());
        Ok(())
    }
}
