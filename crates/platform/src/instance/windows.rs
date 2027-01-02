//! Windows: who made the first pipe of our name is the instance.
//!
//! The name holds the user and the session, so two people at one computer, or one who is signed in
//! twice, have an Asya Connect each. The pipe takes only programs of the user on this computer.
//!
//! **Any program of the user can make a pipe of that name first.** A start therefore looks at who
//! serves the pipe before it says anything: the pipe and the process must be the user's, and the process
//! must run the same program file. If that is not so, or a pipe is always busy so that nobody can look,
//! nothing is sent, and Asya Connect starts all the same, with a warning
//! ([`InstanceError::may_run_alone`]). That look raises the bar and is no boundary: a program of the
//! user could run our program file and put its own code into it.
//!
//! The pipe is opened so that its server can learn who we are and never act as us
//! (`SECURITY_IDENTIFICATION`).

use std::io;
use std::os::windows::io::AsHandle as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer};
use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY};
use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;

use super::direct::{Listener, Place, Service, settle};
use super::{
    Accepting, ActivationRequest, Claim, ClaimOptions, InstanceError, Primary, REQUEST_QUEUE_LEN,
};
use crate::APP_ID;
use crate::context::Context;
use crate::raw::{self, OtherProcess};

pub(super) const MAY_RUN_ALONE: bool = true;

pub(super) type Server = Service;

/// See [`super::claim`].
pub(super) async fn claim(
    context: &Context,
    request: &ActivationRequest,
    options: &ClaimOptions,
) -> Result<Claim, InstanceError> {
    let place = Pipe {
        name: format!(
            r"\\.\pipe\{APP_ID}{}-{}-{}",
            context.suffix, context.user, context.session
        ),
        user: Arc::clone(&context.user),
    };
    let Some(pipes) = settle(&place, request, options.forward_timeout).await? else {
        return Ok(Claim::Forwarded);
    };
    let (sender, events) = mpsc::channel(REQUEST_QUEUE_LEN);
    let accepting: Accepting = Arc::new(Mutex::new(Some(sender.clone())));
    Ok(Claim::Primary(Primary {
        server: Some(Service::start(pipes, Arc::clone(&accepting), sender)),
        accepting,
        events,
    }))
}

#[derive(Debug, Clone)]
struct Pipe {
    name: String,
    user: Arc<str>,
}

impl Place for Pipe {
    type Mine = Pipes;
    type Stream = NamedPipeClient;

    async fn own(&self) -> Result<Option<Pipes>, InstanceError> {
        match raw::user_pipe(&self.name, &self.user, true) {
            Ok(pipe) => Ok(Some(Pipes {
                place: self.clone(),
                waiting: Some(pipe),
            })),
            // How Windows says that the name is taken.
            Err(error) if is(&error, ERROR_ACCESS_DENIED) || is(&error, ERROR_PIPE_BUSY) => {
                Ok(None)
            }
            Err(error) => Err(InstanceError::system(error)),
        }
    }

    async fn reach(&self) -> Result<Option<NamedPipeClient>, InstanceError> {
        let pipe = match ClientOptions::new()
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&self.name)
        {
            Ok(pipe) => pipe,
            // A pipe of ours lets the user in; this one is somebody else's.
            Err(error) if is(&error, ERROR_ACCESS_DENIED) => {
                return Err(InstanceError::NameHeldByOther);
            }
            // Gone again, or serving others at this moment.
            Err(_) => return Ok(None),
        };
        let Ok(id) = raw::pipe_server(pipe.as_handle()) else {
            return Ok(None);
        };
        match self.is_asya_connect(id) {
            Ok(true) => {}
            Ok(false) => return Err(InstanceError::NameHeldByAnotherProgram { pid: id }),
            // It may not be asked, so it is not ours: ours lets the user ask.
            Err(error) if is(&error, ERROR_ACCESS_DENIED) => {
                return Err(InstanceError::NameHeldByAnotherProgram { pid: id });
            }
            Err(_) => return Ok(None),
        }
        // The number may belong to another process by now than the one that made the pipe. Who made it is
        // written at the pipe itself.
        match raw::pipe_owner(pipe.as_handle()) {
            Ok(owner) if *owner == *self.user => {}
            Ok(_) => return Err(InstanceError::NameHeldByAnotherProgram { pid: id }),
            Err(_) => return Ok(None),
        }
        // The user just started this process, so it may come to the front, and may pass that on. If
        // not, the window's button blinks instead.
        let _ = raw::allow_foreground(id);
        Ok(Some(pipe))
    }

    /// Any program can make a pipe of this name.
    fn never_reached(_waited: Duration) -> InstanceError {
        InstanceError::NameHeldByOther
    }
}

impl Pipe {
    fn is_asya_connect(&self, id: u32) -> io::Result<bool> {
        let process = OtherProcess::open(id)?;
        Ok(process.user()? == *self.user
            && raw::same_path(&process.program()?, &raw::own_program()?))
    }
}

fn is(error: &io::Error, code: u32) -> bool {
    error.raw_os_error() == Some(code.cast_signed())
}

/// The pipes of the instance: as long as one is there, nobody else can make the first.
#[derive(Debug)]
pub(super) struct Pipes {
    place: Pipe,
    /// The one that waits for the next start.
    waiting: Option<NamedPipeServer>,
}

impl Listener for Pipes {
    type Stream = NamedPipeServer;

    async fn accept(&mut self) -> io::Result<NamedPipeServer> {
        let next = || raw::user_pipe(&self.place.name, &self.place.user, false);
        let waiting = match &mut self.waiting {
            Some(waiting) => waiting,
            none => none.insert(next()?),
        };
        if let Err(error) = waiting.connect().await {
            // Free for the next one; the name stays ours meanwhile.
            waiting.disconnect()?;
            return Err(error);
        }
        // The next one waits before this one is served, so there is always one. If it cannot be made,
        // that is tried again at the next call, while this one still holds the name.
        let following = next().ok();
        std::mem::replace(&mut self.waiting, following)
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{InstanceEvent, PlatformData, Request};
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A context whose names nobody else has.
    fn context(name: &str) -> Result<Context, io::Error> {
        Ok(Context {
            user: raw::own_user()?.into(),
            session: raw::own_session()?,
            suffix: format!("-test{}{name}", std::process::id()).into(),
        })
    }

    fn activate() -> ActivationRequest {
        ActivationRequest {
            request: Request::Activate,
            platform_data: PlatformData::default(),
        }
    }

    fn short() -> ClaimOptions {
        ClaimOptions::default().with_forward_timeout(Duration::from_secs(2))
    }

    #[tokio::test]
    async fn the_second_start_hands_over_and_the_third_follows_a_release() -> TestResult {
        let context = context("a")?;
        let Claim::Primary(mut first) = claim(&context, &activate(), &short()).await? else {
            return Err("the first start is not the instance".into());
        };
        let second = claim(&context, &activate(), &short()).await?;
        assert!(matches!(second, Claim::Forwarded), "{second:?}");
        assert_eq!(
            first.next_event().await,
            Some(InstanceEvent::Request(activate()))
        );
        assert!(first.release().await?.is_empty());
        let third = claim(&context, &activate(), &short()).await?;
        assert!(matches!(third, Claim::Primary(_)), "{third:?}");
        Ok(())
    }

    #[tokio::test]
    async fn a_server_that_says_nothing_is_reported() -> TestResult {
        let context = context("b")?;
        let name = format!(
            r"\\.\pipe\{APP_ID}{}-{}-{}",
            context.suffix, context.user, context.session
        );
        let _hangs = raw::user_pipe(&name, &context.user, true)?;
        let result = claim(&context, &activate(), &short()).await;
        assert!(matches!(result, Err(InstanceError::NotResponding { .. })));
        Ok(())
    }

    #[tokio::test]
    async fn a_pipe_that_is_always_busy_does_not_keep_us_from_starting() -> TestResult {
        let context = context("c")?;
        let name = format!(
            r"\\.\pipe\{APP_ID}{}-{}-{}",
            context.suffix, context.user, context.session
        );
        let _server = raw::user_pipe(&name, &context.user, true)?;
        // Its only end is taken, and stays so: nobody can look who it is.
        let _taken = ClientOptions::new().open(&name)?;
        let error = claim(&context, &activate(), &short()).await.map(|_| ());
        let Err(error) = error else {
            return Err("a request was handed to a pipe that is busy".into());
        };
        assert!(matches!(error, InstanceError::NameHeldByOther), "{error:?}");
        assert!(error.may_run_alone());
        Ok(())
    }

    #[test]
    fn another_program_is_told_from_ours() -> TestResult {
        let pipe = Pipe {
            name: String::new(),
            user: raw::own_user()?.into(),
        };
        assert!(pipe.is_asya_connect(std::process::id())?);
        let mut other = std::process::Command::new("cmd.exe")
            .args(["/c", "pause"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()?;
        let ours = pipe.is_asya_connect(other.id());
        other.kill()?;
        other.wait()?;
        assert!(!ours?);
        Ok(())
    }
}
