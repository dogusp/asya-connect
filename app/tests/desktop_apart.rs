//! Windows and macOS: which start is Asya Connect, handing over, and giving up what says so, in a folder
//! and under a name of the test's own, so that the user's Asya Connect hears nothing of it. On Linux
//! `tests/desktop.rs`, on a bus of its own.

#![cfg(not(target_os = "linux"))]

mod common;

use std::path::Path;
use std::time::Duration;

use asya_connect::desktop::{self, Desktop, Place, Start, StartOptions};
use asya_connect_platform::appearance::{ColorScheme, Contrast, Theme};
use asya_connect_platform::instance::{
    ActivationRequest, ClaimOptions, PlatformData, Request, UntrustedLink,
};
use common::TestResult;
use common::window::follow;

/// How long a test waits for something that should come at once.
const PROMPTLY: Duration = Duration::from_secs(10);

type AnyResult<T> = Result<T, Box<dyn std::error::Error>>;

fn options(state: &Path, name: &str) -> StartOptions {
    StartOptions {
        // Other runs of these tests at the same time are apart from this one too.
        place: Place::separate(
            state.to_owned(),
            format!("test{name}{}", std::process::id()),
        ),
        appearance_timeout: PROMPTLY,
        claim: ClaimOptions::default(),
    }
}

fn request(request: Request) -> ActivationRequest {
    ActivationRequest {
        request,
        platform_data: PlatformData::default(),
    }
}

/// A short path: a socket is made in it on a Mac.
fn folder() -> std::io::Result<tempfile::TempDir> {
    let mut folder = tempfile::Builder::new();
    folder.prefix("asyc-");
    if cfg!(target_os = "macos") {
        folder.tempdir_in("/private/tmp")
    } else {
        folder.tempdir()
    }
}

async fn run(options: &StartOptions) -> AnyResult<Desktop> {
    match desktop::start(&request(Request::Activate), options).await? {
        Start::Run(desktop) => Ok(desktop),
        Start::Forwarded => Err("the start did not become Asya Connect".into()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_start_hands_its_link_over_and_the_next_one_takes_the_place() -> TestResult {
    let state = folder()?;
    let options = options(state.path(), "handover");
    let first = run(&options).await?;
    assert!(first.is_instance());
    let (following, _looks, mut requests) = follow(first);

    let asked = request(Request::Open(vec![UntrustedLink::new(
        "ssh://host.example",
    )?]));
    let second = desktop::start(&asked, &options).await?;
    assert!(matches!(second, Start::Forwarded));
    let heard = tokio::time::timeout(PROMPTLY, requests.recv()).await?;
    assert_eq!(heard.map(|heard| heard.request), Some(asked.request));

    tokio::time::timeout(PROMPTLY, following.stop()).await?;
    assert!(run(&options).await?.is_instance());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_toolkit_says_of_the_look_reaches_the_window() -> TestResult {
    let state = folder()?;
    let desktop = run(&options(state.path(), "look")).await?;
    assert_eq!(desktop.theme(), Theme::DEFAULT);
    let feed = desktop.look_feed().ok_or("no place for the look")?;
    let (following, mut looks, _requests) = follow(desktop);
    feed.set(Some(ColorScheme::Light), Some(Contrast::High));
    let look = tokio::time::timeout(PROMPTLY, looks.recv())
        .await?
        .ok_or("the window heard nothing")?;
    assert_eq!(look.theme(), Theme::Light);
    assert_eq!(look.contrast, Contrast::High);
    tokio::time::timeout(PROMPTLY, following.stop()).await?;
    Ok(())
}
