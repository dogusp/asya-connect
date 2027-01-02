//! The program on the desktop (`asya_connect::desktop`) against a private session bus: settling
//! which start is Asya Connect, delivering later starts' requests and the desktop's theme to the
//! window, and giving the name up when the window closes or goes away. Linux; on the other systems
//! `tests/desktop_apart.rs`.

#![cfg(target_os = "linux")]

mod common;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use asya_connect::desktop::{self, NoWindow, Place, Start, StartOptions};
use asya_connect_platform::appearance::Theme;
use asya_connect_platform::instance::{
    APPLICATION_INTERFACE, ActivationRequest, ClaimOptions, PlatformData, Request,
};
use asya_connect_platform::session_lock::LockHeard;
use asya_connect_platform::values::{NotificationKey, NotificationTopic};
use asya_connect_platform::{APP_ID, BusAddress, OBJECT_PATH};
use common::window::{Lock, follow, follow_all, no_vault};
use common::{PrivateBus, TestResult};
use tokio::sync::mpsc;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedVariant, Variant};

/// How long a test waits for something that should come at once.
const PROMPTLY: Duration = Duration::from_secs(10);

type AnyResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Without the worker's program, and so without the portal helper, which most of this is not about.
fn options(bus: &PrivateBus) -> StartOptions {
    options_with(
        bus,
        Path::new("/nonexistent/asya-connect-worker").to_owned(),
    )
}

fn options_with(bus: &PrivateBus, worker: PathBuf) -> StartOptions {
    StartOptions {
        place: Place::on_bus(BusAddress::Address(bus.address().to_owned()), Some(worker)),
        appearance_timeout: PROMPTLY,
        claim: ClaimOptions::default(),
    }
}

fn activate(token: Option<&str>) -> ActivationRequest {
    ActivationRequest {
        request: Request::Activate,
        platform_data: PlatformData {
            activation_token: token.map(str::to_owned),
            startup_id: None,
        },
    }
}

async fn run(bus: &PrivateBus) -> AnyResult<desktop::Desktop> {
    match desktop::start(&activate(None), &options(bus)).await? {
        Start::Run(desktop) => Ok(desktop),
        Start::Forwarded => Err("the start did not become Asya Connect".into()),
    }
}

/// The worker's program, which the portal helper is: Cargo puts it beside Asya Connect's.
fn worker() -> AnyResult<PathBuf> {
    let worker =
        Path::new(env!("CARGO_BIN_EXE_asya-connect")).with_file_name("asya-connect-worker");
    if !worker.is_file() {
        return Err("build the worker first: cargo build -p asya-connect-worker".into());
    }
    Ok(worker)
}

async fn run_with_helper(bus: &PrivateBus) -> AnyResult<desktop::Desktop> {
    match desktop::start(&activate(None), &options_with(bus, worker()?)).await? {
        Start::Run(desktop) => Ok(desktop),
        Start::Forwarded => Err("the start did not become Asya Connect".into()),
    }
}

async fn received<T>(rx: &mut mpsc::UnboundedReceiver<T>) -> AnyResult<T> {
    tokio::time::timeout(PROMPTLY, rx.recv())
        .await?
        .ok_or_else(|| "the channel closed".into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_start_reaches_the_window_with_its_token() -> TestResult {
    let bus = PrivateBus::start()?;
    let first = run(&bus).await?;
    assert!(first.is_instance());
    let (following, _looks, mut requests) = follow(first);

    let second = desktop::start(&activate(Some("token-1")), &options(&bus)).await?;
    assert!(matches!(second, Start::Forwarded));
    let request = received(&mut requests).await?;
    assert_eq!(request.request, Request::Activate);
    assert_eq!(
        request.platform_data.activation_token.as_deref(),
        Some("token-1")
    );

    tokio::time::timeout(PROMPTLY, following.stop()).await?;
    Ok(())
}

// One thread: after `quit()` nothing else of the first instance runs before the second start
// asks, so the start can only become the instance if `quit()` itself stopped accepting.
#[tokio::test(flavor = "current_thread")]
async fn closing_the_window_hands_the_name_to_the_next_start_once_all_is_written() -> TestResult {
    let bus = PrivateBus::start()?;
    let (following, _looks, mut requests) = follow(run(&bus).await?);

    // The window accepted its close: from now on a start waits, as long as this one still writes.
    following.quitter().quit();
    let (asked, later) = (activate(None), options(&bus));
    let mut next = std::pin::pin!(desktop::start(&asked, &later));
    assert!(
        tokio::time::timeout(Duration::from_secs(1), &mut next)
            .await
            .is_err(),
        "the next start did not wait for the one that is quitting"
    );
    // Written: the name is given up, and the one that waits becomes Asya Connect.
    let (stopped, next) = tokio::join!(
        tokio::time::timeout(PROMPTLY, following.stop()),
        tokio::time::timeout(PROMPTLY, next),
    );
    stopped?;
    match next?? {
        Start::Run(next) => assert!(next.is_instance()),
        Start::Forwarded => {
            return Err("a start was handed to an Asya Connect that is quitting".into());
        }
    }
    assert!(
        requests.try_recv().is_err(),
        "no request reached the closing window"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_after_the_window_closed_gives_the_name_up() -> TestResult {
    let bus = PrivateBus::start()?;
    let (following, _looks, _requests) = follow(run(&bus).await?);
    tokio::time::timeout(PROMPTLY, following.stop()).await?;
    assert!(run(&bus).await?.is_instance());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_window_that_is_gone_ends_the_instance() -> TestResult {
    let bus = PrivateBus::start()?;
    let first = run(&bus).await?;
    // The window takes nothing: it has gone.
    let runtime = tokio::runtime::Handle::current();
    let following = first.follow(&runtime, Arc::new(NoWindow), || None, no_vault());
    // Handed over, then the instance gives the name up instead of serving a dead window.
    let second = desktop::start(&activate(None), &options(&bus)).await?;
    assert!(matches!(second, Start::Forwarded));
    tokio::time::timeout(PROMPTLY, following.stop()).await?;
    assert!(run(&bus).await?.is_instance());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signal_during_the_start_sends_nothing_to_the_running_asya_connect() -> TestResult {
    let bus = PrivateBus::start()?;
    let (following, _looks, mut requests) = follow(run(&bus).await?);

    let quit_first =
        desktop::start_unless(&activate(None), &options(&bus), std::future::ready(())).await?;
    assert!(quit_first.is_none());
    // Without a signal the same start is handed over, and that request is the only one.
    let forwarded =
        desktop::start_unless(&activate(None), &options(&bus), std::future::pending()).await?;
    assert!(matches!(forwarded, Some(Start::Forwarded)));
    received(&mut requests).await?;
    assert!(
        requests.try_recv().is_err(),
        "the quitting start sent a request"
    );

    tokio::time::timeout(PROMPTLY, following.stop()).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_session_bus_asya_connect_runs_alone_with_the_default_look() -> TestResult {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let options = StartOptions {
        place: Place::on_bus(
            BusAddress::Address(format!("unix:path={}", dir.path().join("none").display())),
            None,
        ),
        ..StartOptions::default()
    };
    let Start::Run(desktop) = desktop::start(&activate(None), &options).await? else {
        return Err("a start without a bus cannot be forwarded".into());
    };
    assert!(!desktop.is_instance());
    assert_eq!(desktop.theme(), Theme::DEFAULT);
    let (following, _looks, _requests) = follow(desktop);
    tokio::time::timeout(PROMPTLY, following.stop()).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_portal_the_look_is_the_default() -> TestResult {
    let bus = PrivateBus::start()?;
    let desktop = run_with_helper(&bus).await?;
    assert_eq!(desktop.theme(), Theme::DEFAULT);
    Ok(())
}

/// The desktop's locker, as Plasma's.
struct FakeLocker;

#[zbus::interface(name = "org.freedesktop.ScreenSaver")]
impl FakeLocker {
    fn get_active(&self) -> bool {
        false
    }

    #[zbus(signal)]
    async fn active_changed(emitter: &SignalEmitter<'_>, active: bool) -> zbus::Result<()>;
}

const LOCKER_PATH: &str = "/org/freedesktop/ScreenSaver";

async fn fake_locker(bus: &PrivateBus) -> zbus::Result<zbus::Connection> {
    zbus::connection::Builder::address(bus.address())
        .serve_at(LOCKER_PATH, FakeLocker)
        .name("org.freedesktop.ScreenSaver")
        .build()
        .await
}

/// The next of `locks` that is not about how well it is heard: the computer's own logind may tell of
/// that too.
async fn next_lock(locks: &mut mpsc::UnboundedReceiver<Lock>) -> AnyResult<Lock> {
    loop {
        match received(locks).await? {
            Lock::Heard(_) | Lock::Sleep(_) => {}
            lock => return Ok(lock),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_lock_of_the_screen_locks_the_vault_and_then_tells_the_window() -> TestResult {
    let bus = PrivateBus::start()?;
    let locker = fake_locker(&bus).await?;
    let (following, mut ears) = follow_all(run(&bus).await?);
    assert_eq!(
        received(&mut ears.locks).await?,
        Lock::Heard(LockHeard::Heard)
    );
    FakeLocker::active_changed(&SignalEmitter::new(&locker, LOCKER_PATH)?, true).await?;
    assert_eq!(next_lock(&mut ears.locks).await?, Lock::Vault);
    assert_eq!(next_lock(&mut ears.locks).await?, Lock::Window);
    tokio::time::timeout(PROMPTLY, following.stop()).await?;
    Ok(())
}

/// Whether the window still takes anything makes no difference to the vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_vault_locks_without_a_window_too() -> TestResult {
    let bus = PrivateBus::start()?;
    let locker = fake_locker(&bus).await?;
    let (locked, mut locks) = mpsc::unbounded_channel();
    let following = run(&bus).await?.follow(
        &tokio::runtime::Handle::current(),
        Arc::new(NoWindow),
        || None,
        Arc::new(move || {
            let _ = locked.send(());
        }),
    );
    let emitter = SignalEmitter::new(&locker, LOCKER_PATH)?;
    // The second time the window has said already that it is gone.
    for _ in 0..2 {
        // Sent until it is heard: nothing says here when the watch has begun.
        let deadline = tokio::time::Instant::now() + PROMPTLY;
        loop {
            FakeLocker::active_changed(&emitter, true).await?;
            let heard = tokio::time::timeout(Duration::from_millis(100), locks.recv()).await;
            match heard {
                Ok(Some(())) => break,
                Ok(None) => return Err("the watch ended with the window".into()),
                Err(_) if tokio::time::Instant::now() > deadline => {
                    return Err("the vault was not locked".into());
                }
                Err(_) => {}
            }
        }
        // What was sent more than once.
        while let Ok(Some(())) =
            tokio::time::timeout(Duration::from_millis(500), locks.recv()).await
        {}
    }
    tokio::time::timeout(PROMPTLY, following.stop()).await?;
    Ok(())
}

/// A click comes as a call of the desktop's to the running Asya Connect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_click_on_a_notification_reaches_the_window_and_asks_for_nothing_else() -> TestResult {
    let bus = PrivateBus::start()?;
    let (following, mut ears) = follow_all(run_with_helper(&bus).await?);
    let caller = zbus::connection::Builder::address(bus.address())
        .build()
        .await?;
    let key = NotificationKey::new(NotificationTopic::SessionLost)?;
    // Until the services have started a click only brings the window to the front.
    let clicked = loop {
        let data = HashMap::from([("activation-token", Variant::from("token-1"))]);
        caller
            .call_method(
                Some(APP_ID),
                OBJECT_PATH,
                Some(APPLICATION_INTERFACE),
                "ActivateAction",
                &("show-notification", vec![Variant::from(key.as_str())], data),
            )
            .await?;
        tokio::select! {
            click = received(&mut ears.clicks) => break click?,
            request = received(&mut ears.requests) => {
                assert_eq!(request?.request, Request::Activate);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    };
    assert_eq!(clicked.key, key);
    assert_eq!(
        clicked.platform_data.activation_token.as_deref(),
        Some("token-1")
    );
    assert!(ears.requests.try_recv().is_err(), "a click is no request");
    tokio::time::timeout(PROMPTLY, following.stop()).await?;
    Ok(())
}

// The Settings portal, as much of it as Asya Connect reads.

const PORTAL_NAME: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const APPEARANCE: &str = "org.freedesktop.appearance";

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.portal.Error")]
enum PortalError {
    #[zbus(error)]
    ZBus(zbus::Error),
    NotFound(String),
}

struct FakeSettings {
    values: HashMap<String, OwnedVariant>,
}

#[zbus::interface(name = "org.freedesktop.portal.Settings")]
impl FakeSettings {
    #[zbus(property, name = "version")]
    fn version(&self) -> u32 {
        2
    }

    fn read_one(&self, namespace: &str, key: &str) -> Result<OwnedVariant, PortalError> {
        if namespace != APPEARANCE {
            return Err(PortalError::NotFound(
                "Requested setting not found".to_owned(),
            ));
        }
        self.values
            .get(key)
            .cloned()
            .ok_or_else(|| PortalError::NotFound("Requested setting not found".to_owned()))
    }

    #[zbus(signal)]
    async fn setting_changed(
        emitter: &SignalEmitter<'_>,
        namespace: &str,
        key: &str,
        value: Variant<'_>,
    ) -> zbus::Result<()>;
}

/// `color-scheme`: 1 prefers dark, 2 prefers light.
async fn fake_portal(bus: &PrivateBus, color_scheme: u32) -> zbus::Result<zbus::Connection> {
    let settings = FakeSettings {
        values: HashMap::from([
            ("color-scheme".to_owned(), OwnedVariant::from(color_scheme)),
            ("contrast".to_owned(), OwnedVariant::from(0_u32)),
        ]),
    };
    zbus::connection::Builder::address(bus.address())
        .serve_at(PORTAL_PATH, settings)
        .name(PORTAL_NAME)
        .build()
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_desktops_theme_reaches_the_window_when_it_changes() -> TestResult {
    let bus = PrivateBus::start()?;
    let portal = fake_portal(&bus, 2).await?;
    let desktop = run_with_helper(&bus).await?;
    assert_eq!(desktop.theme(), Theme::Light);
    let (following, mut looks, _requests) = follow(desktop);

    let settings = portal
        .object_server()
        .interface::<_, FakeSettings>(PORTAL_PATH)
        .await?;
    FakeSettings::setting_changed(
        settings.signal_emitter(),
        APPEARANCE,
        "color-scheme",
        Variant::from(1_u32),
    )
    .await?;
    assert_eq!(received(&mut looks).await?.theme(), Theme::Dark);

    tokio::time::timeout(PROMPTLY, following.stop()).await?;
    Ok(())
}
