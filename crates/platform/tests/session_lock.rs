//! The lock of the session, with a made-up logind and a made-up screen locker on private buses.

#![cfg(target_os = "linux")]

mod common;

use std::time::Duration;

use asya_connect_platform::session_lock::{SessionLockEvent, SessionLockWatch};
use asya_connect_platform::{BusAddress, SessionBus};
use common::{PrivateBus, TestResult};
use zbus::object_server::SignalEmitter;
use zbus::{Connection, OwnedObjectPath};

const PROMPTLY: Duration = Duration::from_secs(10);
const SESSION: &str = "/org/freedesktop/login1/session/made_up";

struct Manager;

#[zbus::interface(name = "org.freedesktop.login1.Manager")]
impl Manager {
    fn get_session(&self, id: &str) -> zbus::fdo::Result<OwnedObjectPath> {
        if id != "auto" {
            return Err(zbus::fdo::Error::InvalidArgs("not asked for".to_owned()));
        }
        OwnedObjectPath::try_from(SESSION).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }
}

struct Session {
    locked: bool,
}

#[zbus::interface(name = "org.freedesktop.login1.Session")]
impl Session {
    #[zbus(property)]
    fn locked_hint(&self) -> bool {
        self.locked
    }

    #[zbus(signal)]
    async fn lock(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn unlock(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

struct Locker;

#[zbus::interface(name = "org.freedesktop.ScreenSaver")]
impl Locker {
    #[zbus(signal)]
    async fn active_changed(emitter: &SignalEmitter<'_>, active: bool) -> zbus::Result<()>;
}

async fn logind(bus: &PrivateBus) -> zbus::Result<Connection> {
    zbus::connection::Builder::address(bus.address())
        .serve_at("/org/freedesktop/login1", Manager)
        .serve_at(SESSION, Session { locked: false })
        .name("org.freedesktop.login1")
        .build()
        .await
}

async fn locker(bus: &PrivateBus) -> zbus::Result<Connection> {
    zbus::connection::Builder::address(bus.address())
        .serve_at("/org/freedesktop/ScreenSaver", Locker)
        .name("org.freedesktop.ScreenSaver")
        .build()
        .await
}

async fn join(bus: &PrivateBus) -> Result<SessionBus, asya_connect_platform::BusError> {
    SessionBus::connect(&BusAddress::Address(bus.address().to_owned())).await
}

async fn next(watch: &mut SessionLockWatch) -> Result<Option<SessionLockEvent>, String> {
    tokio::time::timeout(PROMPTLY, watch.next())
        .await
        .map_err(|_| "no event came".to_owned())
}

#[tokio::test]
async fn logind_says_when_the_session_is_locked() -> TestResult {
    let (system, session) = (PrivateBus::start()?, PrivateBus::start()?);
    let logind = logind(&system).await?;
    let mut watch =
        SessionLockWatch::start_on(&join(&system).await?, &join(&session).await?).await?;

    // `loginctl lock-session`, and a desktop that asks for it.
    let emitter = SignalEmitter::new(&logind, SESSION)?;
    Session::lock(&emitter).await?;
    assert_eq!(next(&mut watch).await?, Some(SessionLockEvent::Locked));
    Session::unlock(&emitter).await?;
    assert_eq!(next(&mut watch).await?, Some(SessionLockEvent::Unlocked));

    // The desktop's own word that it is locked.
    let object = logind
        .object_server()
        .interface::<_, Session>(SESSION)
        .await?;
    for (locked, event) in [
        (true, SessionLockEvent::Locked),
        (false, SessionLockEvent::Unlocked),
    ] {
        let mut session = object.get_mut().await;
        session.locked = locked;
        session.locked_hint_changed(object.signal_emitter()).await?;
        drop(session);
        assert_eq!(next(&mut watch).await?, Some(event));
    }
    Ok(())
}

#[tokio::test]
async fn the_desktops_locker_is_enough() -> TestResult {
    let bus = PrivateBus::start()?;
    let locker = locker(&bus).await?;
    let own = join(&bus).await?;
    let mut watch = SessionLockWatch::start_on(&own, &own).await?;
    let emitter = SignalEmitter::new(&locker, "/org/freedesktop/ScreenSaver")?;
    Locker::active_changed(&emitter, true).await?;
    assert_eq!(next(&mut watch).await?, Some(SessionLockEvent::Locked));
    Locker::active_changed(&emitter, false).await?;
    assert_eq!(next(&mut watch).await?, Some(SessionLockEvent::Unlocked));
    Ok(())
}

#[tokio::test]
async fn only_the_locker_itself_is_believed() -> TestResult {
    let bus = PrivateBus::start()?;
    let locker = locker(&bus).await?;
    let own = join(&bus).await?;
    let mut watch = SessionLockWatch::start_on(&own, &own).await?;
    // Another program that does not own the name sends the same signal first.
    let other = zbus::connection::Builder::address(bus.address())
        .build()
        .await?;
    let path = "/org/freedesktop/ScreenSaver";
    Locker::active_changed(&SignalEmitter::new(&other, path)?, true).await?;
    let more = tokio::time::timeout(Duration::from_millis(500), watch.next()).await;
    assert!(more.is_err(), "the other program was believed: {more:?}");
    Locker::active_changed(&SignalEmitter::new(&locker, path)?, true).await?;
    assert_eq!(next(&mut watch).await?, Some(SessionLockEvent::Locked));
    Ok(())
}

#[tokio::test]
async fn without_both_there_is_a_reason() -> TestResult {
    let bus = PrivateBus::start()?;
    let own = join(&bus).await?;
    assert!(SessionLockWatch::start_on(&own, &own).await.is_err());
    Ok(())
}
