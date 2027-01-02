//! The lock of the session, with a made-up logind and a made-up screen locker on private buses.

#![cfg(target_os = "linux")]

mod common;

use std::time::Duration;

use asya_connect_platform::session_lock::{LockHeard, SessionLockEvent, SessionLockWatch};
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

    #[zbus(signal)]
    async fn prepare_for_sleep(emitter: &SignalEmitter<'_>, start: bool) -> zbus::Result<()>;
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

/// `None`: it does not say, as GNOME's stand-in.
struct Locker(Option<bool>);

#[zbus::interface(name = "org.freedesktop.ScreenSaver")]
impl Locker {
    fn get_active(&self) -> zbus::fdo::Result<bool> {
        self.0
            .ok_or_else(|| zbus::fdo::Error::NotSupported("only inhibits".to_owned()))
    }

    #[zbus(signal)]
    async fn active_changed(emitter: &SignalEmitter<'_>, active: bool) -> zbus::Result<()>;
}

async fn logind(bus: &PrivateBus, locked: bool) -> zbus::Result<Connection> {
    zbus::connection::Builder::address(bus.address())
        .serve_at("/org/freedesktop/login1", Manager)
        .serve_at(SESSION, Session { locked })
        .name("org.freedesktop.login1")
        .build()
        .await
}

async fn locker(bus: &PrivateBus, active: Option<bool>) -> zbus::Result<Connection> {
    zbus::connection::Builder::address(bus.address())
        .serve_at("/org/freedesktop/ScreenSaver", Locker(active))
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

/// Whether the watch says nothing for a while.
async fn quiet(watch: &mut SessionLockWatch) -> bool {
    tokio::time::timeout(Duration::from_millis(500), watch.next())
        .await
        .is_err()
}

const LOCKED: Option<SessionLockEvent> = Some(SessionLockEvent::Locked);
const UNLOCKED: Option<SessionLockEvent> = Some(SessionLockEvent::Unlocked);

fn heard(heard: LockHeard) -> Option<SessionLockEvent> {
    Some(SessionLockEvent::Heard(heard))
}

#[tokio::test]
async fn logind_says_when_the_session_is_locked() -> TestResult {
    let (system, session) = (PrivateBus::start()?, PrivateBus::start()?);
    let logind = logind(&system, false).await?;
    let mut watch =
        SessionLockWatch::start_on(Some(&join(&system).await?), Some(&join(&session).await?)).await;
    // logind is there, but nobody knows yet whether the desktop tells it anything.
    assert_eq!(watch.heard(), LockHeard::IfReported);

    // `loginctl lock-session`, and a desktop that asks for it. That says nothing of a lock that the
    // user starts.
    let emitter = SignalEmitter::new(&logind, SESSION)?;
    Session::lock(&emitter).await?;
    assert_eq!(next(&mut watch).await?, LOCKED);
    Session::unlock(&emitter).await?;
    assert_eq!(next(&mut watch).await?, UNLOCKED);
    assert!(quiet(&mut watch).await);
    assert_eq!(watch.heard(), LockHeard::IfReported);

    // The desktop's own word that it is locked. From then on it is known to tell.
    let object = logind
        .object_server()
        .interface::<_, Session>(SESSION)
        .await?;
    for (locked, events) in [
        (true, &[LOCKED, heard(LockHeard::Heard)][..]),
        (false, &[UNLOCKED][..]),
    ] {
        let mut session = object.get_mut().await;
        session.locked = locked;
        session.locked_hint_changed(object.signal_emitter()).await?;
        drop(session);
        for event in events {
            assert_eq!(next(&mut watch).await?, *event);
        }
    }

    // logind goes: nobody tells any more.
    logind.release_name("org.freedesktop.login1").await?;
    assert_eq!(next(&mut watch).await?, heard(LockHeard::NotHeard));
    logind.request_name("org.freedesktop.login1").await?;
    assert_eq!(next(&mut watch).await?, heard(LockHeard::Heard));
    Ok(())
}

#[tokio::test]
async fn going_to_sleep_locks_and_waking_up_does_not() -> TestResult {
    let bus = PrivateBus::start()?;
    let logind = logind(&bus, false).await?;
    // A system without a session bus.
    let mut watch = SessionLockWatch::start_on(Some(&join(&bus).await?), None).await;
    let emitter = SignalEmitter::new(&logind, "/org/freedesktop/login1")?;
    Manager::prepare_for_sleep(&emitter, true).await?;
    assert_eq!(next(&mut watch).await?, LOCKED);
    Manager::prepare_for_sleep(&emitter, false).await?;
    assert!(quiet(&mut watch).await);

    // How well sleep is heard is told apart from the lock, and ends with logind.
    let sleep = watch.sleep_heard();
    assert_eq!(*sleep.borrow(), LockHeard::Heard);
    logind.release_name("org.freedesktop.login1").await?;
    assert_eq!(next(&mut watch).await?, heard(LockHeard::NotHeard));
    assert_eq!(*sleep.borrow(), LockHeard::NotHeard);
    Ok(())
}

#[tokio::test]
async fn a_session_that_is_locked_already_is_told() -> TestResult {
    let bus = PrivateBus::start()?;
    let own = join(&bus).await?;
    let logind = logind(&bus, true).await?;
    let mut watch = SessionLockWatch::start_on(Some(&own), None).await;
    assert_eq!(watch.heard(), LockHeard::Heard);
    assert_eq!(next(&mut watch).await?, LOCKED);
    drop((watch, logind));

    let _locker = locker(&bus, Some(true)).await?;
    let mut watch = SessionLockWatch::start_on(None, Some(&own)).await;
    assert_eq!(watch.heard(), LockHeard::Heard);
    assert_eq!(next(&mut watch).await?, LOCKED);
    Ok(())
}

#[tokio::test]
async fn the_desktops_locker_is_enough() -> TestResult {
    let bus = PrivateBus::start()?;
    let locker = locker(&bus, Some(false)).await?;
    let own = join(&bus).await?;
    let mut watch = SessionLockWatch::start_on(Some(&own), Some(&own)).await;
    assert_eq!(watch.heard(), LockHeard::Heard);
    let emitter = SignalEmitter::new(&locker, "/org/freedesktop/ScreenSaver")?;
    Locker::active_changed(&emitter, true).await?;
    assert_eq!(next(&mut watch).await?, LOCKED);
    Locker::active_changed(&emitter, false).await?;
    assert_eq!(next(&mut watch).await?, UNLOCKED);
    Ok(())
}

/// In GNOME somebody has the locker's name who only takes requests not to lock.
#[tokio::test]
async fn a_locker_that_does_not_answer_is_not_counted_on() -> TestResult {
    let bus = PrivateBus::start()?;
    let own = join(&bus).await?;
    let locker = locker(&bus, None).await?;
    let mut watch = SessionLockWatch::start_on(None, Some(&own)).await;
    assert_eq!(watch.heard(), LockHeard::NotHeard);
    // If it tells all the same, it is believed.
    let emitter = SignalEmitter::new(&locker, "/org/freedesktop/ScreenSaver")?;
    Locker::active_changed(&emitter, true).await?;
    assert_eq!(next(&mut watch).await?, LOCKED);
    assert_eq!(next(&mut watch).await?, heard(LockHeard::Heard));
    Ok(())
}

#[tokio::test]
async fn a_locker_that_comes_later_is_heard_until_it_goes() -> TestResult {
    let bus = PrivateBus::start()?;
    let own = join(&bus).await?;
    let mut watch = SessionLockWatch::start_on(Some(&own), Some(&own)).await;
    assert_eq!(watch.heard(), LockHeard::NotHeard);
    let locker = locker(&bus, Some(false)).await?;
    assert_eq!(next(&mut watch).await?, heard(LockHeard::Heard));
    let emitter = SignalEmitter::new(&locker, "/org/freedesktop/ScreenSaver")?;
    Locker::active_changed(&emitter, true).await?;
    assert_eq!(next(&mut watch).await?, LOCKED);
    locker.close().await?;
    assert_eq!(next(&mut watch).await?, heard(LockHeard::NotHeard));
    Ok(())
}

#[tokio::test]
async fn only_the_locker_itself_is_believed() -> TestResult {
    let bus = PrivateBus::start()?;
    let locker = locker(&bus, Some(false)).await?;
    let own = join(&bus).await?;
    let mut watch = SessionLockWatch::start_on(Some(&own), Some(&own)).await;
    // Another program that does not own the name sends the same signal first.
    let other = zbus::connection::Builder::address(bus.address())
        .build()
        .await?;
    let path = "/org/freedesktop/ScreenSaver";
    Locker::active_changed(&SignalEmitter::new(&other, path)?, true).await?;
    assert!(quiet(&mut watch).await, "the other program was believed");
    Locker::active_changed(&SignalEmitter::new(&locker, path)?, true).await?;
    assert_eq!(next(&mut watch).await?, LOCKED);
    Ok(())
}

/// Without any bus the news is over at once, and the program goes on.
#[tokio::test]
async fn without_a_bus_nothing_is_heard() -> TestResult {
    let mut watch = SessionLockWatch::start_on(None, None).await;
    assert_eq!(watch.heard(), LockHeard::NotHeard);
    assert_eq!(*watch.sleep_heard().borrow(), LockHeard::NotHeard);
    assert_eq!(next(&mut watch).await?, None);
    Ok(())
}
