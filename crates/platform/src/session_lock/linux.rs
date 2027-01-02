//! Linux: logind on the system bus (`org.freedesktop.login1`) and the desktop's locker on the session bus
//! (`org.freedesktop.ScreenSaver`).
//!
//! | Who | What it tells | What that promises |
//! | --- | --- | --- |
//! | logind | `Lock` and `Unlock` of the session: somebody **asks** for a lock (`loginctl lock-session`) | nothing of a lock that the user starts |
//! | logind | `LockedHint` of the session, which the desktop's locker sets (GNOME's does) | nothing, until it was set once: a locker started by hand (swaylock, i3lock) sets nothing |
//! | logind | `PrepareForSleep`: the computer goes to sleep | that it tells, as long as logind is there; the vault locks then, whatever the locker does |
//! | the locker | `ActiveChanged`, and `GetActive` when asked (Plasma's) | that it tells |
//!
//! Having the name `org.freedesktop.ScreenSaver` is no promise: in GNOME it belongs to
//! gnome-settings-daemon, which has the signal in its description, never sends it, and answers
//! `GetActive` with an error. So a locker counts only once it has answered. It may also come after us,
//! or go: its name is followed.
//!
//! A Flatpak reaches logind only if its manifest lets it, and there the other one counts. Only signals of
//! whoever owns the service's name are heard.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::StreamExt as _;
use futures_util::stream::{BoxStream, SelectAll, select_all};
use zbus::proxy::CacheProperties;
use zbus::{Connection, OwnedObjectPath, Proxy};

use super::{LockHeard, News, SessionLockWatch};
use crate::{PlatformContext, SessionBus};

const LOGIND: &str = "org.freedesktop.login1";
const LOGIND_SESSION: &str = "org.freedesktop.login1.Session";
const SCREEN_SAVER: &str = "org.freedesktop.ScreenSaver";
/// How long each service may take to say that it will tell, and to answer whether it is locked.
const LIMIT: Duration = Duration::from_secs(10);

/// Ends the tasks that listen.
#[derive(Debug)]
pub(super) struct Source {
    tasks: Vec<tokio::task::JoinHandle<()>>,
    _system: Option<Connection>,
}

impl Drop for Source {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl SessionLockWatch {
    /// Follows the lock through both services. Without a session bus (no `context`) logind alone can
    /// tell. What neither of them tells now may be told later; [`SessionLockWatch::heard`] says how
    /// things are.
    pub async fn start(context: Option<&PlatformContext>) -> Self {
        let system = tokio::time::timeout(LIMIT, Connection::system()).await;
        let system = system.ok().and_then(Result::ok);
        Self::listen(system, context.map(|context| context.0.bus.connection())).await
    }

    /// As [`start`](Self::start), with the bus that stands for the system's: for tests.
    #[doc(hidden)]
    pub async fn start_on(system: Option<&SessionBus>, session: Option<&SessionBus>) -> Self {
        Self::listen(
            system.map(|system| system.connection().clone()),
            session.map(SessionBus::connection),
        )
        .await
    }

    async fn listen(system: Option<Connection>, session: Option<&Connection>) -> Self {
        let (news, state) = News::new();
        let both = Arc::new(Both {
            news,
            heard: Mutex::default(),
        });
        let (logind, locker) = tokio::join!(
            listener(system.as_ref(), Who::Logind, &both),
            listener(session, Who::Locker, &both),
        );
        // From here on the news ends when the last of them does.
        drop(both);
        let tasks = [logind, locker]
            .into_iter()
            .flatten()
            .map(|listener| tokio::spawn(listener.run()))
            .collect();
        Self::new(
            state,
            Source {
                tasks,
                _system: system,
            },
        )
    }
}

/// What the two of them say together: the lock is heard as well as the better one hears it.
#[derive(Debug)]
struct Both {
    news: News,
    heard: Mutex<[LockHeard; 2]>,
}

impl Both {
    fn heard(&self, who: Who, heard: LockHeard) {
        // Told while it is locked, so that the last one told is the last one that holds.
        let mut all = self.heard.lock().unwrap_or_else(PoisonError::into_inner);
        let [logind, locker] = &mut *all;
        *match who {
            Who::Logind => logind,
            Who::Locker => locker,
        } = heard;
        self.news.heard(LockHeard::max(all[0], all[1]));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Who {
    Logind,
    Locker,
}

/// What a signal says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signal {
    /// The locker itself says whether it is locked.
    Is(bool),
    /// Somebody asks for it to be locked or unlocked.
    Asked(bool),
    /// The computer goes to sleep.
    Sleep,
    /// The service came or went.
    There(bool),
    /// Nothing about the lock.
    Other,
}

type Signals = BoxStream<'static, Signal>;

/// One of the two, listened to.
struct Listener {
    who: Who,
    /// The object that knows whether the session is locked.
    knows: Proxy<'static>,
    signals: SelectAll<Signals>,
    both: Arc<Both>,
    /// Whether the locker has told something through it.
    proven: bool,
}

/// Asks `who` to tell, and then whether the session is locked already. `None` when it cannot be asked.
async fn listener(connection: Option<&Connection>, who: Who, both: &Arc<Both>) -> Option<Listener> {
    let connection = connection?;
    let asked = async {
        match who {
            Who::Logind => logind(connection)
                .await
                .map(|(knows, signals)| (knows, signals, true)),
            Who::Locker => locker(connection).await,
        }
    };
    let (knows, signals, there) = tokio::time::timeout(LIMIT, asked).await.ok()?.ok()?;
    let mut listener = Listener {
        who,
        knows,
        signals: select_all(signals),
        both: Arc::clone(both),
        proven: false,
    };
    if there {
        listener.sleep(LockHeard::Heard);
        listener.ask().await;
    }
    Some(listener)
}

impl Listener {
    /// Asks whether the session is locked now. Who does not answer is not counted on.
    async fn ask(&mut self) {
        let answer = tokio::time::timeout(LIMIT, async {
            match self.who {
                Who::Logind => self.knows.get_property::<bool>("LockedHint").await,
                Who::Locker => self.knows.call::<_, _, bool>("GetActive", &()).await,
            }
        })
        .await;
        let heard = match answer {
            Ok(Ok(locked)) => {
                self.both.news.tell(locked);
                self.proven |= locked;
                match self.who {
                    Who::Logind if !self.proven => LockHeard::IfReported,
                    Who::Logind | Who::Locker => LockHeard::Heard,
                }
            }
            Ok(Err(_)) | Err(_) => LockHeard::NotHeard,
        };
        self.both.heard(self.who, heard);
    }

    /// logind is there, or is not: it alone tells that the computer goes to sleep.
    fn sleep(&self, heard: LockHeard) {
        if self.who == Who::Logind {
            self.both.news.sleep_heard(heard);
        }
    }

    /// Listens until the bus goes.
    async fn run(mut self) {
        while let Some(signal) = self.signals.next().await {
            match signal {
                Signal::Is(locked) => {
                    self.both.news.tell(locked);
                    self.proven = true;
                    self.both.heard(self.who, LockHeard::Heard);
                }
                Signal::Asked(locked) => self.both.news.tell(locked),
                Signal::Sleep => {
                    self.both.news.lock_once();
                }
                Signal::There(true) => {
                    self.sleep(LockHeard::Heard);
                    self.ask().await;
                }
                Signal::There(false) => {
                    self.sleep(LockHeard::NotHeard);
                    self.both.heard(self.who, LockHeard::NotHeard);
                }
                Signal::Other => {}
            }
        }
        self.sleep(LockHeard::NotHeard);
        self.both.heard(self.who, LockHeard::NotHeard);
    }
}

async fn proxy(
    connection: &Connection,
    service: &'static str,
    path: impl Into<String>,
    interface: &'static str,
) -> zbus::Result<Proxy<'static>> {
    zbus::proxy::Builder::<Proxy<'static>>::new(connection)
        .destination(service)
        .path(path.into())
        .interface(interface)
        .cache_properties(CacheProperties::No)
        .build()
        .await
}

/// Whether the service of `proxy` is there, whenever that changes.
async fn comes_and_goes(proxy: &Proxy<'static>) -> zbus::Result<Signals> {
    Ok(proxy
        .receive_owner_changed()
        .await?
        .map(|owner| Signal::There(owner.is_some()))
        .boxed())
}

/// The user's session at logind.
async fn logind(system: &Connection) -> zbus::Result<(Proxy<'static>, Vec<Signals>)> {
    let manager = proxy(
        system,
        LOGIND,
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await?;
    // `auto`: the session of whoever asks or, for a program that the desktop started outside of it,
    // the session where the user sits (systemd 243 and later).
    let path: OwnedObjectPath = manager.call("GetSession", &("auto",)).await?;
    let session = proxy(system, LOGIND, path.as_str(), LOGIND_SESSION).await?;
    let asked = session
        .receive_all_signals()
        .await?
        .map(
            |signal| match signal.header().member().map(|member| member.as_str()) {
                Some("Lock") => Signal::Asked(true),
                Some("Unlock") => Signal::Asked(false),
                _ => Signal::Other,
            },
        )
        .boxed();
    let properties = proxy(
        system,
        LOGIND,
        path.as_str(),
        "org.freedesktop.DBus.Properties",
    )
    .await?;
    let hints = properties
        .receive_signal_with_args("PropertiesChanged", &[(0, LOGIND_SESSION)])
        .await?
        .map(|signal| {
            let body = signal.body();
            let Ok((_, changed, _)) =
                body.deserialize::<(&str, HashMap<&str, zbus::Variant<'_>>, Vec<&str>)>()
            else {
                return Signal::Other;
            };
            changed
                .get("LockedHint")
                .and_then(|hint| bool::try_from(hint).ok())
                .map_or(Signal::Other, Signal::Is)
        })
        .boxed();
    let sleep = manager
        .receive_signal("PrepareForSleep")
        .await?
        .map(|signal| match signal.body().deserialize::<bool>() {
            Ok(true) => Signal::Sleep,
            // Awake again: nobody has unlocked anything by that.
            Ok(false) | Err(_) => Signal::Other,
        })
        .boxed();
    let there = comes_and_goes(&manager).await?;
    Ok((session, vec![asked, hints, sleep, there]))
}

/// The desktop's locker, and whether there is one now. It is only looked for, never started: a desktop
/// that has one runs it already, or will.
async fn locker(session: &Connection) -> zbus::Result<(Proxy<'static>, Vec<Signals>, bool)> {
    let saver = proxy(
        session,
        SCREEN_SAVER,
        "/org/freedesktop/ScreenSaver",
        SCREEN_SAVER,
    )
    .await?;
    let active = saver
        .receive_signal("ActiveChanged")
        .await?
        .map(|signal| {
            signal
                .body()
                .deserialize::<bool>()
                .map_or(Signal::Other, Signal::Is)
        })
        .boxed();
    let comes = comes_and_goes(&saver).await?;
    // After both, so that one that comes now is not missed.
    let there = zbus::fdo::DBusProxy::new(session)
        .await?
        .name_has_owner(SCREEN_SAVER.try_into()?)
        .await
        .map_err(|error| zbus::Error::FDO(Box::new(error)))?;
    Ok((saver, vec![active, comes], there))
}
