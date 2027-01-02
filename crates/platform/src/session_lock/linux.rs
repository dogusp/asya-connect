//! Linux: logind on the system bus (`org.freedesktop.login1.Session`: the signals `Lock` and `Unlock`,
//! which ask for a lock, and the property `LockedHint`, which the desktop sets when it is locked), and
//! the desktop's locker on the session bus (`org.freedesktop.ScreenSaver`, `ActiveChanged`).
//!
//! Either is enough. A Flatpak reaches logind only if its manifest lets it, and there the other one
//! counts. Only signals of whoever owns the service's name are heard.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt as _;
use zbus::proxy::CacheProperties;
use zbus::{Connection, OwnedObjectPath, Proxy};

use super::{News, SessionLockError, SessionLockWatch};
use crate::{PlatformContext, SessionBus};

const LOGIND: &str = "org.freedesktop.login1";
const LOGIND_SESSION: &str = "org.freedesktop.login1.Session";
const SCREEN_SAVER: &str = "org.freedesktop.ScreenSaver";
/// How long each service may take to say that it will tell.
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
    /// Follows the lock through both services.
    ///
    /// # Errors
    ///
    /// [`SessionLockError`] when there is neither.
    pub async fn start(context: &PlatformContext) -> Result<Self, SessionLockError> {
        let system = tokio::time::timeout(LIMIT, Connection::system()).await;
        let system = system.ok().and_then(Result::ok);
        Self::listen(system, context.0.bus.connection()).await
    }

    /// As [`start`](Self::start), with the bus that stands for the system's: for tests.
    #[doc(hidden)]
    pub async fn start_on(
        system: &SessionBus,
        session: &SessionBus,
    ) -> Result<Self, SessionLockError> {
        Self::listen(Some(system.connection().clone()), session.connection()).await
    }

    async fn listen(
        system: Option<Connection>,
        session: &Connection,
    ) -> Result<Self, SessionLockError> {
        let (news, state) = News::new();
        let news = Arc::new(news);
        let mut tasks = Vec::new();
        if let Some(system) = &system
            && let Ok(Ok((asked, hints))) = tokio::time::timeout(LIMIT, logind(system)).await
        {
            tasks.push(tokio::spawn(pass_on(
                futures_util::stream::select(asked, hints).boxed(),
                Arc::clone(&news),
            )));
        }
        if let Ok(Ok(active)) = tokio::time::timeout(LIMIT, screen_saver(session)).await {
            tasks.push(tokio::spawn(pass_on(active, news)));
        }
        if tasks.is_empty() {
            return Err(SessionLockError);
        }
        Ok(Self::new(
            state,
            Source {
                tasks,
                _system: system,
            },
        ))
    }
}

async fn pass_on(mut locks: Locks, news: Arc<News>) {
    while let Some(locked) = locks.next().await {
        if let Some(locked) = locked {
            news.tell(locked);
        }
    }
}

/// What a signal says of the lock; `None` when it says nothing about it.
type Locks = futures_util::stream::BoxStream<'static, Option<bool>>;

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

/// The signals of the user's session at logind.
async fn logind(system: &Connection) -> zbus::Result<(Locks, Locks)> {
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
        .map(|signal| match signal.header().member()?.as_str() {
            "Lock" => Some(true),
            "Unlock" => Some(false),
            _ => None,
        })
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
            let (_, changed, _) = body
                .deserialize::<(
                    &str,
                    std::collections::HashMap<&str, zbus::Variant<'_>>,
                    Vec<&str>,
                )>()
                .ok()?;
            bool::try_from(changed.get("LockedHint")?).ok()
        })
        .boxed();
    Ok((asked, hints))
}

/// The signals of the desktop's locker. An error when there is none.
async fn screen_saver(session: &Connection) -> zbus::Result<Locks> {
    let bus = zbus::fdo::DBusProxy::new(session).await?;
    // Only looked for, never started: a desktop that has one runs it already.
    let there = bus
        .name_has_owner(SCREEN_SAVER.try_into()?)
        .await
        .map_err(|error| zbus::Error::FDO(Box::new(error)))?;
    if !there {
        return Err(zbus::Error::InterfaceNotFound);
    }
    let saver = proxy(
        session,
        SCREEN_SAVER,
        "/org/freedesktop/ScreenSaver",
        SCREEN_SAVER,
    )
    .await?;
    Ok(saver
        .receive_signal("ActiveChanged")
        .await?
        .map(|signal| signal.body().deserialize::<bool>().ok())
        .boxed())
}
