//! Linux: the owner of a name on the session bus.
//!
//! The first Asya Connect to start owns the bus name [`APP_ID`] (without queueing, so it is never
//! handed over to a later start) and serves the standard `org.freedesktop.Application` interface at
//! [`OBJECT_PATH`]: `Activate`, `Open` and `ActivateAction`, with the platform data of the Desktop
//! Entry Specification's "D-Bus Activation" section. A later start finds the name taken, checks that
//! its owner is Asya Connect, and calls the same method on it with its own request and activation
//! token. Because it is the standard interface, a desktop that starts Asya Connect by D-Bus
//! activation later talks to it the same way.
//!
//! # Clicks on notifications
//!
//! The Notification portal has two ways to tell of a click. An action whose name begins with `app.` is
//! called on the application's own bus name (`ActivateAction`), with the action's target and a token that
//! lets the window come to the front. Any other is a signal of the portal (`ActionInvoked`) to whoever
//! sent the notification, which here is the portal helper. The first one is used
//! ([`SHOW_NOTIFICATION`]): it is the same on every desktop (GNOME Shell, `xdg-desktop-portal-gtk` and
//! Plasma each make that call themselves), inside a Flatpak and outside, and it reaches the process with
//! the window without a word more between it and the helper.
//!
//! - Any program of the session can make that call, so it is believed no further than a click: it shows
//!   what the notification with this key was about, and the key has to be one.
//! - Outside a Flatpak the desktop knows our name because the helper registers it with the portal
//!   (`org.freedesktop.host.portal.Registry`, since 1.20). An older portal knows it only if the desktop
//!   started Asya Connect from its menu, and otherwise a click does nothing.
//! - After Asya Connect has quit, a click does nothing: nothing starts it from the bus.
//!
//! zbus holds a whole message (up to the 128 MiB D-Bus allows) while it is decoded, but decoding
//! never builds more than the limits of the parent module (the `wire` module). Calls are handled one
//! at a time and in order, without awaiting.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::StreamExt;
use tokio::sync::mpsc;
use zbus::Variant;
use zbus::fdo::{RequestNameFlags, RequestNameReply};
use zbus::proxy::{CacheProperties, MethodFlags};

use super::{
    Accepting, Action, ActivationRequest, Claim, ClaimOptions, InstanceError, InstanceEvent,
    MAX_ACTION_NAME_LEN, PlatformData, Primary, REQUEST_QUEUE_LEN, Refusal, Request, UntrustedLink,
    queue, stop_accepting,
};
use crate::bus::{DbusFailure, SessionBus};
use crate::context::{Clicks, Context};
use crate::desktop::NotificationClick;
use crate::peer::{self, Owner};
use crate::text;
use crate::values::NotificationKey;
use crate::wire::{
    ACTIVATION_TOKEN_KEY, STARTUP_ID_KEY, WireActionName, WireActionParameter, WireLinks,
    WirePlatformData,
};
use crate::{APP_ID, OBJECT_PATH};

/// A start exits when it cannot tell whether Asya Connect runs.
pub(super) const MAY_RUN_ALONE: bool = false;

/// The D-Bus interface the running instance serves.
pub const APPLICATION_INTERFACE: &str = "org.freedesktop.Application";

/// The action that a click on a notification calls, with the notification's key. Notifications name it
/// with `app.` before it.
pub(crate) const SHOW_NOTIFICATION: &str = "show-notification";

/// How many times [`claim`] tries again when the running instance went away or was quitting.
const CLAIM_ATTEMPTS: usize = 3;

/// The error the running instance answers while it quits. Its prefix is [`APP_ID`]; a unit test
/// checks that the two agree.
const QUITTING_ERROR: &str = "io.github.dogusp.AsyaConnect.Error.Quitting";

/// The bus name, while this process has it.
#[derive(Debug)]
pub(super) struct Server {
    bus: SessionBus,
    watcher: tokio::task::JoinHandle<()>,
    released: bool,
}

impl Server {
    pub(super) async fn release(mut self) -> Result<(), InstanceError> {
        self.watcher.abort();
        self.released = true;
        let connection = self.bus.connection();
        connection.release_name(APP_ID).await.map_err(failed)?;
        match connection
            .object_server()
            .remove::<ApplicationInterface, _>(OBJECT_PATH)
            .await
        {
            // Gone already: the name was lost and the watcher took the interface away.
            Ok(_) | Err(zbus::Error::InterfaceNotFound) => Ok(()),
            Err(error) => Err(failed(error)),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.watcher.abort();
        if self.released {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let connection = self.bus.connection().clone();
            runtime.spawn(async move {
                // Best effort while quitting: if it fails, the name goes with the connection.
                let _released = connection.release_name(APP_ID).await;
                remove_interface(&connection).await;
            });
        }
    }
}

fn failed(error: zbus::Error) -> InstanceError {
    InstanceError::system(DbusFailure::zbus(error))
}

fn to_dbus(data: &PlatformData) -> std::collections::HashMap<&'static str, Variant<'_>> {
    let mut map = std::collections::HashMap::new();
    if let Some(token) = &data.activation_token {
        map.insert(ACTIVATION_TOKEN_KEY, Variant::from(token.as_str()));
    }
    if let Some(id) = &data.startup_id {
        map.insert(STARTUP_ID_KEY, Variant::from(id.as_str()));
    }
    map
}

/// The errors the running instance answers with.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "io.github.dogusp.AsyaConnect.Error")]
enum ServiceError {
    /// A standard D-Bus error (invalid arguments, limits exceeded).
    #[zbus(error)]
    ZBus(zbus::Error),
    /// The instance is quitting: the caller waits for the name to change hands.
    Quitting(String),
}

impl ServiceError {
    fn invalid_args(reason: String) -> Self {
        Self::ZBus(zbus::Error::FDO(Box::new(zbus::fdo::Error::InvalidArgs(
            reason,
        ))))
    }

    fn quitting() -> Self {
        Self::Quitting("Asya Connect is quitting".to_owned())
    }
}

/// `org.freedesktop.Application`, served by the running instance.
struct ApplicationInterface {
    accepting: Accepting,
    clicks: Clicks,
}

impl ApplicationInterface {
    fn queue(&self, request: Request, platform_data: PlatformData) -> Result<(), ServiceError> {
        let request = ActivationRequest {
            request,
            platform_data,
        };
        queue(&self.accepting, request).map_err(|refusal| match refusal {
            Refusal::Invalid(reason) => ServiceError::invalid_args(reason.to_owned()),
            Refusal::Quitting => ServiceError::quitting(),
            Refusal::Busy => ServiceError::ZBus(zbus::Error::FDO(Box::new(
                zbus::fdo::Error::LimitsExceeded(
                    "Asya Connect has too many requests waiting; try again".to_owned(),
                ),
            ))),
        })
    }

    /// Passes a click on. If nobody listens for clicks the window comes to the front at least, which is
    /// what a click means before anything else.
    fn clicked(
        &self,
        target: Option<String>,
        platform_data: PlatformData,
    ) -> Result<(), ServiceError> {
        let key = target.and_then(|key| NotificationKey::parse(key).ok());
        let Some(key) = key else {
            return Err(ServiceError::invalid_args(format!(
                "{SHOW_NOTIFICATION} takes the key of a notification"
            )));
        };
        let quitting = self
            .accepting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none();
        if quitting {
            return Err(ServiceError::quitting());
        }
        let click = NotificationClick { key, platform_data };
        match self.clicks.send(click) {
            Ok(()) => Ok(()),
            Err(click) => self.queue(Request::Activate, click.platform_data),
        }
    }
}

// `spawn = false`: calls are handled one at a time, in order, on the connection's own task; the
// handlers never await, so a caller cannot pile up tasks.
#[zbus::interface(name = "org.freedesktop.Application", spawn = false)]
impl ApplicationInterface {
    /// Shows the window.
    fn activate(&self, platform_data: WirePlatformData) -> Result<(), ServiceError> {
        self.queue(Request::Activate, platform_data.0)
    }

    /// Opens links.
    fn open(&self, uris: WireLinks, platform_data: WirePlatformData) -> Result<(), ServiceError> {
        self.queue(Request::Open(uris.0), platform_data.0)
    }

    /// Takes a click on a notification, or runs an action: only those of the allow-list, which is empty
    /// today.
    fn activate_action(
        &self,
        action_name: WireActionName,
        parameter: WireActionParameter,
        platform_data: WirePlatformData,
    ) -> Result<(), ServiceError> {
        if action_name.0 == SHOW_NOTIFICATION {
            return self.clicked(parameter.0, platform_data.0);
        }
        match Action::from_name(&action_name.0) {
            Some(action) => self.queue(Request::Action(action), platform_data.0),
            None => Err(ServiceError::invalid_args(format!(
                "Asya Connect has no action named {}",
                text::escape(&action_name.0, MAX_ACTION_NAME_LEN)
            ))),
        }
    }
}

/// See [`super::claim`].
pub(super) async fn claim(
    context: &Context,
    request: &ActivationRequest,
    options: &ClaimOptions,
) -> Result<Claim, InstanceError> {
    let bus = &context.bus;
    for _ in 0..CLAIM_ATTEMPTS {
        if let Some(primary) = try_own(bus, &context.clicks).await? {
            return Ok(Claim::Primary(primary));
        }
        let dbus = zbus::fdo::DBusProxy::new(bus.connection())
            .await
            .map_err(failed)?;
        // Which connection owns the name now, to tell later whether it changed hands.
        let owner = match dbus
            .get_name_owner(APP_ID.try_into().map_err(failed)?)
            .await
        {
            Ok(owner) => owner,
            Err(zbus::fdo::Error::NameHasNoOwner(_)) => continue,
            Err(error) => return Err(failed(zbus::Error::FDO(Box::new(error)))),
        };
        match peer::owner_of_app_id(bus.connection())
            .await
            .map_err(failed)?
        {
            Owner::Gone => continue,
            Owner::Other { pid } => return Err(InstanceError::NameHeldByAnotherProgram { pid }),
            Owner::Same => {}
        }
        match forward(bus, request, options.forward_timeout).await {
            Ok(()) => return Ok(Claim::Forwarded),
            // The running instance quit between the two steps: try to become it.
            Err(Forward::OwnerGone) => {}
            Err(Forward::Quitting) => {
                wait_for_new_owner(&dbus, &owner, options.forward_timeout).await?;
            }
            Err(Forward::Failed(error)) => return Err(error),
        }
    }
    Err(InstanceError::Unsettled)
}

/// Waits until `owner`, which answered "quitting", no longer owns the name.
///
/// The signal stream is made only now and read until it ends here: a stream that is made but
/// not read would let forged signals fill its queue and hold up the connection. That the owner
/// may have let go between its answer and the subscription is covered by asking the bus once
/// the stream exists.
async fn wait_for_new_owner(
    dbus: &zbus::fdo::DBusProxy<'_>,
    owner: &zbus::names::OwnedUniqueName,
    timeout: Duration,
) -> Result<(), InstanceError> {
    let wait = async {
        let mut changes = dbus
            .receive_name_owner_changed_with_args(&[(0, APP_ID)])
            .await
            .map_err(failed)?;
        let name = APP_ID.try_into().map_err(failed)?;
        match dbus.get_name_owner(name).await {
            Ok(now) if now == *owner => {}
            // Gone, or another owner already.
            Ok(_) | Err(zbus::fdo::Error::NameHasNoOwner(_)) => return Ok(()),
            Err(error) => return Err(failed(zbus::Error::FDO(Box::new(error)))),
        }
        match changes.next().await {
            Some(_change) => Ok(()),
            None => Err(InstanceError::Unsettled),
        }
    };
    match tokio::time::timeout(timeout, wait).await {
        Ok(result) => result,
        Err(_elapsed) => Err(InstanceError::StillQuitting { waited: timeout }),
    }
}

/// Serves the interface and asks for the name; `None` when another process owns it.
async fn try_own(bus: &SessionBus, clicks: &Clicks) -> Result<Option<Primary>, InstanceError> {
    let connection = bus.connection();
    let (sender, events) = mpsc::channel(REQUEST_QUEUE_LEN);
    let watcher_sender = sender.clone();
    let accepting: Accepting = Arc::new(Mutex::new(Some(sender)));
    // The interface is served before the name is taken, so no call to the new owner is lost.
    let refused = connection
        .object_server()
        .at(
            OBJECT_PATH,
            ApplicationInterface {
                accepting: Arc::clone(&accepting),
                clicks: clicks.clone(),
            },
        )
        .await
        .map_err(failed)?;
    if refused.is_some() {
        // A Primary of this connection already serves the path: a second claim on the same
        // connection is a mistake of the caller, reported rather than silently sharing it.
        return Err(InstanceError::AlreadyClaimed);
    }
    // Watched from before the request, so a loss right after it is not missed.
    let lost = match zbus::fdo::DBusProxy::new(connection).await {
        Ok(proxy) => proxy.receive_name_lost().await,
        Err(error) => Err(error),
    };
    let lost = match lost {
        Ok(lost) => lost,
        Err(error) => {
            remove_interface(connection).await;
            return Err(failed(error));
        }
    };
    let reply = connection
        .request_name_with_flags(APP_ID, RequestNameFlags::DO_NOT_QUEUE)
        .await;
    match reply {
        Ok(RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner) => {}
        Ok(RequestNameReply::InQueue | RequestNameReply::Exists) | Err(zbus::Error::NameTaken) => {
            remove_interface(connection).await;
            return Ok(None);
        }
        Err(error) => {
            remove_interface(connection).await;
            return Err(failed(error));
        }
    }
    let watcher = tokio::spawn(watch_name(
        connection.clone(),
        lost,
        Arc::clone(&accepting),
        watcher_sender,
    ));
    Ok(Some(Primary {
        accepting,
        events,
        server: Some(Server {
            bus: bus.clone(),
            watcher,
            released: false,
        }),
    }))
}

async fn remove_interface(connection: &zbus::Connection) {
    // Best effort on a path that is being abandoned: if the bus failed, the caller reports that
    // failure, and the object goes with the connection.
    let _removed = connection
        .object_server()
        .remove::<ApplicationInterface, _>(OBJECT_PATH)
        .await;
}

/// Reports `NameLost` once, when the instance stops owning its name.
///
/// The name is requested with `DO_NOT_QUEUE` and without `ALLOW_REPLACEMENT`, so no other peer
/// can take it. The bus's `NameLost` signal then comes only when something on this connection
/// releases the name through the bus directly (`ReleaseName`, which zbus's own
/// `Connection::release_name` is not); a closed connection (the bus went away, the session
/// ended) is caught by `closed()`.
async fn watch_name(
    connection: zbus::Connection,
    mut lost: zbus::fdo::NameLostStream,
    accepting: Accepting,
    sender: mpsc::Sender<InstanceEvent>,
) {
    let name_lost = async {
        // Read until it comes: a stream that is not read would hold up the whole connection.
        while let Some(signal) = lost.next().await {
            if signal.args().is_ok_and(|args| args.name.as_str() == APP_ID) {
                return;
            }
        }
    };
    tokio::select! {
        () = name_lost => {}
        () = connection.closed() => {}
    }
    // Not read any more: drop it at once, so its queue cannot fill.
    drop(lost);
    stop_accepting(&accepting);
    // The interface no longer belongs to the instance.
    remove_interface(&connection).await;
    // The application reads events as it can; wait for room rather than lose the event. It
    // fails only when the application dropped its `Primary`, and then nobody is listening.
    // With this sender gone, `NameLost` is the last event and the channel closes after it.
    let _sent = sender.send(InstanceEvent::NameLost).await;
}

/// How a forward ended, when not with success.
enum Forward {
    OwnerGone,
    Quitting,
    Failed(InstanceError),
}

async fn forward(
    bus: &SessionBus,
    request: &ActivationRequest,
    timeout: Duration,
) -> Result<(), Forward> {
    let call = async {
        let proxy = zbus::proxy::Builder::<zbus::Proxy<'_>>::new(bus.connection())
            .destination(APP_ID)
            .path(OBJECT_PATH)
            .interface(APPLICATION_INTERFACE)
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        let platform_data = to_dbus(&request.platform_data);
        // Never let the bus start an Asya Connect for this call: if the running one quit, this
        // process becomes the instance itself.
        let flags = MethodFlags::NO_AUTO_START;
        match &request.request {
            Request::Activate => {
                proxy
                    .call_with_flags::<_, _, ()>("Activate", flags, &(platform_data,))
                    .await?;
            }
            Request::Open(links) => {
                let links: Vec<&str> = links.iter().map(UntrustedLink::wire).collect();
                proxy
                    .call_with_flags::<_, _, ()>("Open", flags, &(links, platform_data))
                    .await?;
            }
            Request::Action(action) => match *action {},
        }
        Ok::<(), zbus::Error>(())
    };
    match tokio::time::timeout(timeout, call).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(classify_forward_error(error, timeout)),
        Err(_elapsed) => Err(Forward::Failed(InstanceError::NotResponding {
            waited: timeout,
        })),
    }
}

/// Sorts the owner's answer by the error's name only; its message, written by the owner, is
/// dropped.
fn classify_forward_error(error: zbus::Error, timeout: Duration) -> Forward {
    use zbus::fdo::Error as Fdo;
    match error {
        zbus::Error::FDO(fdo) => match *fdo {
            Fdo::ServiceUnknown(_) | Fdo::NameHasNoOwner(_) => Forward::OwnerGone,
            // The bus gave up waiting before this start did.
            Fdo::NoReply(_) | Fdo::Timeout(_) | Fdo::TimedOut(_) => {
                Forward::Failed(InstanceError::NotResponding { waited: timeout })
            }
            Fdo::LimitsExceeded(_) => Forward::Failed(InstanceError::Busy),
            Fdo::InvalidArgs(_) => Forward::Failed(InstanceError::Rejected),
            Fdo::UnknownMethod(_)
            | Fdo::UnknownInterface(_)
            | Fdo::UnknownObject(_)
            | Fdo::AccessDenied(_) => Forward::Failed(InstanceError::NameHeldByOther),
            _ => Forward::Failed(InstanceError::Rejected),
        },
        zbus::Error::MethodError(name, _, _) if name.as_str() == QUITTING_ERROR => {
            Forward::Quitting
        }
        // Any other error name is the owner's own: a refusal, in our words.
        zbus::Error::MethodError(..) => Forward::Failed(InstanceError::Rejected),
        other => Forward::Failed(failed(other)),
    }
}

#[cfg(test)]
mod tests {
    use zbus::DBusError as _;

    use super::*;

    #[test]
    fn the_quitting_error_is_named_after_the_app_id() {
        assert_eq!(QUITTING_ERROR, format!("{APP_ID}.Error.Quitting"));
        assert_eq!(ServiceError::quitting().name().as_str(), QUITTING_ERROR);
    }

    #[test]
    fn platform_data_goes_out_only_with_the_tokens_it_has() {
        assert!(to_dbus(&PlatformData::default()).is_empty());
        let both = PlatformData {
            activation_token: Some("a".to_owned()),
            startup_id: Some("b".to_owned()),
        };
        let keys: Vec<_> = to_dbus(&both).into_keys().collect();
        assert_eq!(keys.len(), 2);
    }

    #[test]
    fn errors_are_sorted_by_name_only() {
        let timeout = Duration::from_secs(1);
        let fdo = |error| zbus::Error::FDO(Box::new(error));
        let hostile = "\u{1b}[2J\u{202e}".repeat(1000);
        assert!(matches!(
            classify_forward_error(
                fdo(zbus::fdo::Error::ServiceUnknown(hostile.clone())),
                timeout
            ),
            Forward::OwnerGone
        ));
        assert!(matches!(
            classify_forward_error(
                fdo(zbus::fdo::Error::NameHasNoOwner(hostile.clone())),
                timeout
            ),
            Forward::OwnerGone
        ));
        assert!(matches!(
            classify_forward_error(
                fdo(zbus::fdo::Error::LimitsExceeded(hostile.clone())),
                timeout
            ),
            Forward::Failed(InstanceError::Busy)
        ));
        assert!(matches!(
            classify_forward_error(fdo(zbus::fdo::Error::InvalidArgs(hostile.clone())), timeout),
            Forward::Failed(InstanceError::Rejected)
        ));
        for other in [
            zbus::fdo::Error::UnknownMethod(hostile.clone()),
            zbus::fdo::Error::UnknownInterface(hostile.clone()),
            zbus::fdo::Error::UnknownObject(hostile.clone()),
            zbus::fdo::Error::AccessDenied(hostile.clone()),
        ] {
            assert!(matches!(
                classify_forward_error(fdo(other), timeout),
                Forward::Failed(InstanceError::NameHeldByOther)
            ));
        }
        assert!(matches!(
            classify_forward_error(fdo(zbus::fdo::Error::NoReply(hostile)), timeout),
            Forward::Failed(InstanceError::NotResponding { waited }) if waited == timeout
        ));
    }
}
