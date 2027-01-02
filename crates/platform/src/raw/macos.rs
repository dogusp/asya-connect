//! macOS: every call of this crate into the system that needs `unsafe`, each behind a function that
//! does not.

use std::ptr::NonNull;

use block2::{DynBlock, RcBlock};
use objc2::rc::Retained;
use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{AllocAnyThread as _, DefinedClass as _, MainThreadMarker, define_class, msg_send};
use objc2_app_kit::{
    NSSavePanel, NSWorkspace, NSWorkspaceSessionDidBecomeActiveNotification,
    NSWorkspaceSessionDidResignActiveNotification,
};
use objc2_foundation::{NSDistributedNotificationCenter, NSError, NSNotification, NSString};
use objc2_user_notifications::{
    UNNotificationResponse, UNUserNotificationCenter, UNUserNotificationCenterDelegate,
};
use tokio::sync::mpsc;

use crate::values::NotificationKey;

/// Closes an open panel as its Cancel button does.
pub(crate) fn cancel_panel(panel: &NSSavePanel, _main: MainThreadMarker) {
    // SAFETY: no sender, which an action method allows; on the main thread, as the marker says.
    unsafe { panel.cancel(None) };
}

/// The number of an error that a completion block got; `None` when there was no error.
pub(crate) fn error_code(error: *mut NSError) -> Option<isize> {
    // SAFETY: the system gives a block either null or an error that lives while the block runs.
    unsafe { error.as_ref() }.map(NSError::code)
}

/// What the clicks on notifications go to.
struct Clicks(mpsc::Sender<NotificationKey>);

define_class!(
    // SAFETY: `NSObject` asks nothing of its subclasses, and this one does not implement `Drop`.
    #[unsafe(super(NSObject))]
    #[name = "AsyaConnectNotificationDelegate"]
    #[ivars = Clicks]
    struct Delegate;

    // SAFETY: the protocol has no conditions.
    unsafe impl NSObjectProtocol for Delegate {}

    // SAFETY: the method has the protocol's signature.
    unsafe impl UNUserNotificationCenterDelegate for Delegate {
        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn clicked(
            &self,
            _center: &UNUserNotificationCenter,
            response: &UNNotificationResponse,
            done: &DynBlock<dyn Fn()>,
        ) {
            let name = response.notification().request().identifier();
            if let Ok(key) = NotificationKey::new(name.to_string()) {
                // A full queue has clicks enough to bring the window up.
                let _ = self.ivars().0.try_send(key);
            }
            done.call(());
        }
    }
);

/// Sends the keys of clicked notifications to `clicks`, until the program ends. The center does not
/// keep its delegate alive, so it is never let go of; there is one.
pub(crate) fn send_clicks(
    center: &UNUserNotificationCenter,
    clicks: mpsc::Sender<NotificationKey>,
) {
    let delegate = Delegate::alloc().set_ivars(Clicks(clicks));
    // SAFETY: `init` of `NSObject`, which takes nothing and returns the object.
    let delegate: Retained<Delegate> = unsafe { msg_send![super(delegate), init] };
    center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    std::mem::forget(delegate);
}

/// Calls `heard` when the system says that the user's session is locked (`true`) or free again, until
/// the program ends. Both ways are listened to; the same news may come twice.
pub(crate) fn hear_session(
    heard: impl Fn(bool) + Clone + Send + Sync + 'static,
    _main: MainThreadMarker,
) {
    let block = |locked: bool| {
        let heard = heard.clone();
        RcBlock::new(move |_: NonNull<NSNotification>| heard(locked))
    };
    // Switching to another user: documented.
    let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
    // SAFETY: names that the system defines for the life of the program.
    let (resigned, became) = unsafe {
        (
            NSWorkspaceSessionDidResignActiveNotification,
            NSWorkspaceSessionDidBecomeActiveNotification,
        )
    };
    for (name, locked) in [(resigned, true), (became, false)] {
        // SAFETY: no object and no queue, and a block that may run on any thread. What is returned is
        // never let go of, so the observer stays.
        std::mem::forget(unsafe {
            workspace.addObserverForName_object_queue_usingBlock(
                Some(name),
                None,
                None,
                &block(locked),
            )
        });
    }
    // The lock of the screen: not documented.
    let everybody = NSDistributedNotificationCenter::defaultCenter();
    for (name, locked) in [
        ("com.apple.screenIsLocked", true),
        ("com.apple.screenIsUnlocked", false),
    ] {
        // SAFETY: as above.
        std::mem::forget(unsafe {
            everybody.addObserverForName_object_queue_usingBlock(
                Some(&NSString::from_str(name)),
                None,
                None,
                &block(locked),
            )
        });
    }
}
