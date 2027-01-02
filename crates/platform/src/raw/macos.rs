//! macOS: every call of this crate into the system that needs `unsafe`, each behind a function that
//! does not.

use std::ptr::NonNull;

use block2::{DynBlock, RcBlock};
use objc2::rc::Retained;
use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{
    AllocAnyThread as _, DefinedClass as _, MainThreadMarker, define_class, msg_send, sel,
};
use objc2_app_kit::{
    NSSavePanel, NSWorkspace, NSWorkspaceSessionDidBecomeActiveNotification,
    NSWorkspaceSessionDidResignActiveNotification,
};
use objc2_foundation::{
    NSDistributedNotificationCenter, NSError, NSNotification, NSNotificationSuspensionBehavior,
    NSString,
};
use objc2_user_notifications::{
    UNNotificationResponse, UNUserNotificationCenter, UNUserNotificationCenterDelegate,
};
use tokio::sync::mpsc;

use crate::desktop::NotificationClick;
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
struct Clicks(mpsc::Sender<NotificationClick>);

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
            if let Ok(key) = NotificationKey::parse(name.to_string()) {
                // A full queue has clicks enough to bring the window up.
                let _ = self.ivars().0.try_send(key.into());
            }
            done.call(());
        }
    }
);

/// Sends the keys of clicked notifications to `clicks`, until the program ends. The center does not
/// keep its delegate alive, so it is never let go of; there is one.
pub(crate) fn send_clicks(
    center: &UNUserNotificationCenter,
    clicks: mpsc::Sender<NotificationClick>,
) {
    let delegate = Delegate::alloc().set_ivars(Clicks(clicks));
    // SAFETY: `init` of `NSObject`, which takes nothing and returns the object.
    let delegate: Retained<Delegate> = unsafe { msg_send![super(delegate), init] };
    center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    std::mem::forget(delegate);
}

/// What is told of the lock of the screen.
type Heard = Box<dyn Fn(bool) + Send + Sync>;

define_class!(
    // SAFETY: `NSObject` asks nothing of its subclasses, and this one does not implement `Drop`.
    #[unsafe(super(NSObject))]
    #[name = "AsyaConnectScreenLockObserver"]
    #[ivars = Heard]
    struct Observer;

    impl Observer {
        // SAFETY: a method that an observer is told through: the notification and no answer.
        #[unsafe(method(screenIsLocked:))]
        fn locked(&self, _: &NSNotification) {
            (self.ivars())(true);
        }

        // SAFETY: as above.
        #[unsafe(method(screenIsUnlocked:))]
        fn unlocked(&self, _: &NSNotification) {
            (self.ivars())(false);
        }
    }
);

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
    hear_screen_lock(Box::new(heard));
}

fn observer(heard: Heard) -> Retained<Observer> {
    let observer = Observer::alloc().set_ivars(heard);
    // SAFETY: `init` of `NSObject`, which takes nothing and returns the object.
    unsafe { msg_send![super(observer), init] }
}

/// The lock of the screen: not documented.
///
/// A program that is not in front gets notifications of other programs only when it comes back to the
/// front, unless it asks for them at once; and while the screen is locked none of ours is in front.
fn hear_screen_lock(heard: Heard) {
    let everybody = NSDistributedNotificationCenter::defaultCenter();
    let observer = observer(heard);
    for (name, told) in [
        ("com.apple.screenIsLocked", sel!(screenIsLocked:)),
        ("com.apple.screenIsUnlocked", sel!(screenIsUnlocked:)),
    ] {
        // SAFETY: the observer has both methods, with the one argument that they are given, and is never
        // let go of.
        unsafe {
            everybody.addObserver_selector_name_object_suspensionBehavior(
                &observer,
                told,
                Some(&NSString::from_str(name)),
                None,
                NSNotificationSuspensionBehavior::DeliverImmediately,
            );
        }
    }
    std::mem::forget(observer);
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    /// Only what the two methods say. That the notifications come, and at once, needs the main loop of a
    /// program and another one in front: M6.
    #[test]
    fn each_notification_has_its_method() {
        let (sender, heard) = mpsc::channel();
        let sender = std::sync::Mutex::new(sender);
        let observer = observer(Box::new(move |locked| {
            let _ = sender.lock().unwrap().send(locked);
        }));
        let name = NSString::from_str("io.github.dogusp.AsyaConnect.test");
        // SAFETY: a name and no object.
        let news = unsafe { NSNotification::notificationWithName_object(&name, None) };
        // SAFETY: the observer's own methods, which take a notification and return nothing.
        unsafe {
            let _: () = msg_send![&observer, screenIsLocked: &*news];
            let _: () = msg_send![&observer, screenIsUnlocked: &*news];
        }
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), [true, false]);
    }
}
