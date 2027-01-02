//! The calls into the system. What the product does too is done as in `crates/platform/src/raw/macos.rs` and
//! `desktop/macos.rs`.

use std::ffi::{CStr, c_int, c_void};
use std::ptr::NonNull;
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};

use block2::{DynBlock, RcBlock};
use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use dispatch2::DispatchQueue;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{
    AllocAnyThread as _, DefinedClass as _, MainThreadMarker, define_class, msg_send, sel,
};
use objc2_app_kit::{
    NSBackingStoreType, NSSavePanel, NSView, NSWindow, NSWindowStyleMask, NSWorkspace,
    NSWorkspaceSessionDidBecomeActiveNotification, NSWorkspaceSessionDidResignActiveNotification,
};
use objc2_foundation::{
    NSDistributedNotificationCenter, NSError, NSNotification, NSNotificationSuspensionBehavior,
    NSPoint, NSRect, NSSize, NSString,
};
use objc2_user_notifications::{
    UNNotificationResponse, UNUserNotificationCenter, UNUserNotificationCenterDelegate,
};

/// Something that was told, and when.
pub struct Event {
    pub at: Instant,
    pub what: String,
}

impl Event {
    fn now(what: impl Into<String>) -> Self {
        Self {
            at: Instant::now(),
            what: what.into(),
        }
    }
}

/// Does something on the main thread and waits for it, ten seconds at most.
pub fn on_main<T: Send + 'static>(
    what: impl FnOnce(MainThreadMarker) -> T + Send + 'static,
) -> Result<T, String> {
    let (sender, answer) = mpsc::channel();
    DispatchQueue::main().exec_async(move || {
        if let Some(main) = MainThreadMarker::new() {
            let _ = sender.send(what(main));
        }
    });
    answer
        .recv_timeout(Duration::from_secs(10))
        .map_err(|_| "the main loop did not get to it within 10 s".to_owned())
}

// ---- Panels and windows ----------------------------------------------------------------------------------

/// Closes an open panel as its Cancel button does.
pub fn cancel_panel(panel: &NSSavePanel, _main: MainThreadMarker) {
    // SAFETY: no sender, which an action method allows; on the main thread, as the marker says.
    unsafe { panel.cancel(None) };
}

/// A small window, shown.
pub fn window(title: &str, main: MainThreadMarker) -> Retained<NSWindow> {
    let place = NSRect::new(NSPoint::new(200.0, 300.0), NSSize::new(640.0, 400.0));
    // SAFETY: a new window on the main thread.
    let window = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            main.alloc(),
            place,
            NSWindowStyleMask::Titled,
            NSBackingStoreType::Buffered,
            false,
        )
    };
    // SAFETY: then closing it does not free what we still have.
    unsafe { window.setReleasedWhenClosed(false) };
    window.setTitle(&NSString::from_str(title));
    window.makeKeyAndOrderFront(None);
    window
}

pub fn class_name(object: &AnyObject) -> String {
    object.class().name().to_string_lossy().into_owned()
}

/// The classes of a view and of what is in it.
pub fn classes(view: &NSView, depth: u32, found: &mut Vec<String>) {
    let name = class_name(view);
    if !found.contains(&name) {
        found.push(name);
    }
    if depth > 0 {
        for inner in view.subviews().to_vec() {
            classes(&inner, depth - 1, found);
        }
    }
}

// ---- Notifications ---------------------------------------------------------------------------------------

pub fn error_text(error: *mut NSError) -> Option<String> {
    // SAFETY: the system gives a block either null or an error that lives while the block runs.
    let error = unsafe { error.as_ref() }?;
    Some(format!("{} {}", error.domain(), error.code()))
}

define_class!(
    // SAFETY: `NSObject` asks nothing of its subclasses, and this one does not implement `Drop`.
    #[unsafe(super(NSObject))]
    #[name = "AsyaConnectProbeDelegate"]
    #[ivars = Sender<Event>]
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
            let _ = self.ivars().send(Event::now(name.to_string()));
            done.call(());
        }
    }
);

/// Sends the names of clicked notifications to `clicks`, until the program ends.
pub fn send_clicks(center: &UNUserNotificationCenter, clicks: Sender<Event>) {
    let delegate = Delegate::alloc().set_ivars(clicks);
    // SAFETY: `init` of `NSObject`, which takes nothing and returns the object.
    let delegate: Retained<Delegate> = unsafe { msg_send![super(delegate), init] };
    center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    std::mem::forget(delegate);
}

// ---- The lock of the screen ------------------------------------------------------------------------------

struct Listener {
    /// How it asked to be told.
    how: &'static str,
    events: Sender<Event>,
}

define_class!(
    // SAFETY: `NSObject` asks nothing of its subclasses, and this one does not implement `Drop`.
    #[unsafe(super(NSObject))]
    #[name = "AsyaConnectProbeObserver"]
    #[ivars = Listener]
    struct Observer;

    impl Observer {
        // SAFETY: a method that an observer is told through: the notification and no answer.
        #[unsafe(method(told:))]
        fn told(&self, news: &NSNotification) {
            let Listener { how, events } = self.ivars();
            let _ = events.send(Event::now(format!("{} {how}", news.name())));
        }
    }
);

pub const LOCKED: &str = "com.apple.screenIsLocked";
pub const UNLOCKED: &str = "com.apple.screenIsUnlocked";
/// As the product asks, and as one gets it who does not say anything.
pub const AT_ONCE: &str = "at once";
pub const WHEN_IN_FRONT: &str = "by default";
pub const RESIGNED: &str = "NSWorkspaceSessionDidResignActive";
pub const BECAME: &str = "NSWorkspaceSessionDidBecomeActive";

/// Listens in every way until the program ends.
pub fn hear(events: &Sender<Event>, _main: MainThreadMarker) {
    let everybody = NSDistributedNotificationCenter::defaultCenter();
    for (how, behaviour) in [
        (
            AT_ONCE,
            NSNotificationSuspensionBehavior::DeliverImmediately,
        ),
        (WHEN_IN_FRONT, NSNotificationSuspensionBehavior::Coalesce),
    ] {
        let observer = Observer::alloc().set_ivars(Listener {
            how,
            events: events.clone(),
        });
        // SAFETY: `init` of `NSObject`, which takes nothing and returns the object.
        let observer: Retained<Observer> = unsafe { msg_send![super(observer), init] };
        for name in [LOCKED, UNLOCKED] {
            // SAFETY: the observer has the method, with the one argument that it is given, and is never let go of.
            unsafe {
                everybody.addObserver_selector_name_object_suspensionBehavior(
                    &observer,
                    sel!(told:),
                    Some(&NSString::from_str(name)),
                    None,
                    behaviour,
                );
            }
        }
        std::mem::forget(observer);
    }
    let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
    // SAFETY: names that the system defines for the life of the program.
    let (resigned, became) = unsafe {
        (
            NSWorkspaceSessionDidResignActiveNotification,
            NSWorkspaceSessionDidBecomeActiveNotification,
        )
    };
    for (name, what) in [(resigned, RESIGNED), (became, BECAME)] {
        let events = events.clone();
        let block = RcBlock::new(move |_: NonNull<NSNotification>| {
            let _ = events.send(Event::now(what));
        });
        // SAFETY: no object and no queue, and a block that may run on any thread. The observer stays.
        std::mem::forget(unsafe {
            workspace.addObserverForName_object_queue_usingBlock(Some(name), None, None, &block)
        });
    }
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
}

/// What the window server says of this session: is the screen locked, is the session the one that is shown?
/// `None`: there is no such session.
pub fn session() -> Option<(bool, bool)> {
    // SAFETY: takes nothing; gives null or a dictionary that is ours to release.
    let all: CFDictionary<CFString, CFType> = unsafe {
        let all = CGSessionCopyCurrentDictionary();
        if all.is_null() {
            return None;
        }
        CFDictionary::wrap_under_create_rule(all)
    };
    let yes = |key: &str| {
        all.find(CFString::new(key)).is_some_and(|value| {
            let boolean = value.downcast::<CFBoolean>().map(bool::from);
            let number = || value.downcast::<CFNumber>()?.to_i64();
            boolean.unwrap_or_else(|| number().is_some_and(|number| number != 0))
        })
    };
    // Apple's header names only the second.
    Some((
        yes("CGSSessionScreenIsLocked"),
        yes("kCGSSessionOnConsoleKey"),
    ))
}

// ---- Who draws the panel ---------------------------------------------------------------------------------

/// The processes whose program has `part` in its path.
pub fn processes(part: &str) -> Vec<c_int> {
    let mut list: Vec<c_int> = vec![0; 8192];
    let size = (list.len() * size_of::<c_int>()) as c_int;
    // SAFETY: the list has the size that is named.
    let count = unsafe { libc::proc_listallpids(list.as_mut_ptr().cast::<c_void>(), size) };
    list.truncate(usize::try_from(count).unwrap_or(0));
    list.retain(|pid| {
        let mut path = [0_u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: the place has the size that is named.
        let length =
            unsafe { libc::proc_pidpath(*pid, path.as_mut_ptr().cast(), path.len() as u32) };
        let length = usize::try_from(length).unwrap_or(0);
        String::from_utf8_lossy(&path[..length]).contains(part)
    });
    list
}

/// The files of the libraries that are loaded into this process.
pub fn libraries() -> Vec<String> {
    // SAFETY: takes nothing.
    let count = unsafe { libc::_dyld_image_count() };
    (0..count)
        .filter_map(|index| {
            // SAFETY: null for a number that is gone; otherwise a text that stays as long as the library, and
            // none is unloaded here.
            let name = unsafe { libc::_dyld_get_image_name(index) };
            // SAFETY: as above.
            (!name.is_null()).then(|| unsafe { CStr::from_ptr(name) })
        })
        .map(|name| name.to_string_lossy().into_owned())
        .collect()
}
