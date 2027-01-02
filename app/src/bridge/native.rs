//! What Qt tells the program that QML does not hear of (`cpp/platform_*.cpp` calls these, on the Qt
//! thread): the system's look, messages to the native window, links, and the end of the event loop.
//! What comes before somebody is there to hear it is kept (links) or asked for again (the look).

use std::sync::{Mutex, MutexGuard, PoisonError};

use asya_connect_platform::appearance::{AppearanceFeed, ColorScheme, Contrast};
use asya_connect_platform::instance::{MAX_URIS, UntrustedLink};
use asya_connect_platform::values::ParentWindow;

use super::qtglue::ffi::{self, SystemLook};
use crate::desktop::WindowFeed;

type OnLink = Box<dyn Fn(UntrustedLink) + Send>;
type OnLockHeard = Box<dyn Fn(bool) + Send>;

#[derive(Default)]
struct Hooks {
    look: Option<AppearanceFeed>,
    window: Option<(WindowFeed, OnLockHeard)>,
    quitting: Option<Box<dyn FnOnce() + Send>>,
}

static HOOKS: Mutex<Option<Hooks>> = Mutex::new(None);

/// Where links go, and those that came before.
struct Links {
    to: Option<OnLink>,
    early: Vec<UntrustedLink>,
}

static LINKS: Mutex<Links> = Mutex::new(Links {
    to: None,
    early: Vec::new(),
});

/// Every change of these is one assignment, so they are whole whatever panicked meanwhile.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn with_hooks<T>(use_them: impl FnOnce(&mut Hooks) -> T) -> T {
    use_them(lock(&HOOKS).get_or_insert_default())
}

/// The system's look goes into `feed`, now and at every change.
pub(crate) fn follow_look(feed: AppearanceFeed) {
    with_hooks(|hooks| hooks.look = Some(feed));
    ffi::follow_look();
}

/// The native window's messages go into `feed`; `heard` is told whether the lock of the screen is
/// heard of with each new native window.
pub(crate) fn follow_window(feed: WindowFeed, heard: OnLockHeard) {
    with_hooks(|hooks| hooks.window = Some((feed, heard)));
}

/// What is done when the event loop ends, once.
pub(crate) fn on_quitting(quitting: Box<dyn FnOnce() + Send>) {
    with_hooks(|hooks| hooks.quitting = Some(quitting));
}

/// Links go to `to` from now on, those that came before first.
pub(crate) fn on_link(to: OnLink) {
    let early = {
        let mut links = lock(&LINKS);
        std::mem::take(&mut links.early)
    };
    for link in early {
        to(link);
    }
    lock(&LINKS).to = Some(to);
}

/// The look as the platform crate knows it.
fn known(look: SystemLook) -> (Option<ColorScheme>, Option<Contrast>) {
    let scheme = look.known.then_some(if look.dark {
        ColorScheme::Dark
    } else {
        ColorScheme::Light
    });
    let contrast = if look.high_contrast {
        Contrast::High
    } else {
        Contrast::Normal
    };
    (scheme, Some(contrast))
}

pub(super) fn look_changed(look: SystemLook) {
    let feed = with_hooks(|hooks| hooks.look.clone());
    if let Some(feed) = feed {
        let (scheme, contrast) = known(look);
        feed.set(scheme, contrast);
    }
}

pub(super) fn window_message(number: u32, parameter: usize) {
    with_hooks(|hooks| {
        if let Some((feed, _)) = &hooks.window {
            feed.message(number, parameter);
        }
    });
}

pub(super) fn native_window_made(id: isize) {
    with_hooks(|hooks| {
        // The first one is made before anybody follows it, and is asked for then.
        let Some((feed, heard)) = &hooks.window else {
            return;
        };
        let result = feed.window_changed(ParentWindow::windows(id).ok().as_ref());
        if let Err(error) = &result {
            tracing::warn!("{error}: only the vault's own time limit locks it");
        }
        heard(result.is_ok());
    });
}

pub(super) fn link_opened(link: &str) {
    let Ok(link) = UntrustedLink::new(link) else {
        // Not quoted: it is not even what a link may be made of.
        tracing::warn!("another program gave Asya Connect something that is no link");
        return;
    };
    let mut links = lock(&LINKS);
    let Links { to, early } = &mut *links;
    match to {
        Some(to) => to(link),
        None if early.len() < MAX_URIS => early.push(link),
        None => tracing::warn!("too many links before the window was there; one is dropped"),
    }
}

pub(super) fn quitting() {
    // Not called while the hooks are held: it takes its time, and Qt may tell more meanwhile.
    let quitting = with_hooks(|hooks| hooks.quitting.take());
    if let Some(quitting) = quitting {
        quitting();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn the_look_is_passed_on_as_far_as_it_is_known() {
        let look = |known, dark, high_contrast| SystemLook {
            known,
            dark,
            high_contrast,
        };
        assert_eq!(
            known(look(true, true, false)),
            (Some(ColorScheme::Dark), Some(Contrast::Normal))
        );
        assert_eq!(
            known(look(true, false, true)),
            (Some(ColorScheme::Light), Some(Contrast::High))
        );
        assert_eq!(known(look(false, true, false)).0, None);
    }

    /// The one test that uses the links' place: it is the process's own.
    #[test]
    fn links_from_before_the_window_are_kept_and_come_first() {
        link_opened("ssh://first.example");
        link_opened("not a link");
        let (sender, links) = mpsc::channel();
        on_link(Box::new(move |link| {
            let _ = sender.send(link);
        }));
        link_opened("rdp://second.example");
        let links: Vec<String> = links.try_iter().map(|link| link.to_string()).collect();
        assert_eq!(links, ["ssh://first.example", "rdp://second.example"]);
    }

    /// As above, for what is done at the end.
    #[test]
    fn the_end_is_told_once() {
        let times = Arc::new(Mutex::new(0));
        on_quitting(Box::new({
            let times = Arc::clone(&times);
            move || *lock(&times) += 1
        }));
        quitting();
        quitting();
        assert_eq!(*lock(&times), 1);
    }
}
