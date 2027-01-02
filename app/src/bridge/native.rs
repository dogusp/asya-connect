//! What Qt tells the program that QML does not hear of (`cpp/platform_*.cpp` calls these, on the Qt
//! thread): the system's look, messages to the native window, links, and the end of the event loop.
//! What comes before somebody is there to hear it is kept (links) or asked for again (the look).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use asya_connect_platform::appearance::{AppearanceFeed, ColorScheme, Contrast};
use asya_connect_platform::instance::{MAX_URIS, UntrustedLink};
use asya_connect_platform::values::ParentWindow;

use super::qtglue::ffi::{self, SystemLook};
use crate::desktop::WindowFeed;

/// Takes a link, and what is dropped once the link was dealt with.
type OnLink = Box<dyn Fn(UntrustedLink, Handled) + Send>;

/// A link on its way counts as long as this lives ([`MAX_URIS`] at a time).
pub(crate) struct Handled {
    _counted: Arc<()>,
}

#[derive(Default)]
struct Hooks {
    look: Option<AppearanceFeed>,
    window: Option<Arc<WindowFeed>>,
    quitting: Option<Box<dyn FnOnce() + Send>>,
    used: Option<Heard>,
    activated: Option<Heard>,
}

/// Called each time something happens.
type Heard = Arc<dyn Fn() + Send + Sync>;

static HOOKS: Mutex<Option<Hooks>> = Mutex::new(None);

/// Where links go, and those that came before.
struct Links {
    to: Option<OnLink>,
    early: Vec<UntrustedLink>,
    /// Each link on its way holds one of these.
    on_the_way: Option<Arc<()>>,
}

impl Links {
    /// Hands `link` on, unless as many are on their way as a later start may send at once.
    fn pass(&mut self, link: UntrustedLink) {
        let Some(to) = &self.to else {
            if self.early.len() < MAX_URIS {
                self.early.push(link);
            } else {
                tracing::warn!("too many links before the window was there; one is dropped");
            }
            return;
        };
        let counted = self.on_the_way.get_or_insert_default();
        // This one and one for each link.
        if Arc::strong_count(counted) > MAX_URIS {
            tracing::warn!("too many links at once; one is dropped");
            return;
        }
        let handled = Handled {
            _counted: Arc::clone(counted),
        };
        to(link, handled);
    }
}

static LINKS: Mutex<Links> = Mutex::new(Links {
    to: None,
    early: Vec::new(),
    on_the_way: None,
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

/// The native window's messages go into `feed`, and each new native window.
pub(crate) fn follow_window(feed: WindowFeed) {
    with_hooks(|hooks| hooks.window = Some(Arc::new(feed)));
}

/// What is done when the event loop ends, once.
pub(crate) fn on_quitting(quitting: Box<dyn FnOnce() + Send>) {
    with_hooks(|hooks| hooks.quitting = Some(quitting));
}

/// What is done each time the user does something in one of our windows. It must return at once.
pub(crate) fn on_use(used: Heard) {
    with_hooks(|hooks| hooks.used = Some(used));
}

/// What is done each time the main window comes to the front. It must return at once.
pub(crate) fn on_activated(activated: Heard) {
    with_hooks(|hooks| hooks.activated = Some(activated));
}

/// Links go to `to` from now on, those that came before first.
pub(crate) fn on_link(to: OnLink) {
    let mut links = lock(&LINKS);
    links.to = Some(to);
    for link in std::mem::take(&mut links.early) {
        links.pass(link);
    }
}

/// Lets Qt's events come for at most `patience`, before any window, until a link is among them. Returns
/// the links.
pub(crate) fn wait_for_links(patience: Duration) -> Vec<UntrustedLink> {
    /// Long enough for the links of one click to come together.
    const SLICE: Duration = Duration::from_millis(50);
    let started = Instant::now();
    loop {
        let before = lock(&LINKS).early.len();
        ffi::run_events(i32::try_from(SLICE.as_millis()).unwrap_or(i32::MAX));
        let mut links = lock(&LINKS);
        // With one there, until no more come.
        let all_there = before > 0 && links.early.len() == before;
        if all_there || started.elapsed() >= patience {
            return std::mem::take(&mut links.early);
        }
    }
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

/// Used without holding the hooks: what it asks of Windows may send the window another message.
fn window_feed() -> Option<Arc<WindowFeed>> {
    with_hooks(|hooks| hooks.window.clone())
}

pub(crate) fn window_message(number: u32, parameter: usize) {
    if let Some(feed) = window_feed() {
        feed.message(number, parameter);
    }
}

pub(crate) fn native_window_made(id: isize) {
    // The first one is made before anybody follows it, and is asked for then.
    let Some(feed) = window_feed() else {
        return;
    };
    // The window hears of it through the watch, and it is tried again there.
    if let Err(error) = feed.window_changed(ParentWindow::windows(id).ok().as_ref()) {
        tracing::warn!("the window was made anew: {error}");
    }
}

pub(super) fn link_opened(link: &str) {
    let Ok(link) = UntrustedLink::new(link) else {
        // Not quoted: it is not even what a link may be made of.
        tracing::warn!("another program gave Asya Connect something that is no link");
        return;
    };
    lock(&LINKS).pass(link);
}

pub(super) fn user_input() {
    let used = with_hooks(|hooks| hooks.used.clone());
    if let Some(used) = used {
        used();
    }
}

/// The main window came to the front (QML tells it).
pub(super) fn window_activated() {
    let activated = with_hooks(|hooks| hooks.activated.clone());
    if let Some(activated) = activated {
        activated();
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
        on_link(Box::new(move |link, handled| {
            let _ = sender.send((link, handled));
        }));
        link_opened("rdp://second.example");
        let came: Vec<_> = links.try_iter().collect();
        let names: Vec<String> = came.iter().map(|(link, _)| link.to_string()).collect();
        assert_eq!(names, ["ssh://first.example", "rdp://second.example"]);

        // As many as a later start may send wait at a time, and the next come once those are done.
        for _ in 0..MAX_URIS {
            link_opened("vnc://more.example");
        }
        let more: Vec<_> = links.try_iter().collect();
        assert_eq!(came.len() + more.len(), MAX_URIS);
        drop((came, more));
        link_opened("vnc://later.example");
        assert_eq!(links.try_iter().count(), 1);
    }

    /// As above, for what the user does.
    #[test]
    fn each_use_and_each_activation_is_told() {
        let times = Arc::new(Mutex::new((0, 0)));
        // Nobody is there to hear it yet.
        user_input();
        on_use(Arc::new({
            let times = Arc::clone(&times);
            move || lock(&times).0 += 1
        }));
        on_activated(Arc::new({
            let times = Arc::clone(&times);
            move || lock(&times).1 += 1
        }));
        user_input();
        user_input();
        window_activated();
        assert_eq!(*lock(&times), (2, 1));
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
