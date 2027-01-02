//! The desktop's light or dark and contrast preferences.
//!
//! On Linux the Settings portal says them (`appearance/linux.rs`), on Windows and macOS the toolkit
//! that draws the window ([`appearance_from_toolkit`]). Whoever follows them has an
//! [`AppearanceWatch`] on every system.
//!
//! When nobody says them, Asya Connect follows its own default: [`Theme::DEFAULT`], dark, and normal
//! contrast. That is reported ([`AppearanceWatch::color_scheme_offered`]), never guessed from a
//! desktop's own files.

#[cfg(target_os = "linux")]
mod linux;

use std::sync::Arc;

use tokio::sync::watch;

#[cfg(target_os = "linux")]
pub use linux::AppearanceError;

/// The desktop's colour-scheme preference.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
pub enum ColorScheme {
    /// The desktop has no preference (or did not say): Asya Connect uses [`Theme::DEFAULT`].
    #[default]
    NoPreference,
    /// The desktop prefers dark.
    Dark,
    /// The desktop prefers light.
    Light,
}

/// The desktop's contrast preference.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
pub enum Contrast {
    /// Normal contrast (no preference).
    #[default]
    Normal,
    /// The user asked for higher contrast.
    High,
}

/// The theme Asya Connect draws with: DESIGN.md's dark or light tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Theme {
    /// The dark tokens.
    Dark,
    /// The light tokens.
    Light,
}

impl Theme {
    /// The theme when the desktop has no preference or cannot be asked: dark. DESIGN.md draws
    /// every screen in dark and only some in light, so dark is the reference look; a
    /// connection manager is mostly terminals and remote screens, which DESIGN sets on a dark
    /// surround; and Settings -> Appearance lets the user choose otherwise.
    pub const DEFAULT: Self = Self::Dark;
}

/// The desktop's appearance preferences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Appearance {
    /// Light or dark.
    pub color_scheme: ColorScheme,
    /// Normal or high contrast.
    pub contrast: Contrast,
}

impl Appearance {
    /// What Asya Connect assumes when the desktop cannot be asked: no preference, normal contrast.
    pub const FALLBACK: Self = Self {
        color_scheme: ColorScheme::NoPreference,
        contrast: Contrast::Normal,
    };

    /// The theme for this preference: the desktop's choice, or [`Theme::DEFAULT`] without one.
    #[must_use]
    pub fn theme(&self) -> Theme {
        match self.color_scheme {
            ColorScheme::Dark => Theme::Dark,
            ColorScheme::Light => Theme::Light,
            ColorScheme::NoPreference => Theme::DEFAULT,
        }
    }
}

/// What is known of the appearance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Known {
    appearance: Appearance,
    color_scheme_offered: bool,
    contrast_offered: bool,
}

/// The desktop's appearance, read once and then followed.
///
/// [`AppearanceWatch::current`] is the preference now; [`AppearanceWatch::next_change`] waits for the
/// next change. Only the latest state is kept, and nothing ever waits for the application. On Linux a
/// task of its own follows the portal (`AppearanceWatch::start`), and dropping the watch stops it; on
/// Windows and macOS the window tells it ([`appearance_from_toolkit`]).
#[derive(Debug)]
pub struct AppearanceWatch {
    known: watch::Receiver<Known>,
    _task: Option<Task>,
}

/// A task that ends with whoever needs it. Only the portal is followed by one.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug)]
struct Task(tokio::task::JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl AppearanceWatch {
    /// The preference now.
    #[must_use]
    pub fn current(&self) -> Appearance {
        self.known.borrow().appearance
    }

    /// Whether the desktop tells light from dark. When it does not, Settings -> Appearance says so.
    #[must_use]
    pub fn color_scheme_offered(&self) -> bool {
        self.known.borrow().color_scheme_offered
    }

    /// Whether the desktop tells its contrast.
    #[must_use]
    pub fn contrast_offered(&self) -> bool {
        self.known.borrow().contrast_offered
    }

    /// Waits for the preference to change and returns it; changes that came while nobody waited are
    /// folded into the latest. Returns `None` when no more changes can come;
    /// [`AppearanceWatch::current`] stays the last known.
    pub async fn next_change(&mut self) -> Option<Appearance> {
        match self.known.changed().await {
            Ok(()) => Some(self.known.borrow_and_update().appearance),
            Err(_closed) => None,
        }
    }
}

/// Where the window says what the system's look is, from Qt's style hints. Cheap to clone.
#[derive(Debug, Clone)]
pub struct AppearanceFeed(Arc<watch::Sender<Known>>);

impl AppearanceFeed {
    /// The look now: at the start, and at every `colorSchemeChanged` and contrast change. `None` is
    /// for what the toolkit does not know; that is then not offered and at its fallback.
    pub fn set(&self, color_scheme: Option<ColorScheme>, contrast: Option<Contrast>) {
        let known = Known {
            appearance: Appearance {
                color_scheme: color_scheme.unwrap_or_default(),
                contrast: contrast.unwrap_or_default(),
            },
            color_scheme_offered: color_scheme.is_some(),
            contrast_offered: contrast.is_some(),
        };
        publish(&self.0, known);
    }
}

/// An appearance that the window tells, for Windows and macOS: both systems give it to the toolkit,
/// which needs it for itself. Until the first [`AppearanceFeed::set`] it is [`Appearance::FALLBACK`].
#[must_use]
pub fn appearance_from_toolkit() -> (AppearanceFeed, AppearanceWatch) {
    let (sender, known) = watch::channel(Known::default());
    (
        AppearanceFeed(Arc::new(sender)),
        AppearanceWatch { known, _task: None },
    )
}

/// Keeps what is known; a change is only what changes the look.
fn publish(sender: &watch::Sender<Known>, known: Known) {
    sender.send_if_modified(|before| {
        let changed = before.appearance != known.appearance;
        *before = known;
        changed
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_window_feeds_the_watch() {
        let (feed, mut watch) = appearance_from_toolkit();
        assert_eq!(watch.current(), Appearance::FALLBACK);
        assert!(!watch.color_scheme_offered());
        feed.set(Some(ColorScheme::Light), None);
        assert!(watch.color_scheme_offered() && !watch.contrast_offered());
        assert_eq!(
            watch.next_change().await.map(|a| a.color_scheme),
            Some(ColorScheme::Light)
        );
        // The same look again is no change; the next one is.
        feed.set(Some(ColorScheme::Light), Some(Contrast::Normal));
        assert!(watch.contrast_offered());
        feed.set(Some(ColorScheme::Light), Some(Contrast::High));
        assert_eq!(
            watch.next_change().await.map(|a| a.contrast),
            Some(Contrast::High)
        );
        drop(feed);
        assert_eq!(watch.next_change().await, None);
        assert_eq!(watch.current().contrast, Contrast::High);
    }

    #[test]
    fn no_preference_falls_back_to_dark() {
        assert_eq!(Appearance::FALLBACK.theme(), Theme::Dark);
        assert_eq!(Appearance::FALLBACK, Appearance::default());
        let light = Appearance {
            color_scheme: ColorScheme::Light,
            contrast: Contrast::High,
        };
        assert_eq!(light.theme(), Theme::Light);
        let dark = Appearance {
            color_scheme: ColorScheme::Dark,
            contrast: Contrast::Normal,
        };
        assert_eq!(dark.theme(), Theme::Dark);
    }
}
