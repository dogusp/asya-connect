//! Windows and macOS: the look comes from Qt, which hears of it from the system on the window's
//! thread and puts it into a feed.

use std::time::Duration;

use asya_connect_platform::appearance::{
    Appearance, AppearanceFeed, AppearanceWatch, appearance_from_toolkit,
};

use super::Place;

#[derive(Debug)]
pub(super) struct Look {
    feed: AppearanceFeed,
    watch: AppearanceWatch,
}

impl Look {
    /// The default until Qt runs and fills the feed in, which is before the window is made.
    pub(super) async fn start(_place: &Place, _context: bool, _patience: Duration) -> Self {
        let (feed, watch) = appearance_from_toolkit();
        Self { feed, watch }
    }

    pub(super) fn current(&self) -> Appearance {
        self.watch.current()
    }

    pub(super) fn feed(&self) -> Option<AppearanceFeed> {
        Some(self.feed.clone())
    }

    /// The next change. What was put in before this is asked first counts as one; it is told once more.
    pub(super) async fn next(&mut self) -> Option<Appearance> {
        self.watch.next_change().await
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_platform::appearance::{ColorScheme, Contrast, Theme};

    use super::*;

    #[tokio::test]
    async fn what_the_toolkit_says_is_the_look() {
        let mut look = Look::start(&Place::default(), true, Duration::ZERO).await;
        assert_eq!(look.current().theme(), Theme::DEFAULT);
        let feed = look.feed().unwrap();
        feed.set(Some(ColorScheme::Light), Some(Contrast::High));
        assert_eq!(look.current().theme(), Theme::Light);
        assert_eq!(
            look.next().await.map(|look| look.contrast),
            Some(Contrast::High)
        );
    }
}
