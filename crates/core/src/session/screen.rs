//! A session's framebuffers: made by this process when the worker asks for them (docs/PORT.md 4.2).
//!
//! Making them can take up to 512 MiB from the system, so it happens on the blocking pool, and at
//! most once per display frame however often the worker asks. If the interface still holds frames of
//! older memory, it is tried again until it has let go of them.

use std::sync::Arc;
use std::time::Duration;

use asya_connect_ipc::{BufferOrder, Error, FrameError, NewBuffers};
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// The time of one frame at 60 a second: nobody sees more sizes than that.
const DISPLAY_FRAME: Duration = Duration::from_millis(16);

/// The order under way, if there is one.
#[derive(Debug, Default)]
pub(super) struct Screen {
    order: Option<Arc<BufferOrder>>,
    making: Option<JoinHandle<Result<NewBuffers, Error>>>,
    /// Not before this.
    next: Option<Instant>,
}

impl Screen {
    /// Takes the worker's order. The endpoint lets no second one through before the first was
    /// answered.
    pub(super) fn ordered(&mut self, order: BufferOrder) {
        self.order = Some(Arc::new(order));
    }

    /// The buffers of the order; waits for ever while there is none. Cancel safe.
    ///
    /// # Errors
    ///
    /// When the system has no memory for them, or the runtime is going down.
    pub(super) async fn made(&mut self) -> Result<NewBuffers, Error> {
        loop {
            let Some(order) = &self.order else {
                return std::future::pending().await;
            };
            let making = match &mut self.making {
                Some(making) => making,
                None => {
                    if let Some(next) = self.next {
                        tokio::time::sleep_until(next).await;
                    }
                    self.next = Some(Instant::now() + DISPLAY_FRAME);
                    let order = Arc::clone(order);
                    self.making
                        .insert(tokio::task::spawn_blocking(move || order.make()))
                }
            };
            let made = making.await;
            self.making = None;
            match made {
                Ok(Err(Error::Frame(FrameError::TooManyAlive(_)))) => {}
                Ok(made) => {
                    self.order = None;
                    return made;
                }
                Err(interrupted) => {
                    self.order = None;
                    return Err(Error::Io(std::io::Error::other(interrupted)));
                }
            }
        }
    }
}
