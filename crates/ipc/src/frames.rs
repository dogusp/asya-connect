//! Both sides' bookkeeping of a session's framebuffers, and the hand-over protocol of
//! ARCHITECTURE section 2.4 that it enforces.
//!
//! **Who makes them.** The worker asks for two buffers of a size
//! ([`crate::FromWorker::NeedBuffers`]), the main process makes them ([`BufferOrder`]) and sends
//! both. At most one request is open, and while it is, the worker sends no frame.
//!
//! **What a worker can make it cost.** The main process can let go of its own mapping, but never of
//! the worker's: a worker that keeps what it was given keeps those pages alive, whatever is counted
//! here. So two things are limited:
//!
//! - at most [`MAX_BUFFERS_ALIVE`] buffers of a session are in use in the main process: two that are
//!   still being drawn from while a resize brings two new ones;
//! - a session keeps its two pieces of memory and gets them again for every size that fits into
//!   them. New memory is made only when it must be larger, and then at least half as large again as
//!   the old. So all that is ever made for one session is at most [`MAX_SESSION_BUFFER_BYTES`],
//!   however often and for however long its worker asks.
//!
//! **Who may write.** A buffer belongs to the worker until a [`crate::FromWorker::Damage`] hands it
//! over, and to the main process until it sends [`crate::ToWorker::BufferReleased`]. The main
//! process's [`FrameReceiver`] refuses a worker that breaks this; the worker's [`FrameSender`]
//! cannot break it. New buffers all belong to the worker; an old one that the main process still
//! holds then is simply let go of.
//!
//! The main process keeps one texture per session and uploads only the damaged rectangles of each
//! frame into it. So a frame's buffer needs correct pixels only inside its own rectangles, and the
//! rectangles are everything that changed since the previous frame. When no buffer is free, the
//! worker keeps adding to the pending damage instead of queueing frames: intermediate frames are
//! dropped, never queued without bound.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::bounded::BoundedVec;
use crate::error::{Error, FrameError};
use crate::handle::OwnedRaw;
use crate::message::{BufferId, DamageRect, FromWorker, MAX_BUFFERS, MAX_DAMAGE_RECTS, ToWorker};
use crate::shm::{BufferGeometry, BufferTrace, Pages, ReadOnlyBuffer, WritableBuffer};

/// The most framebuffers of one session whose memory the main process has at a time, those that
/// were replaced and are still being uploaded included.
pub const MAX_BUFFERS_ALIVE: usize = 2 * MAX_BUFFERS as usize;

/// The most memory ever made for the framebuffers of one session, in its whole life: 2 GiB.
///
/// Each piece is at least 1.5 times the one before it, unless it is [`crate::MAX_BUFFER_BYTES`],
/// which is the last one there can be. Of the others the largest is smaller than that, and together
/// they are less than `1 + 2/3 + 4/9 + … = 3` times the largest. So one buffer costs less than
/// 4 × 256 MiB, and the session's two less than 2 GiB.
///
/// It is a limit for the life of the session and not one for a time, because honest use cannot come
/// near it: dragging a window larger and smaller over a 5K screen (5120 × 2880, 56 MiB a buffer)
/// makes less than 5.7 × 56 MiB a buffer, 640 MiB in all, whether it takes a second or an
/// hour. New buffers for each size, two sizes a second for five minutes, would have been 66 GiB, and
/// a limit above that would have stopped nobody.
pub const MAX_SESSION_BUFFER_BYTES: usize = 8 * crate::MAX_BUFFER_BYTES;

/// The smallest piece of memory made for a framebuffer.
const MIN_CAPACITY: usize = 1024 * 1024;

/// How much memory to make for a buffer of `len` bytes, when the one before has `before` and is too
/// small (0: there is none). Rounded up to eighths of a power of two, so that a window that grows
/// slowly finds room.
fn capacity_for(len: usize, before: usize) -> usize {
    let wanted = len
        .max(before.saturating_add(before / 2))
        .clamp(MIN_CAPACITY, crate::MAX_BUFFER_BYTES);
    // The largest is a power of two itself, so this does not go past it.
    wanted.next_multiple_of(wanted.next_power_of_two() / 8)
}

/// The memory of a session's buffers, and the traces of all that was made.
#[derive(Debug, Clone, Default)]
struct Census(Arc<Counted>);

#[derive(Debug, Default)]
struct Counted {
    /// The memory the session has now, one piece for each buffer; empty before the first request.
    /// Held while more is made, which takes a while, so that two calls at once get the same. Only
    /// [`BufferOrder::make`] waits for it.
    memory: Mutex<Vec<Arc<Pages>>>,
    /// Held for a moment only: the runtime's threads ask here too.
    traces: Mutex<Vec<BufferTrace>>,
}

impl Census {
    /// Both buffers of a request: in the memory there is, or in new, if there may be two more.
    fn make(&self, geometry: BufferGeometry) -> Result<Vec<(ReadOnlyBuffer, OwnedRaw)>, Error> {
        let mut memory = self.0.memory.lock().unwrap_or_else(PoisonError::into_inner);
        // Both pieces have the same size.
        let before = memory.first().map_or(0, |pages| pages.capacity());
        if before < geometry.byte_len() {
            let alive = {
                let mut traces = self.traces();
                traces.retain(BufferTrace::is_alive);
                traces.len()
            };
            if alive + usize::from(MAX_BUFFERS) > MAX_BUFFERS_ALIVE {
                return Err(FrameError::TooManyAlive(alive).into());
            }
            let capacity = capacity_for(geometry.byte_len(), before);
            let new = BufferId::all()
                .map(|_| Pages::create(capacity))
                .collect::<Result<Vec<_>, _>>()?;
            self.traces().extend(new.iter().map(Pages::trace));
            *memory = new;
        }
        memory
            .iter()
            .map(|pages| ReadOnlyBuffer::over(pages, geometry))
            .collect()
    }

    fn traces(&self) -> MutexGuard<'_, Vec<BufferTrace>> {
        self.0.traces.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn knows(&self, buffer: &ReadOnlyBuffer) -> bool {
        self.traces().iter().any(|trace| trace.is_of(buffer))
    }
}

/// The worker asked for two framebuffers ([`crate::WorkerEvent::NeedBuffers`]). Make them with
/// [`make`](Self::make) and give them back to the endpoint with
/// [`crate::AsyncMainEndpoint::give_buffers`].
///
/// The worker waits with its frames until then. Answer at most once for each frame the screen
/// shows: a worker that asks again and again then costs no more than one that draws. In memory it
/// costs at most [`MAX_SESSION_BUFFER_BYTES`], however often it asks.
#[derive(Debug)]
pub struct BufferOrder {
    geometry: BufferGeometry,
    census: Census,
}

impl BufferOrder {
    /// The size asked for: 1 to [`crate::MAX_DIMENSION`] pixels each way and at most
    /// [`crate::MAX_BUFFER_BYTES`].
    pub fn geometry(&self) -> BufferGeometry {
        self.geometry
    }

    /// Makes the two buffers, in the memory the session has already if they fit. Otherwise it takes
    /// new memory from the system at once, up to 512 MiB, so it belongs into `spawn_blocking`.
    /// Called again for the same order it gives the same buffers again.
    ///
    /// A frame of the old buffers that is still held keeps its memory and may be read on, but the
    /// worker may draw into the same bytes as soon as it has the new ones: what is uploaded of an
    /// old frame then is torn for the moment until the next frame, which is the whole screen.
    ///
    /// # Errors
    ///
    /// [`Error::Frame`] with [`FrameError::TooManyAlive`] when new memory is needed while frames in
    /// memory from before the present one are still in use: call it again once they were dropped.
    /// [`Error::Io`] when the system has no memory for them.
    pub fn make(&self) -> Result<NewBuffers, Error> {
        Ok(NewBuffers {
            geometry: self.geometry,
            made: self.census.make(self.geometry)?,
        })
    }
}

/// Two framebuffers that no worker has yet.
#[derive(Debug)]
pub struct NewBuffers {
    geometry: BufferGeometry,
    made: Vec<(ReadOnlyBuffer, OwnedRaw)>,
}

#[derive(Debug)]
struct RecvSlot {
    buffer: ReadOnlyBuffer,
    /// The answer it came with: the same memory may come again with the next.
    answer: u64,
    held: bool,
}

/// The main process's side.
#[derive(Debug, Default)]
pub(crate) struct FrameReceiver {
    slots: [Option<RecvSlot>; MAX_BUFFERS as usize],
    /// What the worker asked for and did not get yet.
    asked: Option<BufferGeometry>,
    /// How many requests were answered.
    answers: u64,
    census: Census,
}

/// A frame the main process holds: the buffer (kept mapped by this handle) and the rectangles to
/// upload from it, each checked to lie inside the buffer.
///
/// Hand it back with [`crate::AsyncMainEndpoint::release`] once the rectangles are copied; until
/// then the worker cannot write into that buffer. A clone of [`buffer`](Self::buffer) may outlive
/// the release (for an upload still running): the mapping stays valid, though the worker may then
/// write into it again.
#[derive(Debug)]
pub struct HeldFrame {
    id: BufferId,
    /// As in its slot.
    answer: u64,
    buffer: ReadOnlyBuffer,
    rects: BoundedVec<DamageRect, MAX_DAMAGE_RECTS>,
}

impl HeldFrame {
    /// Which of the session's buffers this is.
    pub fn id(&self) -> BufferId {
        self.id
    }

    /// The buffer, mapped read-only.
    pub fn buffer(&self) -> &ReadOnlyBuffer {
        &self.buffer
    }

    /// The rectangles that changed since the previous frame; each lies inside the buffer and
    /// there is at least one.
    pub fn rects(&self) -> &[DamageRect] {
        &self.rects
    }
}

impl FrameReceiver {
    /// The slot of `id`. A `BufferId` is below `MAX_BUFFERS` by construction (also when decoded),
    /// and `slots` has `MAX_BUFFERS` entries, so the index is always in range.
    fn slot(&mut self, id: BufferId) -> &mut Option<RecvSlot> {
        &mut self.slots[usize::from(id.index())]
    }

    /// The worker asks for two buffers.
    pub(crate) fn asked(&mut self, geometry: BufferGeometry) -> Result<BufferOrder, Error> {
        if self.asked.is_some() {
            return Err(FrameError::AlreadyAsked.into());
        }
        self.asked = Some(geometry);
        Ok(BufferOrder {
            geometry,
            census: self.census.clone(),
        })
    }

    /// Takes the buffers that were made for the open request in place of the old ones, and gives
    /// the messages to send, each with its handle. A frame of an old buffer stays usable. Buffers
    /// that were made for another session are refused: its worker has them too.
    pub(crate) fn attach(&mut self, new: NewBuffers) -> Result<Vec<(ToWorker, OwnedRaw)>, Error> {
        let ours = new.made.iter().all(|(buffer, _)| self.census.knows(buffer));
        if self.asked != Some(new.geometry) || !ours {
            return Err(FrameError::NotAsked.into());
        }
        self.asked = None;
        self.answers += 1;
        let answer = self.answers;
        let mut messages = Vec::with_capacity(new.made.len());
        for (id, (buffer, handle)) in BufferId::all().zip(new.made) {
            *self.slot(id) = Some(RecvSlot {
                buffer,
                answer,
                held: false,
            });
            let geometry = new.geometry;
            messages.push((ToWorker::Buffer { id, geometry }, handle));
        }
        Ok(messages)
    }

    /// Checks a frame: `id` is a buffer the worker owns, the rectangles are non-empty and each
    /// inside it. Then the buffer is held until [`release`](Self::release). A refused frame
    /// changes nothing.
    pub(crate) fn damage(
        &mut self,
        id: BufferId,
        rects: BoundedVec<DamageRect, MAX_DAMAGE_RECTS>,
    ) -> Result<HeldFrame, Error> {
        if self.asked.is_some() {
            return Err(FrameError::AwaitingBuffers.into());
        }
        let slot = self
            .slot(id)
            .as_mut()
            .ok_or(FrameError::UnknownBuffer(id.index()))?;
        if slot.held {
            return Err(FrameError::BufferHeld(id.index()).into());
        }
        if rects.is_empty() {
            return Err(FrameError::EmptyDamage.into());
        }
        let geometry = slot.buffer.geometry();
        for rect in rects.iter() {
            geometry.check_rect(rect)?;
        }
        slot.held = true;
        Ok(HeldFrame {
            id,
            answer: slot.answer,
            buffer: slot.buffer.clone(),
            rects,
        })
    }

    /// Hands a held frame back; returns the message to send, or `None` for a frame of a buffer
    /// that was replaced meanwhile, which the worker does not have any more. Refused for a frame
    /// that is not this session's.
    pub(crate) fn release(&mut self, frame: HeldFrame) -> Result<Option<ToWorker>, Error> {
        if !self.census.knows(&frame.buffer) {
            return Err(FrameError::BufferNotHeld(frame.id.index()).into());
        }
        match self.slot(frame.id) {
            Some(slot) if slot.answer != frame.answer => Ok(None),
            Some(slot) if slot.held && slot.buffer.same_mapping(&frame.buffer) => {
                slot.held = false;
                Ok(Some(ToWorker::BufferReleased { buffer: frame.id }))
            }
            _ => Err(FrameError::BufferNotHeld(frame.id.index()).into()),
        }
    }
}

#[derive(Debug)]
struct SendSlot {
    buffer: WritableBuffer,
    held: bool,
}

/// The worker's side: owns the session's buffers, hands out only a free one, and keeps the
/// damage that is still to be sent.
#[derive(Debug, Default)]
pub(crate) struct FrameSender {
    /// The size of the remote screen now.
    screen: Option<BufferGeometry>,
    /// The open request.
    asked: Option<BufferGeometry>,
    /// What came for it so far.
    arrived: [Option<WritableBuffer>; MAX_BUFFERS as usize],
    slots: [Option<SendSlot>; MAX_BUFFERS as usize],
    pending: Vec<DamageRect>,
}

/// The buffer a worker draws a frame into ([`crate::AsyncWorkerEndpoint::present`]).
#[derive(Debug)]
pub struct FrameTarget<'a> {
    pixels: &'a mut [u8],
    geometry: BufferGeometry,
    rects: &'a [DamageRect],
}

impl FrameTarget<'_> {
    /// The buffer's pixels, row after row ([`BufferGeometry::stride`] bytes per row).
    pub fn pixels_mut(&mut self) -> &mut [u8] {
        self.pixels
    }

    /// The buffer's geometry.
    pub fn geometry(&self) -> BufferGeometry {
        self.geometry
    }

    /// The rectangles to write: everything that changed since the previous frame. Only these
    /// are read by the main process; the rest of the buffer may hold anything.
    pub fn rects(&self) -> &[DamageRect] {
        self.rects
    }
}

impl FrameSender {
    /// Sets the screen size; the whole screen becomes pending damage. Returns the request to send,
    /// if one is to be sent now: not while another is open (the one for this size follows when that
    /// is answered), and not for the size the buffers have.
    pub(crate) fn resize(&mut self, geometry: BufferGeometry) -> Option<FromWorker> {
        self.screen = Some(geometry);
        self.pending = vec![geometry.full_rect()];
        self.next_request()
    }

    /// The size of the buffers here. Both have the same.
    fn buffers(&self) -> Option<BufferGeometry> {
        self.slots
            .iter()
            .flatten()
            .next()
            .map(|slot| slot.buffer.geometry())
    }

    /// Opens a request if the buffers do not have the screen's size and none is open.
    fn next_request(&mut self) -> Option<FromWorker> {
        let geometry = self.screen?;
        if self.asked.is_some() || self.buffers() == Some(geometry) {
            return None;
        }
        self.asked = Some(geometry);
        Some(FromWorker::NeedBuffers { geometry })
    }

    /// Takes one of the two buffers asked for. With the second both replace the old ones; then
    /// this returns the next request, if the screen changed again meanwhile.
    pub(crate) fn arrived(
        &mut self,
        id: BufferId,
        geometry: BufferGeometry,
        handle: OwnedRaw,
    ) -> Result<Option<FromWorker>, Error> {
        // In range: see `FrameReceiver::slot`.
        let place = &mut self.arrived[usize::from(id.index())];
        if self.asked != Some(geometry) || place.is_some() {
            return Err(FrameError::NotAsked.into());
        }
        *place = Some(WritableBuffer::receive(handle, geometry)?);
        if self.arrived.iter().any(Option::is_none) {
            return Ok(None);
        }
        for (slot, buffer) in self.slots.iter_mut().zip(&mut self.arrived) {
            *slot = buffer.take().map(|buffer| SendSlot {
                buffer,
                held: false,
            });
        }
        self.asked = None;
        Ok(self.next_request())
    }

    /// Records a changed area of the screen. Past [`MAX_DAMAGE_RECTS`] rectangles, all of them
    /// merge into their bounding box.
    pub(crate) fn add_damage(&mut self, rect: DamageRect) -> Result<(), Error> {
        let geometry = self.screen.ok_or(FrameError::NoBuffers)?;
        geometry.check_rect(&rect)?;
        if self.pending.len() < MAX_DAMAGE_RECTS {
            self.pending.push(rect);
        } else {
            let merged = self.pending.iter().fold(rect, |all, r| all.union(r));
            self.pending = vec![merged];
        }
        Ok(())
    }

    /// The main process handed `id` back.
    pub(crate) fn released(&mut self, id: BufferId) -> Result<(), Error> {
        // In range: see `FrameReceiver::slot`.
        let slot = self.slots[usize::from(id.index())]
            .as_mut()
            .filter(|slot| slot.held)
            .ok_or(FrameError::BufferNotHeld(id.index()))?;
        slot.held = false;
        Ok(())
    }

    /// If there is pending damage and a free buffer of the screen's size: lets `draw` write the
    /// pending rectangles into it, marks it held and returns the message that hands it over. `None`
    /// when there is nothing to send, no free buffer, or new ones are awaited (the damage stays
    /// pending for the next call).
    pub(crate) fn present(
        &mut self,
        draw: impl FnOnce(FrameTarget<'_>),
    ) -> Result<Option<FromWorker>, Error> {
        // With no request open the buffers have the screen's size.
        if self.pending.is_empty() || self.asked.is_some() {
            return Ok(None);
        }
        let free = BufferId::all()
            .zip(self.slots.iter_mut())
            .find_map(|(id, slot)| slot.as_mut().filter(|slot| !slot.held).map(|s| (id, s)));
        let Some((id, slot)) = free else {
            return Ok(None);
        };
        let pending = std::mem::take(&mut self.pending);
        let geometry = slot.buffer.geometry();
        draw(FrameTarget {
            pixels: slot.buffer.pixels_mut(),
            geometry,
            rects: &pending,
        });
        slot.held = true;
        Ok(Some(FromWorker::Damage {
            buffer: id,
            rects: BoundedVec::new(pending)?,
        }))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::shm::PixelFormat;

    fn geometry(width: u32, height: u32) -> Result<BufferGeometry, Error> {
        Ok(BufferGeometry::new(width, height, PixelFormat::Xrgb8888)?)
    }

    fn id(index: u8) -> Result<BufferId, Error> {
        BufferId::new(index).ok_or(Error::Frame(FrameError::UnknownBuffer(index)))
    }

    fn rects(
        list: &[(u32, u32, u32, u32)],
    ) -> Result<BoundedVec<DamageRect, MAX_DAMAGE_RECTS>, Error> {
        let mut out = Vec::new();
        for &(x, y, w, h) in list {
            out.push(DamageRect::new(x, y, w, h).ok_or(Error::Frame(FrameError::EmptyDamage))?);
        }
        Ok(BoundedVec::new(out)?)
    }

    const WHOLE: (u32, u32, u32, u32) = (0, 0, 8, 4);

    /// A receiver with two buffers of 8 by 4.
    fn receiver() -> Result<FrameReceiver, Error> {
        let mut frames = FrameReceiver::default();
        let order = frames.asked(geometry(8, 4)?)?;
        frames.attach(order.make()?)?;
        Ok(frames)
    }

    /// Answers a request of `sender` through `receiver`; the next request, if one follows.
    fn answer(
        sender: &mut FrameSender,
        receiver: &mut FrameReceiver,
        request: Option<FromWorker>,
    ) -> Result<Option<FromWorker>, Error> {
        let Some(FromWorker::NeedBuffers { geometry }) = request else {
            return Err(FrameError::NotAsked.into());
        };
        let new = receiver.asked(geometry)?.make()?;
        let mut next = None;
        for (message, handle) in receiver.attach(new)? {
            let ToWorker::Buffer { id, geometry } = message else {
                return Err(Error::Closed);
            };
            next = sender.arrived(id, geometry, handle)?;
        }
        Ok(next)
    }

    fn damage_of(message: Option<FromWorker>) -> Option<(BufferId, Vec<DamageRect>)> {
        match message {
            Some(FromWorker::Damage { buffer, rects }) => Some((buffer, rects.into_inner())),
            _ => None,
        }
    }

    #[test]
    fn the_hand_over_cycle() -> Result<(), Error> {
        let mut frames = receiver()?;
        let first = frames.damage(id(0)?, rects(&[WHOLE])?)?;
        assert_eq!(first.buffer().len(), 128);
        let second = frames.damage(id(1)?, rects(&[WHOLE])?)?;
        assert_eq!(
            frames.release(first)?,
            Some(ToWorker::BufferReleased { buffer: id(0)? })
        );
        frames.damage(id(0)?, rects(&[WHOLE])?)?;
        assert!(frames.release(second)?.is_some());
        Ok(())
    }

    #[test]
    fn protocol_violations_are_refused() -> Result<(), Error> {
        let mut frames = FrameReceiver::default();
        assert!(matches!(
            frames.damage(id(0)?, rects(&[WHOLE])?),
            Err(Error::Frame(FrameError::UnknownBuffer(0)))
        ));
        let mut frames = receiver()?;
        assert!(matches!(
            frames.damage(id(0)?, rects(&[])?),
            Err(Error::Frame(FrameError::EmptyDamage))
        ));
        assert!(matches!(
            frames.damage(id(0)?, rects(&[WHOLE, (7, 0, 2, 1)])?),
            Err(Error::Frame(FrameError::RectOutOfBounds { .. }))
        ));
        // Refused frames leave the buffer with the worker.
        let held = frames.damage(id(0)?, rects(&[WHOLE])?)?;
        assert!(matches!(
            frames.damage(id(0)?, rects(&[WHOLE])?),
            Err(Error::Frame(FrameError::BufferHeld(0)))
        ));
        frames.release(held)?;
        // One request at a time, and no frame while it is open.
        let order = frames.asked(geometry(16, 8)?)?;
        assert!(matches!(
            frames.asked(geometry(16, 8)?),
            Err(Error::Frame(FrameError::AlreadyAsked))
        ));
        assert!(matches!(
            frames.damage(id(0)?, rects(&[WHOLE])?),
            Err(Error::Frame(FrameError::AwaitingBuffers))
        ));
        frames.attach(order.make()?)?;
        frames.damage(id(0)?, rects(&[WHOLE])?)?;
        Ok(())
    }

    #[test]
    fn buffers_nobody_asked_for_are_not_attached() -> Result<(), Error> {
        let mut frames = FrameReceiver::default();
        let order = frames.asked(geometry(8, 4)?)?;
        let (one, two) = (order.make()?, order.make()?);
        frames.attach(one)?;
        assert!(matches!(
            frames.attach(two),
            Err(Error::Frame(FrameError::NotAsked))
        ));
        Ok(())
    }

    #[test]
    fn buffers_of_another_session_are_not_attached() -> Result<(), Error> {
        let (mut ours, mut theirs) = (FrameReceiver::default(), FrameReceiver::default());
        let order = ours.asked(geometry(8, 4)?)?;
        let foreign = theirs.asked(geometry(8, 4)?)?;
        assert!(matches!(
            ours.attach(foreign.make()?),
            Err(Error::Frame(FrameError::NotAsked))
        ));
        // The request is still open, for the right ones.
        assert_eq!(ours.attach(order.make()?)?.len(), 2);
        Ok(())
    }

    #[test]
    fn a_frame_of_another_receiver_is_not_released_here() -> Result<(), Error> {
        let mut ours = receiver()?;
        let mut theirs = receiver()?;
        let _held = ours.damage(id(0)?, rects(&[WHOLE])?)?;
        let foreign = theirs.damage(id(0)?, rects(&[WHOLE])?)?;
        assert!(matches!(
            ours.release(foreign),
            Err(Error::Frame(FrameError::BufferNotHeld(0)))
        ));
        // Also when the two sessions had another number of answers.
        let order = theirs.asked(geometry(8, 4)?)?;
        theirs.attach(order.make()?)?;
        let foreign = theirs.damage(id(0)?, rects(&[WHOLE])?)?;
        assert!(matches!(
            ours.release(foreign),
            Err(Error::Frame(FrameError::BufferNotHeld(0)))
        ));
        Ok(())
    }

    #[test]
    fn an_old_frame_outlives_its_replacement_and_its_release_says_nothing() -> Result<(), Error> {
        let (mut sender, mut frames) = (FrameSender::default(), FrameReceiver::default());
        let request = sender.resize(geometry(8, 4)?);
        answer(&mut sender, &mut frames, request)?;
        let drawn = sender.present(|mut target| target.pixels_mut().fill(0x11))?;
        let (buffer, rects) = damage_of(drawn).ok_or(Error::Closed)?;
        let frame = frames.damage(buffer, BoundedVec::new(rects)?)?;
        let request = sender.resize(geometry(16, 8)?);
        answer(&mut sender, &mut frames, request)?;
        // The upload still running reads the old pages.
        let mut pixel = [0u8; 4];
        let corner = DamageRect::new(7, 3, 1, 1).ok_or(Error::Frame(FrameError::EmptyDamage))?;
        frame.buffer().copy_rect(&corner, &mut pixel)?;
        assert_eq!(pixel, [0x11; 4]);
        assert!(frames.release(frame)?.is_none());
        Ok(())
    }

    #[test]
    fn a_worker_that_asks_without_end_gets_no_more_than_four() -> Result<(), Error> {
        let mut frames = FrameReceiver::default();
        let mut kept = Vec::new();
        // 1 MiB and 2 MiB a buffer: the second needs new memory.
        for side in [512, 724] {
            let order = frames.asked(geometry(side, side)?)?;
            frames.attach(order.make()?)?;
            for index in 0..MAX_BUFFERS {
                kept.push(frames.damage(id(index)?, rects(&[WHOLE])?)?);
            }
        }
        // Two are on the screen still, two are the session's: no more until some are let go.
        let order = frames.asked(geometry(1024, 1024)?)?;
        assert!(matches!(
            order.make(),
            Err(Error::Frame(FrameError::TooManyAlive(MAX_BUFFERS_ALIVE)))
        ));
        kept.truncate(2);
        assert!(order.make().is_err());
        kept.clear();
        // The session's own two are replaced by these.
        frames.attach(order.make()?)?;
        Ok(())
    }

    #[test]
    fn a_session_keeps_its_memory_for_every_size_that_fits() -> Result<(), Error> {
        let mut frames = FrameReceiver::default();
        let first = frames.asked(geometry(500, 500)?)?.make()?;
        let pages: Vec<ReadOnlyBuffer> = first.made.iter().map(|(b, _)| b.clone()).collect();
        frames.attach(first)?;
        let whole = |side| rects(&[(0, 0, side, side)]);
        for side in [500, 1, 512, 300] {
            let order = frames.asked(geometry(side, side)?)?;
            // Asked for twice, answered once.
            let (new, again) = (order.make()?, order.make()?);
            for made in [&new, &again] {
                for ((buffer, _), pages) in made.made.iter().zip(&pages) {
                    assert!(buffer.same_mapping(pages));
                    assert_eq!(buffer.geometry(), geometry(side, side)?);
                }
            }
            frames.attach(new)?;
            let held = frames.damage(id(0)?, whole(side)?)?;
            assert!(frames.release(held)?.is_some());
        }
        // One pixel too many.
        let larger = frames.asked(geometry(513, 512)?)?.make()?;
        assert!(!larger.made.iter().any(|(b, _)| b.same_mapping(&pages[0])));
        Ok(())
    }

    #[test]
    fn a_frame_from_before_the_same_memory_came_again_is_let_go_of_in_silence() -> Result<(), Error>
    {
        let mut frames = receiver()?;
        let old = frames.damage(id(0)?, rects(&[WHOLE])?)?;
        let order = frames.asked(geometry(8, 4)?)?;
        frames.attach(order.make()?)?;
        let new = frames.damage(id(0)?, rects(&[WHOLE])?)?;
        assert!(old.buffer().same_mapping(new.buffer()));
        // The worker knows nothing of the old one: a release of it would hand out the new one.
        assert!(frames.release(old)?.is_none());
        assert!(matches!(
            frames.damage(id(0)?, rects(&[WHOLE])?),
            Err(Error::Frame(FrameError::BufferHeld(0)))
        ));
        assert!(frames.release(new)?.is_some());
        Ok(())
    }

    #[test]
    fn a_window_dragged_over_a_large_screen_costs_little() -> Result<(), Error> {
        // Up to 5120 × 2880 and back, one column at a time; only the sizes, no memory.
        let (mut capacity, mut made) = (0, 0);
        for width in (1..=5120).chain((1..=5120).rev()) {
            for height in [1, 720, 1440, 2160, 2880] {
                let len = geometry(width, height)?.byte_len();
                if capacity < len {
                    capacity = capacity_for(len, capacity);
                    made += capacity;
                }
            }
        }
        assert!(2 * made <= 640 * 1024 * 1024, "{made}");
        Ok(())
    }

    #[test]
    fn the_sender_hands_out_only_free_buffers_and_keeps_damage() -> Result<(), Error> {
        let (mut sender, mut frames) = (FrameSender::default(), FrameReceiver::default());
        let dot = DamageRect::new(1, 1, 1, 1).ok_or(Error::Closed)?;
        assert!(matches!(
            sender.add_damage(dot),
            Err(Error::Frame(FrameError::NoBuffers))
        ));
        let screen = geometry(8, 4)?;
        let request = sender.resize(screen);
        // Nothing is drawn before the buffers came.
        assert!(sender.present(|_| {})?.is_none());
        assert!(answer(&mut sender, &mut frames, request)?.is_none());
        // The first frame is the whole screen.
        let mut seen = Vec::new();
        let first = sender.present(|target| seen = target.rects().to_vec())?;
        assert_eq!(seen, vec![screen.full_rect()]);
        assert_eq!(damage_of(first).map(|(buffer, _)| buffer), Some(id(0)?));
        // Nothing pending: no frame.
        assert!(sender.present(|_| {})?.is_none());
        sender.add_damage(dot)?;
        let second = damage_of(sender.present(|_| {})?);
        assert_eq!(second, Some((id(1)?, vec![dot])));
        // Both held: the next damage waits, and gathers.
        let other = DamageRect::new(5, 2, 2, 2).ok_or(Error::Closed)?;
        sender.add_damage(dot)?;
        sender.add_damage(other)?;
        let mut drew = false;
        assert!(sender.present(|_| drew = true)?.is_none());
        assert!(!drew);
        sender.released(id(0)?)?;
        let next = damage_of(sender.present(|_| {})?);
        assert_eq!(next, Some((id(0)?, vec![dot, other])));
        // A release of a buffer the main process does not hold is refused.
        assert!(sender.released(id(0)?).is_ok());
        assert!(matches!(
            sender.released(id(0)?),
            Err(Error::Frame(FrameError::BufferNotHeld(0)))
        ));
        Ok(())
    }

    #[test]
    fn damage_beyond_the_limit_merges() -> Result<(), Error> {
        let (mut sender, mut frames) = (FrameSender::default(), FrameReceiver::default());
        let request = sender.resize(geometry(1000, 10)?);
        answer(&mut sender, &mut frames, request)?;
        sender.present(|_| {})?;
        for x in 0..=MAX_DAMAGE_RECTS as u32 {
            sender.add_damage(DamageRect::new(x, 0, 1, 1).ok_or(Error::Closed)?)?;
        }
        let merged = DamageRect::new(0, 0, MAX_DAMAGE_RECTS as u32 + 1, 1).ok_or(Error::Closed)?;
        let sent = damage_of(sender.present(|_| {})?);
        assert_eq!(sent.map(|(_, rects)| rects), Some(vec![merged]));
        Ok(())
    }

    #[test]
    fn a_screen_that_changes_while_buffers_are_awaited_is_asked_for_after_them() -> Result<(), Error>
    {
        let (mut sender, mut frames) = (FrameSender::default(), FrameReceiver::default());
        let (small, middle, large) = (geometry(8, 4)?, geometry(9, 4)?, geometry(16, 8)?);
        let request = sender.resize(small);
        // Two more changes: nothing is sent, and only the last one counts.
        assert!(sender.resize(middle).is_none());
        assert!(sender.resize(large).is_none());
        let next = answer(&mut sender, &mut frames, request)?;
        assert_eq!(next, Some(FromWorker::NeedBuffers { geometry: large }));
        assert!(sender.present(|_| {})?.is_none());
        assert!(answer(&mut sender, &mut frames, next)?.is_none());
        let mut size = 0;
        let frame = sender.present(|mut target| size = target.pixels_mut().len())?;
        assert_eq!(size, large.byte_len());
        assert_eq!(
            damage_of(frame).map(|(_, rects)| rects),
            Some(vec![large.full_rect()])
        );
        // The size the buffers have needs no new ones; the whole screen is sent again.
        assert!(sender.resize(large).is_none());
        assert!(sender.present(|_| {})?.is_some());
        Ok(())
    }

    #[test]
    fn a_worker_takes_only_the_buffers_it_asked_for() -> Result<(), Error> {
        let screen = geometry(8, 4)?;
        let handle = |geometry| ReadOnlyBuffer::create(geometry).map(|(_, handle)| handle);
        let mut sender = FrameSender::default();
        let not_asked = |result| matches!(result, Err(Error::Frame(FrameError::NotAsked)));
        assert!(not_asked(sender.arrived(id(0)?, screen, handle(screen)?)));
        sender.resize(screen);
        let other = geometry(4, 8)?;
        assert!(not_asked(sender.arrived(id(0)?, other, handle(other)?)));
        assert!(sender.arrived(id(0)?, screen, handle(screen)?)?.is_none());
        assert!(not_asked(sender.arrived(id(0)?, screen, handle(screen)?)));
        sender.arrived(id(1)?, screen, handle(screen)?)?;
        assert!(sender.present(|_| {})?.is_some());
        Ok(())
    }

    /// What may happen to a session's frames.
    #[derive(Debug, Clone)]
    enum Step {
        Resize(u32),
        Damage,
        Present,
        Answer,
        Release,
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            (1u32..5).prop_map(Step::Resize),
            Just(Step::Damage),
            Just(Step::Present),
            Just(Step::Answer),
            Just(Step::Release),
        ]
    }

    /// Runs both sides against each other, with every message delivered late and in order.
    fn run(steps: Vec<Step>) -> Result<(), Error> {
        let (mut sender, mut receiver) = (FrameSender::default(), FrameReceiver::default());
        let mut orders: Vec<BufferOrder> = Vec::new();
        let mut frames: Vec<HeldFrame> = Vec::new();
        for step in steps {
            let message = match step {
                Step::Resize(side) => sender.resize(geometry(side, side)?),
                Step::Damage => {
                    if let Some(screen) = sender.screen {
                        sender.add_damage(screen.full_rect())?;
                    }
                    None
                }
                Step::Present => sender.present(|_| {})?,
                Step::Answer => {
                    let Some(order) = orders.pop() else { continue };
                    let new = match order.make() {
                        Ok(new) => new,
                        Err(Error::Frame(FrameError::TooManyAlive(_))) => {
                            orders.push(order);
                            continue;
                        }
                        Err(error) => return Err(error),
                    };
                    let mut next = None;
                    for (message, handle) in receiver.attach(new)? {
                        if let ToWorker::Buffer { id, geometry } = message {
                            next = sender.arrived(id, geometry, handle)?;
                        }
                    }
                    next
                }
                Step::Release => {
                    if let Some(frame) = frames.pop()
                        && let Some(ToWorker::BufferReleased { buffer }) =
                            receiver.release(frame)?
                    {
                        sender.released(buffer)?;
                    }
                    None
                }
            };
            // What an honest worker sends is never refused.
            match message {
                Some(FromWorker::NeedBuffers { geometry }) => {
                    orders.push(receiver.asked(geometry)?)
                }
                Some(FromWorker::Damage { buffer, rects }) => {
                    frames.push(receiver.damage(buffer, rects)?);
                }
                _ => {}
            }
        }
        Ok(())
    }

    proptest! {
        #[test]
        fn no_order_of_sizes_makes_more_memory_than_the_limit(
            sizes in proptest::collection::vec(
                prop_oneof![1..=crate::MAX_BUFFER_BYTES, 1..4 * MIN_CAPACITY],
                1..200,
            ),
            sorted in any::<bool>(),
        ) {
            let mut sizes = sizes;
            if sorted {
                sizes.sort_unstable();
            }
            let (mut capacity, mut made) = (0, 0);
            for len in sizes {
                if capacity < len {
                    let larger = capacity_for(len, capacity);
                    prop_assert!((len..=crate::MAX_BUFFER_BYTES).contains(&larger));
                    capacity = larger;
                    made += capacity;
                }
            }
            prop_assert!(usize::from(MAX_BUFFERS) * made < MAX_SESSION_BUFFER_BYTES);
        }

        #[test]
        fn an_honest_worker_is_never_refused(steps in proptest::collection::vec(step(), 1..60)) {
            run(steps).map_err(|error| TestCaseError::fail(error.to_string()))?;
        }
    }
}
