//! Framebuffers in shared memory (ARCHITECTURE section 2.4).
//!
//! The main process makes them, with the size the worker asked for, maps its own view of each for
//! reading only ([`ReadOnlyBuffer`]) and hands the worker a handle to map it for writing
//! ([`WritableBuffer`]). So the main process never maps anything a worker made, and never reads
//! past what it made itself: the size comes from its own record and cannot change
//! (`crate::memory`).
//!
//! The memory of a buffer may be larger than its pixels: a session keeps its two pieces of memory
//! when the screen's size changes and they are large enough ([`crate::BufferOrder`]).
//!
//! The worker keeps writing into its buffers, so the bytes the main process reads may change while
//! it reads them and may be anything at all: they are pixels, copied out and uploaded, never
//! parsed and never looked at through a Rust reference.

use std::io;
use std::sync::{Arc, Weak};

use serde::{Deserialize, Serialize};

use crate::error::{Error, FrameError, GeometryError};
use crate::handle::OwnedRaw;
use crate::memory::PixelMemory;
use crate::message::DamageRect;

/// The largest width or height of a framebuffer, in pixels.
pub const MAX_DIMENSION: u32 = 16_384;

/// The largest framebuffer, in bytes (256 MiB: 8192 × 8192, or three 4K monitors side by side,
/// at four bytes per pixel). A hostile worker can make the main process have at most
/// [`crate::MAX_BUFFERS_ALIVE`] of these mapped per session, and can keep alive, by mapping them
/// itself, at most [`crate::MAX_SESSION_BUFFER_BYTES`] in the whole life of the session.
pub const MAX_BUFFER_BYTES: usize = 256 * 1024 * 1024;

/// How the pixels of a framebuffer are laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PixelFormat {
    /// 32 bits per pixel, `0xXXRRGGBB` in native (little-endian) order: bytes B, G, R, unused.
    /// This is Qt's `QImage::Format_RGB32` and DRM's `XRGB8888`, so it uploads without conversion.
    Xrgb8888,
}

impl PixelFormat {
    /// Bytes per pixel.
    pub const fn bytes_per_pixel(self) -> u32 {
        match self {
            PixelFormat::Xrgb8888 => 4,
        }
    }
}

/// The size and layout of a framebuffer. Rows are packed: the stride is the width times the bytes
/// per pixel. A geometry outside the limits cannot be constructed or decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "GeometryWire", into = "GeometryWire")]
pub struct BufferGeometry {
    width: u32,
    height: u32,
    format: PixelFormat,
}

/// The encoded form of [`BufferGeometry`], checked on its way in.
#[derive(Serialize, Deserialize)]
struct GeometryWire {
    width: u32,
    height: u32,
    format: PixelFormat,
}

impl TryFrom<GeometryWire> for BufferGeometry {
    type Error = GeometryError;

    fn try_from(wire: GeometryWire) -> Result<Self, GeometryError> {
        BufferGeometry::new(wire.width, wire.height, wire.format)
    }
}

impl From<BufferGeometry> for GeometryWire {
    fn from(geometry: BufferGeometry) -> Self {
        GeometryWire {
            width: geometry.width,
            height: geometry.height,
            format: geometry.format,
        }
    }
}

impl BufferGeometry {
    /// A geometry of `width` × `height` pixels, each side 1 to [`MAX_DIMENSION`], at most
    /// [`MAX_BUFFER_BYTES`] in all.
    pub fn new(width: u32, height: u32, format: PixelFormat) -> Result<Self, GeometryError> {
        if !(1..=MAX_DIMENSION).contains(&width) || !(1..=MAX_DIMENSION).contains(&height) {
            return Err(GeometryError::Dimensions {
                width,
                height,
                max: MAX_DIMENSION,
            });
        }
        // Both sides are at most 2^14 and a pixel at most 4 bytes, so this is at most 2^30 and
        // cannot overflow a u64.
        let bytes = u64::from(width) * u64::from(height) * u64::from(format.bytes_per_pixel());
        if bytes > MAX_BUFFER_BYTES as u64 {
            return Err(GeometryError::TooLarge {
                max: MAX_BUFFER_BYTES,
            });
        }
        Ok(Self {
            width,
            height,
            format,
        })
    }

    /// Width in pixels.
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Height in pixels.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The pixel format.
    pub fn format(&self) -> PixelFormat {
        self.format
    }

    /// Bytes from the start of one row to the start of the next.
    pub fn stride(&self) -> usize {
        // At most 2^14 × 4: fits any usize.
        self.width as usize * self.format.bytes_per_pixel() as usize
    }

    /// The size of the buffer in bytes, at most [`MAX_BUFFER_BYTES`].
    pub fn byte_len(&self) -> usize {
        self.stride() * self.height as usize
    }

    /// The rectangle covering the whole buffer.
    pub fn full_rect(&self) -> DamageRect {
        DamageRect::covering(self)
    }

    /// Checks that `rect` is not empty and lies entirely inside this geometry.
    pub fn check_rect(&self, rect: &DamageRect) -> Result<(), FrameError> {
        let inside = |start: u32, len: u32, limit: u32| {
            len > 0 && start.checked_add(len).is_some_and(|end| end <= limit)
        };
        if inside(rect.x(), rect.width(), self.width)
            && inside(rect.y(), rect.height(), self.height)
        {
            Ok(())
        } else {
            Err(FrameError::RectOutOfBounds {
                x: rect.x(),
                y: rect.y(),
                width: rect.width(),
                height: rect.height(),
            })
        }
    }
}

/// The worker's side of a framebuffer: what the main process handed it, mapped for writing.
#[derive(Debug)]
pub struct WritableBuffer {
    memory: PixelMemory,
    geometry: BufferGeometry,
}

impl WritableBuffer {
    /// Maps the memory that came with a [`crate::ToWorker::Buffer`].
    ///
    /// # Errors
    ///
    /// [`Error::HandleRejected`] or [`Error::Io`] when it is no memory, or less than this.
    pub fn receive(handle: OwnedRaw, geometry: BufferGeometry) -> Result<Self, Error> {
        Ok(Self {
            memory: PixelMemory::receive(handle, geometry.byte_len())?,
            geometry,
        })
    }

    /// The buffer's geometry.
    pub fn geometry(&self) -> BufferGeometry {
        self.geometry
    }

    /// The pixels, row after row, to write into.
    pub fn pixels_mut(&mut self) -> &mut [u8] {
        // `receive` mapped it for writing, so this is never the empty default.
        self.memory.map_mut().bytes_mut().unwrap_or_default()
    }

    /// The pixels, row after row.
    pub fn pixels(&self) -> &[u8] {
        self.memory.map().bytes()
    }
}

/// The memory of a framebuffer in the main process: its view of it, and the worker's handle, of
/// which each hand-over gives a copy.
#[derive(Debug)]
pub(crate) struct Pages {
    view: PixelMemory,
    handle: OwnedRaw,
}

impl Pages {
    /// Takes `capacity` bytes from the system now.
    pub(crate) fn create(capacity: usize) -> io::Result<Arc<Self>> {
        let (view, handle) = PixelMemory::create(capacity)?;
        Ok(Arc::new(Self { view, handle }))
    }

    /// How many bytes there are.
    pub(crate) fn capacity(&self) -> usize {
        self.view.map().len()
    }

    /// A trace of this memory.
    pub(crate) fn trace(self: &Arc<Self>) -> BufferTrace {
        BufferTrace(Arc::downgrade(self))
    }
}

/// The main process's side of a framebuffer: memory it made, mapped for reading only.
///
/// A handle: clones share the one mapping, which is undone when the last clone is dropped and the
/// session has other memory. So a frame being uploaded keeps its pages even if the buffer is
/// replaced meanwhile, and they count as one of the session's [`crate::MAX_BUFFERS_ALIVE`] until
/// then.
#[derive(Debug, Clone)]
pub struct ReadOnlyBuffer {
    memory: Arc<Pages>,
    geometry: BufferGeometry,
}

/// Knows a buffer's memory without keeping it.
#[derive(Debug, Clone)]
pub(crate) struct BufferTrace(Weak<Pages>);

impl BufferTrace {
    /// Whether anybody in this process still has the memory.
    pub(crate) fn is_alive(&self) -> bool {
        self.0.strong_count() > 0
    }

    /// Whether it is the trace of `buffer`'s memory.
    pub(crate) fn is_of(&self, buffer: &ReadOnlyBuffer) -> bool {
        std::ptr::eq(self.0.as_ptr(), Arc::as_ptr(&buffer.memory))
    }
}

impl ReadOnlyBuffer {
    /// Makes a buffer, black, with every page of it taken from the system now; and the worker's
    /// handle of it. For a large screen this is work of some milliseconds: inside a runtime it
    /// belongs into `spawn_blocking`.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the system refuses it, for want of memory among others.
    pub fn create(geometry: BufferGeometry) -> Result<(Self, OwnedRaw), Error> {
        Self::over(&Pages::create(geometry.byte_len())?, geometry)
    }

    /// A buffer in memory that is there already, and a worker's handle of it. What an earlier
    /// buffer left in the memory is still there: pixels of the same worker.
    pub(crate) fn over(
        memory: &Arc<Pages>,
        geometry: BufferGeometry,
    ) -> Result<(Self, OwnedRaw), Error> {
        if geometry.byte_len() > memory.capacity() {
            return Err(Error::Io(io::ErrorKind::InvalidInput.into()));
        }
        let buffer = Self {
            memory: Arc::clone(memory),
            geometry,
        };
        Ok((buffer, memory.handle.try_clone()?))
    }

    /// Whether `other` is a handle to the same mapping.
    pub(crate) fn same_mapping(&self, other: &ReadOnlyBuffer) -> bool {
        Arc::ptr_eq(&self.memory, &other.memory)
    }

    /// The buffer's geometry.
    pub fn geometry(&self) -> BufferGeometry {
        self.geometry
    }

    /// The size of the pixels in bytes. The mapping has at least as many.
    pub fn len(&self) -> usize {
        self.geometry.byte_len()
    }

    /// Always false: a geometry is at least one pixel.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The start of the read-only mapping, for handing to a GPU upload. Valid while this handle
    /// (or a clone of it) is alive. The bytes behind it may change at any time (the worker writes
    /// them); read them only by copying, never through a Rust reference, and only within
    /// [`len`](Self::len) bytes.
    pub fn as_ptr(&self) -> *const u8 {
        self.memory.view.map().as_ptr()
    }

    /// Copies the pixels of `rect` into `dst`, row after row with no padding, so `dst` must be
    /// exactly `rect.width × rect.height × bytes per pixel` long. The worker may write while this
    /// reads: torn pixels at worst, which are only drawn.
    pub fn copy_rect(&self, rect: &DamageRect, dst: &mut [u8]) -> Result<(), FrameError> {
        self.geometry.check_rect(rect)?;
        let bpp = self.geometry.format.bytes_per_pixel() as usize;
        let row_bytes = rect.width() as usize * bpp;
        let expected = row_bytes * rect.height() as usize;
        if dst.len() != expected {
            return Err(FrameError::Destination {
                expected,
                actual: dst.len(),
            });
        }
        let stride = self.geometry.stride();
        for (row, out) in dst.chunks_exact_mut(row_bytes).enumerate() {
            let offset = (rect.y() as usize + row) * stride + rect.x() as usize * bpp;
            // `check_rect` proved that the row lies inside the geometry, and `over` that the
            // mapping is at least as large; the copy checks it once more.
            if !self.memory.view.map().copy_out(offset, out) {
                return Err(FrameError::RectOutOfBounds {
                    x: rect.x(),
                    y: rect.y(),
                    width: rect.width(),
                    height: rect.height(),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn geometry(width: u32, height: u32) -> Result<BufferGeometry, Error> {
        Ok(BufferGeometry::new(width, height, PixelFormat::Xrgb8888)?)
    }

    fn rect(x: u32, y: u32, width: u32, height: u32) -> Result<DamageRect, Error> {
        DamageRect::new(x, y, width, height).ok_or(Error::Frame(FrameError::RectOutOfBounds {
            x,
            y,
            width,
            height,
        }))
    }

    #[test]
    fn geometry_limits() -> Result<(), Error> {
        assert!(BufferGeometry::new(0, 10, PixelFormat::Xrgb8888).is_err());
        assert!(BufferGeometry::new(10, 0, PixelFormat::Xrgb8888).is_err());
        assert!(BufferGeometry::new(MAX_DIMENSION + 1, 1, PixelFormat::Xrgb8888).is_err());
        assert!(BufferGeometry::new(MAX_DIMENSION, 4096, PixelFormat::Xrgb8888).is_ok());
        assert_eq!(
            BufferGeometry::new(MAX_DIMENSION, MAX_DIMENSION, PixelFormat::Xrgb8888),
            Err(GeometryError::TooLarge {
                max: MAX_BUFFER_BYTES
            })
        );
        assert_eq!(geometry(3, 2)?.byte_len(), 24);
        assert_eq!(geometry(3, 2)?.stride(), 12);
        Ok(())
    }

    #[test]
    fn decoding_refuses_an_invalid_geometry() {
        let wire = GeometryWire {
            width: 0,
            height: 5,
            format: PixelFormat::Xrgb8888,
        };
        let bytes = postcard::to_allocvec(&wire).unwrap_or_default();
        assert!(!bytes.is_empty());
        assert!(postcard::from_bytes::<BufferGeometry>(&bytes).is_err());
    }

    #[test]
    fn rect_checks_are_overflow_safe() -> Result<(), Error> {
        let g = geometry(100, 50)?;
        assert!(g.check_rect(&rect(0, 0, 100, 50)?).is_ok());
        assert!(g.check_rect(&rect(99, 49, 1, 1)?).is_ok());
        assert!(g.check_rect(&rect(1, 0, 100, 1)?).is_err());
        assert!(g.check_rect(&rect(0, 50, 1, 1)?).is_err());
        assert!(g.check_rect(&rect(MAX_DIMENSION - 1, 0, 1, 1)?).is_err());
        assert_eq!(g.full_rect(), rect(0, 0, 100, 50)?);
        // Empty and overflowing rectangles cannot even be made.
        assert!(DamageRect::new(0, 0, 0, 1).is_none());
        assert!(DamageRect::new(u32::MAX, 0, 2, 1).is_none());
        Ok(())
    }

    fn pair(width: u32, height: u32) -> Result<(WritableBuffer, ReadOnlyBuffer), Error> {
        let geometry = geometry(width, height)?;
        let (reader, handle) = ReadOnlyBuffer::create(geometry)?;
        Ok((WritableBuffer::receive(handle, geometry)?, reader))
    }

    #[test]
    fn the_main_process_sees_the_worker_s_pixels() -> Result<(), Error> {
        let (mut writer, reader) = pair(4, 3)?;
        assert_eq!(writer.geometry(), reader.geometry());
        assert_eq!(writer.pixels().len(), 48);
        assert!(writer.pixels().iter().all(|byte| *byte == 0));
        for (i, byte) in writer.pixels_mut().iter_mut().enumerate() {
            *byte = i as u8;
        }
        assert_eq!(reader.len(), 48);
        // Pixels (1,1) to (2,2): rows 1 and 2 (stride 16), bytes 4..12 of each row.
        let mut out = [0u8; 16];
        reader.copy_rect(&rect(1, 1, 2, 2)?, &mut out)?;
        assert_eq!(
            out,
            [
                20, 21, 22, 23, 24, 25, 26, 27, 36, 37, 38, 39, 40, 41, 42, 43
            ]
        );
        // A later write is visible through the shared mapping.
        writer.pixels_mut()[47] = 0xaa;
        let mut last = [0u8; 4];
        reader.copy_rect(&rect(3, 2, 1, 1)?, &mut last)?;
        assert_eq!(last, [44, 45, 46, 0xaa]);
        Ok(())
    }

    #[test]
    fn memory_is_used_again_for_what_fits_and_for_nothing_larger() -> Result<(), Error> {
        let pages = Pages::create(64)?;
        for (width, height) in [(4, 4), (2, 3), (1, 1)] {
            let geometry = geometry(width, height)?;
            let (reader, handle) = ReadOnlyBuffer::over(&pages, geometry)?;
            assert_eq!(reader.len(), geometry.byte_len());
            let mut writer = WritableBuffer::receive(handle, geometry)?;
            // The worker maps the pixels, not the rest of the memory.
            assert_eq!(writer.pixels_mut().len(), geometry.byte_len());
            writer.pixels_mut().fill(width as u8);
            let mut last = [0; 4];
            reader.copy_rect(&rect(width - 1, height - 1, 1, 1)?, &mut last)?;
            assert_eq!(last, [width as u8; 4]);
        }
        assert!(ReadOnlyBuffer::over(&pages, geometry(17, 1)?).is_err());
        Ok(())
    }

    #[test]
    fn a_worker_that_writes_while_the_main_process_reads_does_no_harm() -> Result<(), Error> {
        let (mut writer, reader) = pair(256, 256)?;
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| -> Result<(), Error> {
            scope.spawn(|| {
                let mut value = 0_u8;
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    value = value.wrapping_add(1);
                    writer.pixels_mut().fill(value);
                }
            });
            let all = reader.geometry().full_rect();
            let mut out = vec![0; reader.len()];
            let copied = (0..20).try_for_each(|_| reader.copy_rect(&all, &mut out));
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            Ok(copied?)
        })
    }

    #[test]
    fn copy_rect_checks_bounds_and_destination() -> Result<(), Error> {
        let (_writer, reader) = pair(4, 3)?;
        let mut out = [0u8; 4];
        assert!(matches!(
            reader.copy_rect(&rect(4, 0, 1, 1)?, &mut out),
            Err(FrameError::RectOutOfBounds { .. })
        ));
        let mut wrong = [0u8; 5];
        assert_eq!(
            reader.copy_rect(&rect(0, 0, 1, 1)?, &mut wrong),
            Err(FrameError::Destination {
                expected: 4,
                actual: 5
            })
        );
        Ok(())
    }

    #[test]
    fn a_trace_knows_its_buffer_and_when_it_is_gone() -> Result<(), Error> {
        let (_writer, one) = pair(1, 1)?;
        let (_writer, other) = pair(1, 1)?;
        let trace = one.memory.trace();
        assert!(trace.is_of(&one) && trace.is_of(&one.clone()) && !trace.is_of(&other));
        let upload = one.clone();
        drop(one);
        assert!(trace.is_alive());
        drop(upload);
        assert!(!trace.is_alive());
        Ok(())
    }
}
