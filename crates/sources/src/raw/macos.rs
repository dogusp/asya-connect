//! macOS: a stream of File System Events.

use std::ffi::{CStr, OsStr, c_char, c_void};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::NonNull;
use std::time::Duration;

use dispatch2::{DispatchQueue, DispatchQueueAttr, DispatchRetained};
use objc2_core_foundation::{CFArray, CFString};
use objc2_core_services::{
    ConstFSEventStreamRef, FSEventStreamContext, FSEventStreamCreate, FSEventStreamEventFlags,
    FSEventStreamEventId, FSEventStreamInvalidate, FSEventStreamRef, FSEventStreamRelease,
    FSEventStreamSetDispatchQueue, FSEventStreamStart, FSEventStreamStop,
    kFSEventStreamCreateFlagFileEvents, kFSEventStreamCreateFlagNoDefer,
    kFSEventStreamCreateFlagWatchRoot, kFSEventStreamEventIdSinceNow,
};

/// What is called for every report: the path and its flags. It is called on the stream's own queue,
/// and must not panic.
type Seen = Box<dyn Fn(&Path, u32) + Send + Sync>;

/// A stream that reports until it is dropped.
pub(crate) struct Stream {
    stream: Ref,
    started: bool,
    queue: DispatchRetained<DispatchQueue>,
    /// From `Box::into_raw`; the stream calls it until it is closed.
    seen: *mut Seen,
}

// SAFETY: the stream may be used from any thread, by one at a time, and every use after `start` is
// in `drop`. `seen` is `Send` and `Sync`, and a dispatch queue is for all threads.
unsafe impl Send for Stream {}
// SAFETY: a shared `Stream` offers nothing but its `Debug`, which touches none of it.
unsafe impl Sync for Stream {}

impl std::fmt::Debug for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stream").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
struct Ref(FSEventStreamRef);

// SAFETY: as for `Stream`.
unsafe impl Send for Ref {}

impl Ref {
    /// Ends the stream. To be called once, on its queue.
    fn close(self, started: bool) {
        // SAFETY: a stream that was given a queue, as `start` does before anything can go wrong, is
        // stopped if it was started, invalidated and released, in this order. It is not used
        // afterwards.
        unsafe {
            if started {
                FSEventStreamStop(self.0);
            }
            FSEventStreamInvalidate(self.0);
            FSEventStreamRelease(self.0);
        }
    }
}

impl Stream {
    /// Reports what changes from now on at `path` (without links) and below it.
    pub(crate) fn start(
        path: &Path,
        latency: Duration,
        seen: impl Fn(&Path, u32) + Send + Sync + 'static,
    ) -> io::Result<Self> {
        // macOS keeps names as Unicode, so this fails for no folder that exists on a local disk.
        let path = path.to_str().ok_or(io::ErrorKind::InvalidFilename)?;
        let paths = CFArray::from_retained_objects(&[CFString::from_str(path)]);
        let seen: *mut Seen = Box::into_raw(Box::new(Box::new(seen)));
        let mut context = FSEventStreamContext {
            version: 0,
            info: seen.cast(),
            retain: None,
            release: None,
            copyDescription: None,
        };
        let flags = kFSEventStreamCreateFlagNoDefer
            | kFSEventStreamCreateFlagWatchRoot
            | kFSEventStreamCreateFlagFileEvents;
        // SAFETY: an array of strings; the context is copied; `called` has the signature the flags
        // ask for (no `UseCFTypes`: the paths are C strings), and `seen` lives until the stream is
        // closed.
        let stream = unsafe {
            FSEventStreamCreate(
                None,
                Some(called),
                &raw mut context,
                paths.as_opaque(),
                kFSEventStreamEventIdSinceNow,
                latency.as_secs_f64(),
                flags,
            )
        };
        if stream.is_null() {
            // SAFETY: from `Box::into_raw` above, and there is no stream to use it.
            drop(unsafe { Box::from_raw(seen) });
            return Err(io::Error::other("the system made no event stream"));
        }
        let queue = DispatchQueue::new(
            "io.github.dogusp.AsyaConnect.watch",
            DispatchQueueAttr::SERIAL,
        );
        // SAFETY: a new stream, which takes its own reference to the queue.
        unsafe { FSEventStreamSetDispatchQueue(stream, Some(&queue)) };
        // From here on dropping it closes the stream.
        let mut made = Self {
            stream: Ref(stream),
            started: false,
            queue,
            seen,
        };
        // SAFETY: the stream has a queue.
        made.started = unsafe { FSEventStreamStart(stream) };
        if made.started {
            Ok(made)
        } else {
            Err(io::Error::other("the system started no event stream"))
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let (stream, started) = (self.stream, self.started);
        // On the queue the reports come on, one at a time: none is being made while the stream is
        // closed, and none comes after it. This is never called from there, as no report owns a
        // `Stream`.
        self.queue.exec_sync(move || stream.close(started));
        // SAFETY: from `Box::into_raw` in `start`, and nothing calls it any more.
        drop(unsafe { Box::from_raw(self.seen) });
    }
}

/// What the stream calls.
///
/// # Safety
/// `info` is the `Seen` of the stream; `paths` are `count` C strings and `flags` as many numbers.
unsafe extern "C-unwind" fn called(
    _stream: ConstFSEventStreamRef,
    info: *mut c_void,
    count: usize,
    paths: NonNull<c_void>,
    flags: NonNull<FSEventStreamEventFlags>,
    _ids: NonNull<FSEventStreamEventId>,
) {
    if count == 0 || info.is_null() {
        return;
    }
    // SAFETY: by this function's contract; it lives until the stream is closed, on this queue.
    let seen = unsafe { &*info.cast::<Seen>() };
    // SAFETY: by this function's contract, for as long as this call takes.
    let (paths, flags) = unsafe {
        (
            std::slice::from_raw_parts(paths.cast::<*const c_char>().as_ptr(), count),
            std::slice::from_raw_parts(flags.as_ptr(), count),
        )
    };
    for (path, flags) in paths.iter().zip(flags) {
        // SAFETY: a C string, by this function's contract.
        let path = unsafe { CStr::from_ptr(*path) };
        seen(Path::new(OsStr::from_bytes(path.to_bytes())), *flags);
    }
}
