//! macOS: FIDO keys through IOKit's HID manager, as libfido2's `hid_osx.c` does it.
//!
//! A key's reports are delivered to a callback while the run loop of our thread runs in a mode of the key's
//! own, which it does only inside [`HidKey::read`]; no other part of the program is called from there.

use std::cell::{Cell, RefCell, UnsafeCell};
use std::collections::VecDeque;
use std::ffi::c_void;
use std::ptr::{self, NonNull};
use std::time::Duration;

use objc2_core_foundation::{
    CFIndex, CFNumber, CFRetained, CFRunLoop, CFRunLoopRunResult, CFString,
};
use objc2_io_kit::{
    IOHIDDevice, IOHIDManager, IOHIDReportType, IORegistryEntryGetRegistryEntryID, IOReturn,
    kIOHIDOptionsTypeNone, kIOHIDOptionsTypeSeizeDevice, kIOReturnSuccess,
};

use crate::channel::{Device, DeviceError, MAX_REPORT};
use crate::client::OpenError;

/// The usage page of FIDO (CTAP 2.1, section 11.2.8.2).
const FIDO_PAGE: i64 = 0xf1d0;
/// The most reports kept between two reads. An answer has at most 129, and is read as it comes.
const MAX_WAITING: usize = 256;

// IOKit/IOReturn.h: `iokit_common_err(x)` is 0xe0000000 | x.
const NO_DEVICE: IOReturn = 0xe000_02c0_u32.cast_signed();
const NOT_PRIVILEGED: IOReturn = 0xe000_02c1_u32.cast_signed();
const EXCLUSIVE_ACCESS: IOReturn = 0xe000_02c5_u32.cast_signed();
const NOT_ATTACHED: IOReturn = 0xe000_02d9_u32.cast_signed();
const NOT_PERMITTED: IOReturn = 0xe000_02e2_u32.cast_signed();

/// A key that is plugged in.
pub(crate) struct Plugged {
    device: CFRetained<IOHIDDevice>,
    /// The registry's number for it, used once only until the computer starts again.
    id: u64,
}

impl Plugged {
    /// What the key calls itself (`kIOHIDProductKey`), as it says it.
    pub(crate) fn product(&self) -> Option<String> {
        let product = self
            .device
            .property(&CFString::from_static_str("Product"))?;
        Some(product.downcast_ref::<CFString>()?.to_string())
    }
}

impl PartialEq for Plugged {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

/// Every FIDO key on USB.
pub(crate) fn plugged() -> Vec<Plugged> {
    let manager = IOHIDManager::new(None, kIOHIDOptionsTypeNone);
    // SAFETY: no dictionary, which means every device.
    unsafe { manager.set_device_matching(None) };
    let Some(devices) = manager.devices() else {
        return Vec::new();
    };
    let mut pointers = vec![ptr::null::<c_void>(); usize::try_from(devices.count()).unwrap_or(0)];
    if pointers.is_empty() {
        return Vec::new();
    }
    // SAFETY: room for as many values as the set has, and nothing else changes the set.
    unsafe { devices.values(pointers.as_mut_ptr()) };
    pointers
        .into_iter()
        .filter_map(|pointer| NonNull::new(pointer.cast_mut().cast::<IOHIDDevice>()))
        // SAFETY: the set holds IOHIDDevice objects, alive as long as it is; this keeps them longer.
        .map(|pointer| unsafe { CFRetained::retain(pointer) })
        .filter(|device| is_key(device))
        .filter_map(|device| {
            let mut id = 0;
            // SAFETY: the service is the device's own, and `id` is there for the call.
            let result = unsafe { IORegistryEntryGetRegistryEntryID(device.service(), &mut id) };
            (result == 0).then_some(Plugged { device, id })
        })
        .collect()
}

fn number(device: &IOHIDDevice, key: &'static str) -> Option<i64> {
    device
        .property(&CFString::from_static_str(key))?
        .downcast_ref::<CFNumber>()?
        .as_i64()
}

fn is_key(device: &IOHIDDevice) -> bool {
    // `kIOHIDPrimaryUsagePageKey` and `kIOHIDTransportKey`.
    number(device, "PrimaryUsagePage") == Some(FIDO_PAGE)
        && device
            .property(&CFString::from_static_str("Transport"))
            .as_deref()
            .and_then(|transport| transport.downcast_ref::<CFString>())
            .is_some_and(|transport| transport.to_string().eq_ignore_ascii_case("usb"))
}

/// What the callbacks write to.
struct Incoming {
    reports: RefCell<VecDeque<([u8; MAX_REPORT], usize)>>,
    gone: Cell<bool>,
    /// Where the system puts a report before it calls us.
    buffer: UnsafeCell<[u8; MAX_REPORT]>,
}

/// An open key. It stays on the thread that opened it: the pointer keeps it from being sent to another.
pub(crate) struct HidKey {
    device: CFRetained<IOHIDDevice>,
    run_loop: CFRetained<CFRunLoop>,
    /// The run loop's mode in which only this key is heard.
    mode: CFRetained<CFString>,
    /// Ours, freed when dropped; the callbacks have it too.
    incoming: NonNull<Incoming>,
    input: usize,
    output: usize,
}

impl HidKey {
    /// Opens a key for ourselves alone.
    pub(crate) fn open(key: &Plugged) -> Result<Self, OpenError> {
        // An object of our own: the one of the manager ends with it.
        let device = IOHIDDevice::new(None, key.device.service()).ok_or(OpenError::Gone)?;
        // `kIOHIDMaxInputReportSizeKey` and `kIOHIDMaxOutputReportSizeKey`.
        let length = |key| {
            number(&device, key)
                .and_then(|length| usize::try_from(length).ok())
                .filter(|length| (1..=MAX_REPORT).contains(length))
        };
        let (Some(input), Some(output)) =
            (length("MaxInputReportSize"), length("MaxOutputReportSize"))
        else {
            return Err(OpenError::Gone);
        };
        let run_loop = CFRunLoop::current().ok_or(OpenError::System(0))?;
        match device.open(kIOHIDOptionsTypeSeizeDevice) {
            kIOReturnSuccess => {}
            EXCLUSIVE_ACCESS => return Err(OpenError::InUse),
            NOT_PERMITTED | NOT_PRIVILEGED => return Err(OpenError::NoAccess),
            NO_DEVICE | NOT_ATTACHED => return Err(OpenError::Gone),
            code => return Err(OpenError::System(code)),
        }
        let incoming = Box::new(Incoming {
            reports: RefCell::new(VecDeque::new()),
            gone: Cell::new(false),
            buffer: UnsafeCell::new([0; MAX_REPORT]),
        });
        // From here on dropping it closes the device and frees `incoming`.
        let opened = Self {
            device,
            run_loop,
            mode: CFString::from_str(&format!("asya-connect-fido-{}", key.id)),
            incoming: NonNull::from(Box::leak(incoming)),
            input,
            output,
        };
        let context = opened.incoming.as_ptr().cast::<c_void>();
        // SAFETY: `incoming` is alive until `drop`, which takes the callbacks away first.
        let buffer = unsafe { opened.incoming.as_ref() }.buffer.get();
        // SAFETY: `buffer` has room for `input` bytes (at most MAX_REPORT) and is read by nobody but the
        // callback the system calls after writing it; `context` is what the callbacks expect. Both callbacks
        // run on this thread, in `read` only.
        unsafe {
            opened.device.register_input_report_callback(
                NonNull::new_unchecked(buffer.cast::<u8>()),
                input.cast_signed(),
                Some(report_came),
                context,
            );
            opened
                .device
                .register_removal_callback(Some(key_left), context);
            opened
                .device
                .schedule_with_run_loop(&opened.run_loop, &opened.mode);
        }
        Ok(opened)
    }

    fn incoming(&self) -> &Incoming {
        // SAFETY: alive until `drop`; everything in it is changed through cells, on this thread.
        unsafe { self.incoming.as_ref() }
    }

    /// The next report, if one came; an error when none did and the key is gone.
    fn next(&self, report: &mut [u8; MAX_REPORT]) -> Result<Option<usize>, DeviceError> {
        let next = self.incoming().reports.borrow_mut().pop_front();
        match next {
            Some((bytes, length)) => {
                *report = bytes;
                Ok(Some(length))
            }
            None if self.incoming().gone.get() => Err(DeviceError::Gone),
            None => Ok(None),
        }
    }
}

impl Drop for HidKey {
    fn drop(&mut self) {
        // SAFETY: the same device, run loop, mode and buffer as in `open`, on the same thread. Afterwards
        // nothing calls us with `incoming` any more, so it is freed, once.
        unsafe {
            self.device
                .unschedule_from_run_loop(&self.run_loop, &self.mode);
            let buffer = self.incoming.as_ref().buffer.get().cast::<u8>();
            self.device.register_input_report_callback(
                NonNull::new_unchecked(buffer),
                self.input.cast_signed(),
                None,
                ptr::null_mut(),
            );
            self.device.register_removal_callback(None, ptr::null_mut());
            self.device.close(kIOHIDOptionsTypeSeizeDevice);
            drop(Box::from_raw(self.incoming.as_ptr()));
        }
    }
}

impl Device for HidKey {
    fn lengths(&self) -> (usize, usize) {
        (self.input, self.output)
    }

    fn write(&mut self, report: &[u8]) -> Result<(), DeviceError> {
        // SAFETY: `report` is there for the call, which only reads it and has sent it when it returns. Its
        // number is 0: a key has one kind only.
        let result = unsafe {
            self.device.set_report(
                IOHIDReportType::Output,
                0,
                NonNull::from(report).cast::<u8>(),
                report.len().cast_signed(),
            )
        };
        match result {
            kIOReturnSuccess => Ok(()),
            NO_DEVICE | NOT_ATTACHED => Err(DeviceError::Gone),
            _ if self.incoming().gone.get() => Err(DeviceError::Gone),
            code => Err(DeviceError::System(code)),
        }
    }

    fn read(
        &mut self,
        report: &mut [u8; MAX_REPORT],
        wait: Duration,
    ) -> Result<Option<usize>, DeviceError> {
        if let Some(length) = self.next(report)? {
            return Ok(Some(length));
        }
        let ran = CFRunLoop::run_in_mode(Some(&self.mode), wait.as_secs_f64(), true);
        if ran == CFRunLoopRunResult::Finished {
            // Nothing is left in the mode to wait for: the key went away.
            self.incoming().gone.set(true);
        }
        self.next(report)
    }
}

/// Called by the run loop for each report.
unsafe extern "C-unwind" fn report_came(
    context: *mut c_void,
    result: IOReturn,
    _sender: *mut c_void,
    kind: IOHIDReportType,
    _number: u32,
    data: NonNull<u8>,
    length: CFIndex,
) {
    // SAFETY: `context` is the `Incoming` given when this was registered, alive while it is.
    let Some(incoming) = (unsafe { context.cast::<Incoming>().as_ref() }) else {
        return;
    };
    let Some(length) = usize::try_from(length)
        .ok()
        .filter(|length| *length <= MAX_REPORT)
    else {
        return;
    };
    if result != kIOReturnSuccess || kind != IOHIDReportType::Input {
        return;
    }
    let mut report = [0; MAX_REPORT];
    // SAFETY: the system gives `length` readable bytes, at most MAX_REPORT as checked; `report` is ours.
    unsafe { ptr::copy_nonoverlapping(data.as_ptr(), report.as_mut_ptr(), length) };
    if let Ok(mut reports) = incoming.reports.try_borrow_mut()
        && reports.len() < MAX_WAITING
    {
        reports.push_back((report, length));
    }
}

/// Called by the run loop when the key was taken out.
unsafe extern "C-unwind" fn key_left(
    context: *mut c_void,
    _result: IOReturn,
    _sender: *mut c_void,
) {
    // SAFETY: as in `report_came`.
    if let Some(incoming) = unsafe { context.cast::<Incoming>().as_ref() } {
        incoming.gone.set(true);
    }
}
