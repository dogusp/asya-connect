//! Linux: keys as `/dev/hidraw*`, found through sysfs.
//!
//! systemd's rules `60-fido-id.rules` and `70-uaccess.rules` give the user at the screen the right to open a
//! FIDO key's node. Where they are missing, or in a Flatpak without the right to devices, the key is seen in
//! sysfs and can't be opened, which is [`FidoError::NoAccess`].

use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{
    FileType, FlockOperation, Mode, OFlags, flock, fstat, major, minor, open as open_node,
};
use rustix::io::Errno;

use crate::cancel::Cancel;
use crate::channel::{Device, DeviceError, MAX_REPORT};
use crate::client::{self, Keys, OpenError, Timing};
use crate::descriptor::{ReportLengths, fido_reports};
use crate::error::FidoError;
use crate::request::{Added, Application, Conversation, Credential, Opened, Window, plain_name};
use crate::signature::{SkSignature, SshSign};

/// The longest report descriptor the kernel keeps (`HID_MAX_DESCRIPTOR_SIZE`).
const MAX_DESCRIPTOR: u64 = 4096;

pub(crate) fn add(
    application: &Application<'_>,
    existing: &[Credential<'_>],
    _window: Window,
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<Added, FidoError> {
    client::add(
        Hidraw::new(),
        Timing::USUAL,
        application,
        existing,
        ask,
        cancel,
    )
}

pub(crate) fn open(
    application: &Application<'_>,
    credentials: &[Credential<'_>],
    _window: Window,
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<Opened, FidoError> {
    client::open(
        Hidraw::new(),
        Timing::USUAL,
        application,
        credentials,
        ask,
        cancel,
    )
}

pub(crate) fn sign(
    request: &SshSign<'_>,
    _window: Window,
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<SkSignature, FidoError> {
    client::sign(Hidraw::new(), Timing::USUAL, request, ask, cancel)
}

pub(crate) fn key_present() -> bool {
    Hidraw::new().list().is_ok_and(|keys| !keys.is_empty())
}

/// The folders keys are looked for in; the tests have their own.
struct Hidraw {
    sysfs: PathBuf,
    dev: PathBuf,
}

/// One key's node.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Node {
    /// `hidraw3`.
    name: String,
    /// The device number sysfs gives it.
    number: (u32, u32),
    lengths: ReportLengths,
}

impl Hidraw {
    fn new() -> Self {
        Self {
            sysfs: PathBuf::from("/sys/class/hidraw"),
            dev: PathBuf::from("/dev"),
        }
    }

    /// What sysfs says about one entry; `None` for what is not a key, or went away meanwhile.
    fn node(&self, name: &OsStr) -> Option<Node> {
        let name = name.to_str()?;
        let digits = name.strip_prefix("hidraw")?;
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let folder = self.sysfs.join(name);
        let lengths = fido_reports(&read(&folder.join("device/report_descriptor"))?)?;
        let number = String::from_utf8(read(&folder.join("dev"))?).ok()?;
        let (major, minor) = number.trim_end().split_once(':')?;
        Some(Node {
            name: name.to_owned(),
            number: (major.parse().ok()?, minor.parse().ok()?),
            lengths,
        })
    }
}

/// A small file of sysfs, whole.
fn read(path: &Path) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(MAX_DESCRIPTOR + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= MAX_DESCRIPTOR).then_some(bytes)
}

impl Keys for Hidraw {
    type Place = Node;
    type Device = HidrawKey;

    fn list(&mut self) -> Result<Vec<Node>, FidoError> {
        let entries = match fs::read_dir(&self.sysfs) {
            Ok(entries) => entries,
            // No HID device was ever plugged in, or the kernel has no hidraw.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(FidoError::System(error.raw_os_error().unwrap_or(0))),
        };
        Ok(entries
            .filter_map(|entry| self.node(&entry.ok()?.file_name()))
            .collect())
    }

    /// The kernel keeps the name of USB's product string in the device's `uevent`, as `HID_NAME=…`.
    fn name(&self, node: &Node) -> Option<String> {
        let uevent = read(&self.sysfs.join(&node.name).join("device/uevent"))?;
        let uevent = String::from_utf8_lossy(&uevent);
        uevent
            .lines()
            .find_map(|line| line.strip_prefix("HID_NAME="))
            .and_then(plain_name)
    }

    fn open(&mut self, node: &Node) -> Result<HidrawKey, OpenError> {
        let flags = OFlags::RDWR | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = open_node(self.dev.join(&node.name), flags, Mode::empty()).map_err(|error| {
            match error {
                // Without a node: a sandbox that hides it, or udev before it made one.
                Errno::ACCESS | Errno::PERM | Errno::NOENT => OpenError::NoAccess,
                Errno::NODEV | Errno::NXIO => OpenError::Gone,
                Errno::BUSY => OpenError::InUse,
                other => OpenError::System(other.raw_os_error()),
            }
        })?;
        // The node is the one sysfs described, not one that took its name meanwhile.
        let found = fstat(&file).map_err(|error| OpenError::System(error.raw_os_error()))?;
        if FileType::from_raw_mode(found.st_mode) != FileType::CharacterDevice
            || (major(found.st_rdev), minor(found.st_rdev)) != node.number
        {
            return Err(OpenError::Gone);
        }
        // What libfido2 does, so that it and we don't talk into each other's conversation. It ends with
        // the file.
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(Errno::WOULDBLOCK) => return Err(OpenError::InUse),
            Err(error) => return Err(OpenError::System(error.raw_os_error())),
        }
        Ok(HidrawKey {
            file,
            lengths: node.lengths,
        })
    }
}

/// An open key.
struct HidrawKey {
    file: OwnedFd,
    lengths: ReportLengths,
}

fn error_of(error: Errno) -> DeviceError {
    match error {
        Errno::NODEV | Errno::IO | Errno::NXIO | Errno::SHUTDOWN => DeviceError::Gone,
        other => DeviceError::System(other.raw_os_error()),
    }
}

impl Device for HidrawKey {
    fn lengths(&self) -> (usize, usize) {
        (self.lengths.input, self.lengths.output)
    }

    fn write(&mut self, report: &[u8]) -> Result<(), DeviceError> {
        // The kernel wants the report's number first: 0, as a key has only one kind.
        let mut numbered = [0; MAX_REPORT + 1];
        let numbered = numbered
            .get_mut(..=report.len())
            .ok_or(DeviceError::System(Errno::MSGSIZE.raw_os_error()))?;
        numbered[1..].copy_from_slice(report);
        loop {
            match rustix::io::write(&self.file, numbered) {
                Ok(written) if written == numbered.len() => return Ok(()),
                Ok(_) => return Err(DeviceError::System(Errno::IO.raw_os_error())),
                Err(Errno::INTR) => {}
                Err(error) => return Err(error_of(error)),
            }
        }
    }

    fn read(
        &mut self,
        report: &mut [u8; MAX_REPORT],
        wait: Duration,
    ) -> Result<Option<usize>, DeviceError> {
        let timeout = Timespec {
            tv_sec: wait.as_secs().try_into().unwrap_or(i64::MAX),
            tv_nsec: wait.subsec_nanos().into(),
        };
        let mut waiting = [PollFd::new(&self.file, PollFlags::IN)];
        match poll(&mut waiting, Some(&timeout)) {
            Ok(0) | Err(Errno::INTR) => return Ok(None),
            Ok(_) => {}
            Err(error) => return Err(error_of(error)),
        }
        let [waited] = waiting;
        if !waited.revents().contains(PollFlags::IN) {
            return Err(DeviceError::Gone);
        }
        match rustix::io::read(&self.file, report.as_mut_slice()) {
            Ok(0) => Err(DeviceError::Gone),
            Ok(length) => Ok(Some(length)),
            Err(Errno::AGAIN | Errno::INTR) => Ok(None),
            Err(error) => Err(error_of(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = &[
        0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02, 0x91, 0x02,
        0xc0,
    ];

    /// A made-up sysfs with these entries: name, descriptor, device number.
    fn desk(entries: &[(&str, &[u8], &str)]) -> (tempfile::TempDir, Hidraw) {
        let dir = tempfile::tempdir().unwrap();
        let hidraw = Hidraw {
            sysfs: dir.path().join("sys"),
            dev: dir.path().join("dev"),
        };
        fs::create_dir(&hidraw.dev).unwrap();
        for (name, descriptor, number) in entries {
            let folder = hidraw.sysfs.join(name);
            fs::create_dir_all(folder.join("device")).unwrap();
            fs::write(folder.join("device/report_descriptor"), descriptor).unwrap();
            fs::write(folder.join("dev"), number).unwrap();
        }
        (dir, hidraw)
    }

    #[test]
    fn only_keys_are_listed() {
        let long = vec![0; 5000];
        let (_dir, mut hidraw) = desk(&[
            (
                "hidraw0",
                &[0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0xc0],
                "240:0\n",
            ),
            ("hidraw12", KEY, "240:12\n"),
            ("hidraw2", &long, "240:2\n"),
            ("hidraw3", KEY, "nonsense"),
            ("hidraw", KEY, "240:4\n"),
            ("hidraw5x", KEY, "240:5\n"),
        ]);
        let nodes = hidraw.list().unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "hidraw12");
        assert_eq!(nodes[0].number, (240, 12));
        assert_eq!(nodes[0].lengths.input, 64);

        // No hidraw at all.
        let (_dir, mut none) = desk(&[]);
        assert!(none.list().unwrap().is_empty());
    }

    #[test]
    fn a_key_has_the_name_the_kernel_keeps() {
        let (_dir, mut hidraw) = desk(&[("hidraw3", KEY, "240:3\n")]);
        let node = hidraw.list().unwrap().remove(0);
        assert_eq!(hidraw.name(&node), None);
        let uevent = hidraw.sysfs.join("hidraw3/device/uevent");
        for (text, name) in [
            (
                &b"DRIVER=hid-generic\nHID_NAME=Yubico YubiKey\x07 FIDO\nHID_UNIQ=\n"[..],
                Some("Yubico YubiKey FIDO"),
            ),
            (b"HID_NAME=\xff\xfe\n", None),
            (b"DRIVER=HID_NAME=x\n", None),
        ] {
            fs::write(&uevent, text).unwrap();
            assert_eq!(hidraw.name(&node).as_deref(), name);
        }
        fs::write(&uevent, vec![b'H'; 5000]).unwrap();
        assert_eq!(hidraw.name(&node), None);
    }

    #[test]
    fn only_the_described_device_is_opened() {
        let (_dir, mut hidraw) = desk(&[("hidraw0", KEY, "1:3\n")]);
        let node = hidraw.list().unwrap().remove(0);
        // Seen, and without a node to open.
        assert_eq!(hidraw.open(&node).err(), Some(OpenError::NoAccess));
        let path = hidraw.dev.join("hidraw0");
        // A plain file, and a link, to a device with the very number even.
        fs::write(&path, b"").unwrap();
        assert_eq!(hidraw.open(&node).err(), Some(OpenError::Gone));
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/dev/null", &path).unwrap();
        assert!(matches!(
            hidraw.open(&node).err(),
            Some(OpenError::System(_))
        ));
    }
}
