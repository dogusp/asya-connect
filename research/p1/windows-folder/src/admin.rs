//! What only an administrator can make: a FAT disk in a file.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use windows_lock::win::{Failure, system_root};
use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;

use crate::MARK;

type Result<T> = std::result::Result<T, String>;

/// Fixed, so that `cleanup` finds it.
fn place() -> PathBuf {
    PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_owned()))
        .join(MARK)
}

fn disk_file() -> PathBuf {
    place().join("fat.vhdx")
}

fn diskpart(script: &str) -> Result<()> {
    let file = place().join("diskpart.txt");
    std::fs::write(&file, script).map_err(|error| error.to_string())?;
    let output = Command::new(format!(r"{}\System32\diskpart.exe", system_root()))
        .arg("/s")
        .arg(&file)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| Failure::of("diskpart", &error).to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "diskpart ended with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stdout).trim()
        ))
    }
}

/// A disk of 40 MB with FAT on it, under a drive letter that is free. Dropping it takes it away.
pub struct FatDisk {
    pub root: PathBuf,
}

impl FatDisk {
    pub fn new() -> Result<Self> {
        clean()?;
        std::fs::create_dir_all(place()).map_err(|error| error.to_string())?;
        // SAFETY: asks for a number.
        let used = unsafe { GetLogicalDrives() };
        let letter = (b'H'..=b'Y')
            .rev()
            .find(|letter| used & (1 << (letter - b'A')) == 0)
            .map(char::from)
            .ok_or("no free drive letter")?;
        let disk = Self {
            root: PathBuf::from(format!(r"{letter}:\")),
        };
        diskpart(&format!(
            "create vdisk file=\"{0}\" maximum=40 type=expandable\r\nselect vdisk file=\"{0}\"\r\nattach vdisk\r\n\
             create partition primary\r\nformat fs=fat quick label=ASYA\r\nassign letter={letter}\r\nexit\r\n",
            disk_file().display()
        ))?;
        // It comes a moment after diskpart is done.
        let end = Instant::now() + Duration::from_secs(10);
        while let Err(error) = std::fs::write(disk.root.join("asya.txt"), b"") {
            if Instant::now() > end {
                return Err(Failure::of("the new disk cannot be written to", &error).to_string());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Ok(disk)
    }
}

impl Drop for FatDisk {
    fn drop(&mut self) {
        if let Err(error) = clean() {
            println!("  (the FAT disk stays, use `cleanup`: {error})");
        }
    }
}

/// Takes the disk and its file away, whoever made them.
pub fn clean() -> Result<()> {
    if disk_file().exists() {
        diskpart(&format!(
            "select vdisk file=\"{}\"\r\ndetach vdisk noerr\r\nexit\r\n",
            disk_file().display()
        ))?;
    }
    if place().exists() {
        std::fs::remove_dir_all(place()).map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// The same folder through this computer's own file server: `C:\x` is `\\127.0.0.1\C$\x`.
pub fn shared(path: &Path) -> Option<PathBuf> {
    let text = path.to_str()?;
    let (disk, rest) = text.split_once(':')?;
    let is_disk = disk.len() == 1 && disk.bytes().all(|letter| letter.is_ascii_alphabetic());
    is_disk.then(|| PathBuf::from(format!(r"\\127.0.0.1\{disk}${rest}")))
}
