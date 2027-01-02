//! Everything a worker needs after it is locked in. Each is said before it is tried: if it ends the
//! process, the starter knows what did.

use std::io::Read;
use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::NamedPipeClient;
use tokio::runtime::{Builder, Runtime};
use windows_lock::lock::Line;
use windows_lock::pipe::event;
use windows_lock::win::{Failure, Result, check, own};
use windows_sys::Win32::Foundation::{DuplicateHandle, HANDLE};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
    PAGE_READWRITE, SEC_COMMIT, UnmapViewOfFile,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::{Settings, say};

const LIMIT: Duration = Duration::from_secs(10);

pub fn handle(settings: &Settings, name: &str) -> Result<HANDLE> {
    let value = settings
        .get(name)
        .and_then(|value| value.parse::<usize>().ok());
    value
        .map(|value| value as HANDLE)
        .ok_or_else(|| Failure::new(format!("no handle \"{name}\" came"), u32::MAX))
}

fn owned(settings: &Settings, name: &str) -> Result<OwnedHandle> {
    // SAFETY: the starter copied this handle into us for this use alone; each name is taken once.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle(settings, name)?) })
}

pub fn run(settings: &Settings) {
    let need = |name: &str, what: &mut dyn FnMut() -> Result<String>| {
        say("begin", &Line::of(name, Ok((true, String::new()))));
        say("need", &Line::of(name, what().map(|text| (true, text))));
    };
    need("random numbers (getrandom)", &mut || {
        let mut random = [0_u8; 32];
        getrandom::fill(&mut random).map_err(|_| Failure::new("getrandom", u32::MAX))?;
        Ok(String::new())
    });
    need("random numbers, much of it", &mut || {
        // Enough for the generators to ask the system for fresh seed again.
        let mut random = vec![0_u8; 1 << 20];
        for _ in 0..16 {
            getrandom::fill(&mut random).map_err(|_| Failure::new("getrandom", u32::MAX))?;
            aws_lc_rs::rand::fill(&mut random).map_err(|_| Failure::new("aws-lc-rs", u32::MAX))?;
        }
        Ok("16 MiB from each".to_owned())
    });
    need("aws-lc-rs: SHA-256, AES-256-GCM, X25519", &mut aws_lc);
    need("an event", &mut || event().map(|_| String::new()));
    need("64 MiB of memory", &mut || {
        let memory = vec![1_u8; 64 << 20];
        Ok(format!(
            "{}",
            std::hint::black_box(&memory)
                .iter()
                .map(|byte| u64::from(*byte))
                .sum::<u64>()
        ))
    });
    need("a thread", &mut || {
        let thread = std::thread::Builder::new()
            .name("connect-try".to_owned())
            .spawn(|| 7)
            .map_err(|error| Failure::of("CreateThread", &error))?;
        thread
            .join()
            .map(|_| String::new())
            .map_err(|_| Failure::new("join", u32::MAX))
    });
    need("a section that was handed over", &mut || section(settings));
    need("shared memory of its own", &mut || {
        // SAFETY: no attributes, no name.
        let made = unsafe {
            CreateFileMappingW(
                -1_isize as HANDLE,
                null(),
                PAGE_READWRITE | SEC_COMMIT,
                0,
                4096,
                null(),
            )
        };
        own(made, "CreateFileMappingW").map(|_| "(the design does not need it)".to_owned())
    });
    need("a file that was handed over", &mut || {
        let mut text = String::new();
        let mut file = std::fs::File::from(owned(settings, "file")?);
        file.read_to_string(&mut text)
            .map_err(|error| Failure::of("ReadFile", &error))?;
        Ok(format!("{} bytes", text.len()))
    });

    let mut runtime = None;
    need("a tokio current-thread runtime", &mut || {
        let made = Builder::new_current_thread().enable_all().build();
        runtime = Some(made.map_err(|error| Failure::of("Builder::build", &error))?);
        Ok(String::new())
    });
    let Some(runtime) = runtime else { return };
    need("its timers", &mut || {
        let start = Instant::now();
        runtime.block_on(tokio::time::sleep(Duration::from_millis(50)));
        Ok(format!("50 ms took {} ms", start.elapsed().as_millis()))
    });
    need("both pipes through tokio", &mut || echo(settings, &runtime));
}

fn aws_lc() -> Result<String> {
    use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
    use aws_lc_rs::agreement::{EphemeralPrivateKey, X25519};
    use aws_lc_rs::{digest, rand};
    let failed = |step: &'static str| move |_| Failure::new(step, u32::MAX);
    let hash = digest::digest(&digest::SHA256, b"asya");
    let key = UnboundKey::new(&AES_256_GCM, hash.as_ref()).map_err(failed("UnboundKey"))?;
    let (key, mut text) = (LessSafeKey::new(key), b"connect".to_vec());
    let nonce = || Nonce::assume_unique_for_key([0; NONCE_LEN]);
    key.seal_in_place_append_tag(nonce(), Aad::empty(), &mut text)
        .map_err(failed("seal"))?;
    let opened = key
        .open_in_place(nonce(), Aad::empty(), &mut text)
        .map_err(failed("open"))?;
    if opened != b"connect" {
        return Err(Failure::new("open: other bytes came back", u32::MAX));
    }
    let random = rand::SystemRandom::new();
    let private = EphemeralPrivateKey::generate(&X25519, &random).map_err(failed("X25519"))?;
    private
        .compute_public_key()
        .map_err(failed("X25519 public key"))?;
    Ok(String::new())
}

fn section(settings: &Settings) -> Result<String> {
    let section = handle(settings, "section")?;
    // SAFETY: a handle the starter gave us, mapped as large as it is.
    let view = unsafe { MapViewOfFile(section, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0) };
    if view.Value.is_null() {
        return Err(Failure::last("MapViewOfFile"));
    }
    let bytes = view.Value.cast::<u8>();
    // SAFETY: the starter made it 4,096 bytes long; only raw accesses, as the starter maps it too.
    unsafe {
        let seen = bytes.read_volatile();
        bytes.add(1).write_volatile(seen.wrapping_add(1));
        check(
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: view.Value }),
            "UnmapViewOfFile",
        )?;
    }
    // Its access list is there and empty, so not even the user gets more rights than were handed over.
    let mut more = null_mut();
    // SAFETY: handles of this process and a place for the handle.
    let raised = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            section,
            GetCurrentProcess(),
            &mut more,
            0x0004_0000,
            0,
            0,
        )
    };
    match check(raised, "DuplicateHandle") {
        Ok(()) => Err(Failure::new(
            "its rights could be raised (WRITE_DAC)",
            u32::MAX,
        )),
        Err(failure) => Ok(format!(
            "written and read; raising its rights: code {}",
            failure.code
        )),
    }
}

/// Everything that comes down goes up again. Then our end of "up" is closed.
fn echo(settings: &Settings, runtime: &Runtime) -> Result<String> {
    use std::os::windows::io::IntoRawHandle;
    let (down, up) = (
        owned(settings, "down")?.into_raw_handle(),
        owned(settings, "up")?.into_raw_handle(),
    );
    runtime.block_on(async {
        let failed = |step: &'static str| move |error: std::io::Error| Failure::of(step, &error);
        let pipe = |handle: RawHandle| {
            // SAFETY: an overlapped handle of a pipe that is ours alone; tokio owns it from here on.
            unsafe { NamedPipeClient::from_raw_handle(handle) }
        };
        let mut down = pipe(down).map_err(failed("tokio takes the reading end"))?;
        let mut up = pipe(up).map_err(failed("tokio takes the writing end"))?;
        let copy = async {
            let (mut room, mut count) = (vec![0_u8; 64 * 1024], 0);
            loop {
                let read = down
                    .read(&mut room)
                    .await
                    .map_err(failed("reading \"down\""))?;
                if read == 0 {
                    return Ok::<usize, Failure>(count);
                }
                up.write_all(&room[..read])
                    .await
                    .map_err(failed("writing \"up\""))?;
                count += read;
            }
        };
        let count = tokio::time::timeout(LIMIT, copy)
            .await
            .map_err(|_| Failure::new("no end within 10 s", u32::MAX))??;
        // mio reports a write as done before it is. The write goes on after the drop, but the handle is
        // only closed when the runtime looks at the completion port again.
        drop(up);
        tokio::time::sleep(Duration::from_millis(200)).await;
        Ok(format!("{count} bytes came and went"))
    })
}
