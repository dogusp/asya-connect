//! Where a test that opens the window shows it (CLAUDE.md, "On the computer's own screen").
//!
//! - `ASYA_CONNECT_ON_SCREEN=1`: on this computer's screen. On Linux that is a display of the
//!   test's own, a nested `kwin_wayland` that is itself one window on the desktop, so nothing a
//!   test types or clicks can reach another window.
//! - Not set, as in CI, which has no screen: Qt's `offscreen` platform.
//! - Anything else, or `1` where it cannot be had: an error. Never a hidden run in its place.
//!
//! Shown or hidden, the program gets an environment made anew: a home, XDG and runtime folders of
//! its own and the few variables it cannot run without. The owner's settings change no result, and
//! nothing is written into the owner's folders.
//!
//! The compositor ends with the test program however that ends, `SIGKILL` included: a shell in a
//! process group of its own waits for the end of a pipe that only the test program holds.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use super::PrivateBus;

/// The switch.
pub const SWITCH: &str = "ASYA_CONNECT_ON_SCREEN";

/// How long the nested compositor may take until it answers.
const PATIENCE: Duration = Duration::from_secs(30);

/// Its socket, in a runtime folder of its own.
const SOCKET: &str = "wayland-0";

/// What a program under test takes over from the environment of the tests: where programs, a Qt
/// that is not the system's and temporary files are, and what a panic says.
const KEPT: [&str; 8] = [
    "PATH",
    "TMPDIR",
    "LD_LIBRARY_PATH",
    "QT_PLUGIN_PATH",
    "QML_IMPORT_PATH",
    "QML2_IMPORT_PATH",
    "RUST_BACKTRACE",
    "LLVM_PROFILE_FILE",
];

/// Starts its arguments and waits for the end of its own standard input; then ends what it
/// started, by force after five seconds. Ends by itself when that ends first.
const KEEPER: &str = r#"
exec 3<&0
"$@" </dev/null 3<&- &
kept=$!
(
    read -r _ <&3
    kill -TERM "$kept" 2>/dev/null
    tries=0
    while [ "$tries" -lt 50 ] && kill -0 "$kept" 2>/dev/null; do
        sleep 0.1
        tries=$((tries + 1))
    done
    kill -KILL "$kept" 2>/dev/null
) &
waiting=$!
wait "$kept"
status=$?
kill "$waiting" 2>/dev/null
exit "$status"
"#;

type AnyResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Whether the tests are to be seen, from the value of [`SWITCH`].
pub fn wanted(value: Option<&OsStr>) -> Result<bool, String> {
    match value {
        None => Ok(false),
        Some(value) if value == "1" => Ok(true),
        Some(value) => Err(format!(
            "{SWITCH} is {}: set it to 1 to show the tests on this screen, or leave it unset",
            value.display()
        )),
    }
}

/// The desktop's Wayland socket, as a full path, from the two variables that name it.
pub fn desktop_socket(
    display: Option<&OsStr>,
    runtime_dir: Option<&OsStr>,
) -> Result<PathBuf, String> {
    let display = display
        .filter(|display| !display.is_empty())
        .ok_or_else(|| {
            format!("{SWITCH}=1 needs a Wayland desktop, and WAYLAND_DISPLAY is unset")
        })?;
    let display = Path::new(display);
    if display.is_absolute() {
        return Ok(display.to_owned());
    }
    runtime_dir
        .map(Path::new)
        .filter(|folder| folder.is_absolute())
        .map(|folder| folder.join(display))
        .ok_or_else(|| "XDG_RUNTIME_DIR names no folder".to_owned())
}

/// The nested compositor's command line: one window on the desktop at `desktop`, without what
/// belongs to a session and not to a test.
pub fn compositor(desktop: &Path) -> Vec<OsString> {
    let mut command: Vec<OsString> = vec![
        "kwin_wayland".into(),
        "--wayland-display".into(),
        desktop.into(),
    ];
    command.extend(
        [
            "--socket",
            SOCKET,
            "--width",
            "1280",
            "--height",
            "800",
            "--no-lockscreen",
            "--no-global-shortcuts",
        ]
        .map(OsString::from),
    );
    command
}

/// Gives `command` an environment of its own with its folders below `home`, and nothing of a
/// display or a bus.
fn own_environment(command: &mut Command, home: &Path) -> AnyResult<PathBuf> {
    let folder = |name: &str| -> std::io::Result<PathBuf> {
        let path = home.join(name);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)?;
        Ok(path)
    };
    command.env_clear();
    for name in KEPT {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    let runtime = folder("run")?;
    command
        .env("HOME", folder("home")?)
        .env("XDG_CONFIG_HOME", folder("config")?)
        .env("XDG_DATA_HOME", folder("data")?)
        .env("XDG_STATE_HOME", folder("state")?)
        .env("XDG_CACHE_HOME", folder("cache")?)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("LANG", "C.UTF-8");
    Ok(runtime)
}

/// The display a test's windows open on. Dropped, it is gone with everything on it.
pub struct Screen {
    nested: Option<Nested>,
    /// The folders of the programs under test.
    home: tempfile::TempDir,
}

struct Nested {
    /// The full path of its socket.
    socket: PathBuf,
    keeper: Child,
    /// Closed to end the compositor.
    hold: Option<ChildStdin>,
    _bus: PrivateBus,
    _folder: tempfile::TempDir,
}

impl Screen {
    /// The screen that [`SWITCH`] asks for.
    pub fn open() -> AnyResult<Self> {
        // The system's temporary folder: a socket's path has 108 bytes at most.
        let home = tempfile::Builder::new().prefix("asyc-").tempdir()?;
        let nested = if wanted(std::env::var_os(SWITCH).as_deref())? {
            let desktop = desktop_socket(
                std::env::var_os("WAYLAND_DISPLAY").as_deref(),
                std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
            )?;
            Some(Nested::start(&desktop)?)
        } else {
            None
        };
        Ok(Self { nested, home })
    }

    /// Makes `command` open its windows here, in an environment of its own. What the test sets
    /// itself, such as its bus, it sets after this.
    pub fn place(&self, command: &mut Command) -> AnyResult<()> {
        own_environment(command, self.home.path())?;
        match &self.nested {
            Some(nested) => command
                .env("QT_QPA_PLATFORM", "wayland")
                .env("WAYLAND_DISPLAY", &nested.socket),
            None => command.env("QT_QPA_PLATFORM", "offscreen"),
        };
        Ok(())
    }
}

impl Nested {
    fn start(desktop: &Path) -> AnyResult<Self> {
        if !fs::metadata(desktop).is_ok_and(|found| found.file_type().is_socket()) {
            return Err(format!("{} is no display", desktop.display()).into());
        }
        let bus = PrivateBus::start()?;
        let folder = tempfile::Builder::new().prefix("asyc-").tempdir()?;
        let log = folder.path().join("log");
        let mut command = Command::new("sh");
        let runtime = own_environment(&mut command, folder.path())?;
        let output = fs::File::create(&log)?;
        let mut keeper = command
            .args(["-c", KEEPER, "keeper"])
            .args(compositor(desktop))
            .env("DBUS_SESSION_BUS_ADDRESS", bus.address())
            .stdin(Stdio::piped())
            .stdout(output.try_clone()?)
            .stderr(output)
            // Ctrl+C ends the tests first, and the keeper then ends the compositor.
            .process_group(0)
            .spawn()?;
        let hold = keeper.stdin.take();
        let mut nested = Self {
            socket: runtime.join(SOCKET),
            keeper,
            hold,
            _bus: bus,
            _folder: folder,
        };
        let deadline = Instant::now() + PATIENCE;
        while UnixStream::connect(&nested.socket).is_err() {
            let ended = nested.keeper.try_wait()?;
            if ended.is_some() || Instant::now() > deadline {
                let said = fs::read_to_string(&log).unwrap_or_default();
                let how = ended.map_or("did not answer in time".to_owned(), |status| {
                    format!("ended with {status}")
                });
                return Err(format!("the nested kwin_wayland {how}:\n{said}").into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(nested)
    }
}

impl Drop for Nested {
    fn drop(&mut self) {
        drop(self.hold.take());
        let _ = self.keeper.wait();
    }
}
