//! Talking with workers: one that shows what still works in the lock, one that attacks.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::windows::io::OwnedHandle;
use std::path::{Path, PathBuf};
use std::ptr::null;
use std::time::Duration;

use windows_lock::container::Container;
use windows_lock::handles::{self, Handle};
use windows_lock::layers::{DEFAULT_ACL, Layers, PROCESS_ACL, THREAD_ACL};
use windows_lock::lock::{Line, PATIENCE};
use windows_lock::pipe::{Direction, Pipe, pair};
use windows_lock::rights::{self, Found};
use windows_lock::spawn::{Program, SESSION_MEMORY, Worker, policy_flags};
use windows_lock::win::{Descriptor, Failure, Result, check, describe, own, raw, wide};
use windows_sys::Win32::Foundation::{GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, SYNCHRONIZE,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
    PAGE_READWRITE, SEC_COMMIT, UnmapViewOfFile,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetCurrentThreadId, ProcessExtensionPointDisablePolicy,
};

use crate::fixtures::{Fixtures, has};

/// What the attack on our memory looks for.
pub static MEMORY: [u8; 16] = *b"asya's memory 16";

/// The attacks whose answer says nothing, as a datagram that is thrown away looks sent, and the mark that
/// each puts behind its sender's name.
static DATAGRAMS: [(&str, &str); 3] = [
    ("send a datagram", ""),
    ("send a datagram to ::1", "-v6"),
    ("send a datagram to the computer's own address", "-own"),
];
const ECHO: usize = 256 * 1024;

pub struct Bench {
    pub worker: PathBuf,
    pub unsigned: PathBuf,
    pub container: Container,
    pub fixtures: Fixtures,
    /// Seconds for one attack.
    pub limit: u64,
}

#[derive(Clone, Debug)]
pub enum Outcome {
    Worked(String),
    Refused(Failure),
    /// The worker ended while it tried. Refused too, but not the way it should be.
    Ended(String),
    NotTried(String),
}

/// What became of one worker that showed what still works.
pub struct Needs {
    pub facts: Vec<Line>,
    pub outside: Vec<Line>,
    pub needs: Vec<Line>,
    pub handles: Option<Result<Vec<Handle>>>,
    /// Why it did not get to the end.
    pub broken: Option<String>,
}

impl Needs {
    pub fn all(&self) -> impl Iterator<Item = &Line> {
        self.facts.iter().chain(&self.outside).chain(&self.needs)
    }
}

pub struct Attacks {
    pub facts: Vec<Line>,
    /// In the order they were tried.
    pub outcomes: Vec<(String, Outcome)>,
    pub broken: Option<String>,
}

/// Reads the worker's lines up to one of this kind. The error says what became of it instead.
fn hear(
    worker: &mut Worker,
    until: &str,
    heard: &mut dyn FnMut(&str, Line),
) -> std::result::Result<(), String> {
    loop {
        match worker.channel.line(PATIENCE) {
            Ok(Some(text)) => {
                let Some((kind, line)) = Line::from_wire(&text) else {
                    return Err(format!("it said something nobody understands: {text}"));
                };
                if kind == "panic" {
                    return Err(format!("it panicked: {}", line.text));
                }
                let last = kind == until;
                heard(kind, line);
                if last {
                    return Ok(());
                }
            }
            Ok(None) => {
                return Err(match worker.wait(Duration::from_secs(5)) {
                    Some(code) => format!("it ended with {}", describe(code)),
                    None => "it closed the channel and went on running".to_owned(),
                });
            }
            Err(failure) => return Err(format!("nothing came from it: {failure}")),
        }
    }
}

/// Memory of the page file: with an access list that is there and empty, as in PORT.md 4.2, or the usual.
fn section(sealed: bool) -> Result<OwnedHandle> {
    let list = Descriptor::parse("D:P")?;
    let attributes = list.attributes(false);
    let attributes = if sealed {
        &raw const attributes
    } else {
        null()
    };
    // SAFETY: attributes that live until the call returns, no name.
    own(
        unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                attributes,
                PAGE_READWRITE | SEC_COMMIT,
                0,
                4096,
                null(),
            )
        },
        "CreateFileMappingW",
    )
}

/// Reads and writes the first two bytes of a section: `write` goes to the first, the second is given back.
fn bytes(section: &OwnedHandle, write: Option<u8>) -> Result<u8> {
    // SAFETY: a section of ours, 4,096 bytes long; only raw accesses, as the worker maps it too.
    unsafe {
        let view = MapViewOfFile(raw(section), FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0);
        if view.Value.is_null() {
            return Err(Failure::last("MapViewOfFile"));
        }
        let bytes = view.Value.cast::<u8>();
        if let Some(write) = write {
            bytes.write_volatile(write);
        }
        let second = bytes.add(1).read_volatile();
        UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: view.Value });
        Ok(second)
    }
}

impl Bench {
    fn user_file(&self) -> PathBuf {
        self.fixtures.folder.join("asya.txt")
    }

    /// PORT.md 3.3: to read, the worker gets these three rights and no other.
    fn give_file(&self, worker: &Worker) -> Result<usize> {
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let path = wide(&self.user_file().to_string_lossy());
        // SAFETY: a string with its end mark, no attributes.
        let file = own(
            unsafe {
                CreateFileW(
                    path.as_ptr(),
                    GENERIC_READ,
                    share,
                    null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            },
            "CreateFileW",
        )?;
        worker.give(
            raw(&file),
            Some(FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE),
        )
    }

    /// One worker, one `Program`: to the letter, and everything a worker needs.
    pub fn needs(&self, layers: &Layers, breakaway: bool) -> Needs {
        self.needs_of(&self.worker, layers, breakaway)
    }

    /// The same with the worker's program at another place.
    pub fn needs_of(&self, worker: &Path, layers: &Layers, breakaway: bool) -> Needs {
        let mut found = Needs {
            facts: Vec::new(),
            outside: Vec::new(),
            needs: Vec::new(),
            handles: None,
            broken: None,
        };
        if let Err(error) = self.try_needs(worker, layers, breakaway, &mut found) {
            found.broken = Some(error);
        }
        found
    }

    fn try_needs(
        &self,
        worker: &Path,
        layers: &Layers,
        breakaway: bool,
        found: &mut Needs,
    ) -> std::result::Result<(), String> {
        let text = |failure: Failure| failure.to_string();
        let mut program = Program::new(worker, layers, &self.container).map_err(text)?;
        if breakaway {
            // The start token's process was made without it: its job has no limits for windows.
            program.breakaway = true;
            program.always_ui_limits = true;
        }
        let mut worker = program.spawn("--mode=needs").map_err(text)?;
        hear(&mut worker, "ready", &mut |kind, line| {
            if kind != "ready" {
                found.facts.push(line);
            }
        })?;
        found.outside = worker.inspect(layers, &self.container);
        found.outside.extend(from_outside(&worker, layers));
        found.handles = Some(handles::of(&worker.process));

        let sealed = section(true).map_err(text)?;
        bytes(&sealed, Some(41)).map_err(text)?;
        let (down, their_down) = pair(Direction::Down, program.user(), false).map_err(text)?;
        let (up, their_up) = pair(Direction::Up, program.user(), false).map_err(text)?;
        let (down, up) = (Pipe::new(down).map_err(text)?, Pipe::new(up).map_err(text)?);
        let settings = format!(
            "settings\tdown={}\tup={}\tsection={}\tfile={}",
            worker.give(raw(&their_down), None).map_err(text)?,
            worker.give(raw(&their_up), None).map_err(text)?,
            worker
                .give(raw(&sealed), Some(FILE_MAP_READ | FILE_MAP_WRITE))
                .map_err(text)?,
            self.give_file(&worker).map_err(text)?,
        );
        // Only the worker holds the other ends now, so their end is its end.
        drop((their_down, their_up));
        worker.channel.send(&settings).map_err(text)?;

        let sent: Vec<u8> = (0..ECHO).map(|at| (at % 251) as u8).collect();
        let (result, wrote, came) = std::thread::scope(|scope| {
            let sent = &sent;
            // Dropping it at the end closes it: that is how the worker learns that no more comes.
            let writer = scope.spawn(move || down.write(sent, Duration::from_secs(15)));
            let reader = scope.spawn(move || {
                let (mut all, mut room) = (Vec::new(), vec![0_u8; 64 * 1024]);
                loop {
                    match up.read(&mut room, Duration::from_secs(20)) {
                        Ok(0) => return Ok(all),
                        Ok(count) => all.extend_from_slice(&room[..count]),
                        Err(failure) => return Err((failure, all.len())),
                    }
                }
            });
            let mut begun = None;
            let result = hear(&mut worker, "done", &mut |kind, line| match kind {
                "begin" => begun = Some(line.name),
                "need" => found.needs.push(line),
                _ => {}
            });
            let result = result.map_err(|error| match begun {
                Some(name) => format!("at \"{name}\": {error}"),
                None => error,
            });
            // A worker that is gone has closed its ends, so neither waits longer than its limit.
            (result, writer.join(), reader.join())
        });
        let lost = || Failure::new("a thread of ours panicked", u32::MAX);
        let wrote = wrote
            .unwrap_or_else(|_| Err(lost()))
            .map(|()| (true, String::new()));
        found.needs.push(Line::of(
            "(outside) everything was written to \"down\"",
            wrote,
        ));
        let came = match came {
            Ok(Ok(all)) => Ok((
                all == sent,
                format!("{} of {ECHO} bytes, then the end", all.len()),
            )),
            Ok(Err((failure, count))) => Err(Failure::new(
                format!("{} after {count} bytes", failure.step),
                failure.code,
            )),
            Err(_) => Err(lost()),
        };
        found.needs.push(Line::of(
            "(outside) the same came out of \"up\", and its end",
            came,
        ));
        let seen = bytes(&sealed, None).map(|byte| (byte == 42, format!("{byte}, expected 42")));
        found.needs.push(Line::of(
            "(outside) what the worker wrote into the section is there",
            seen,
        ));
        result?;
        match worker.wait(Duration::from_secs(5)) {
            Some(0) => Ok(()),
            Some(code) => Err(format!("at its end: it ended with {}", describe(code))),
            None => Err("at its end: it did not end within 5 s".to_owned()),
        }
    }

    /// The whole list. After an attack that ended the worker, a new one goes on behind it.
    pub fn attacks(&self, layers: &Layers, label: &str) -> Attacks {
        let mut found = Attacks {
            facts: Vec::new(),
            outcomes: Vec::new(),
            broken: None,
        };
        if let Err(error) = self.try_attacks(layers, label, &mut found) {
            found.broken = Some(error);
        }
        found
    }

    fn try_attacks(
        &self,
        layers: &Layers,
        label: &str,
        found: &mut Attacks,
    ) -> std::result::Result<(), String> {
        let text = |failure: Failure| failure.to_string();
        let program = Program::new(&self.worker, layers, &self.container).map_err(text)?;
        let other = self.idle(&program, "--mode=idle")?;
        let mut preload = true;
        loop {
            self.fixtures.fill_clipboard();
            let mode = if preload {
                "--mode=attacks --preload=yes"
            } else {
                "--mode=attacks"
            };
            let mut worker = program.spawn(mode).map_err(text)?;
            let mut facts = Vec::new();
            let ready = hear(&mut worker, "ready", &mut |kind, line| {
                if kind == "fact" {
                    facts.push(line);
                }
            });
            if let Err(error) = ready {
                if !preload {
                    return Err(error);
                }
                facts.push(Line::of(
                    "(information) loading libraries before the lock",
                    Ok((
                        true,
                        format!("ended the worker, so it goes on without: {error}"),
                    )),
                ));
                found.facts = facts;
                preload = false;
                continue;
            }
            if found.facts.is_empty() {
                found.facts = facts;
            }
            let settings = self.settings(&worker, &other, label, found.outcomes.len(), None)?;
            worker.channel.send(&settings).map_err(text)?;
            let mut begun = None;
            let result = hear(&mut worker, "done", &mut |kind, line| match kind {
                "begin" => begun = Some(line.name),
                "connect" => connect_to(&line.text),
                "attack" => {
                    begun = None;
                    let outcome = self.judge(&line, label);
                    found.outcomes.push((line.name, outcome));
                }
                _ => {}
            });
            match (result, begun) {
                (Ok(()), _) => return Ok(()),
                (Err(error), Some(name)) => found.outcomes.push((name, Outcome::Ended(error))),
                (Err(error), None) => return Err(error),
            }
        }
    }

    /// A worker that took its lock and waits.
    fn idle(&self, program: &Program, arguments: &str) -> std::result::Result<Idle, String> {
        let mut worker = program
            .spawn(arguments)
            .map_err(|failure| failure.to_string())?;
        let mut threads = Vec::new();
        hear(&mut worker, "ready", &mut |kind, line| {
            if kind == "thread" {
                threads.push(line);
            }
        })
        .map_err(|error| format!("the waiting worker: {error}"))?;
        Ok(Idle { worker, threads })
    }

    /// One attack or question of the lists, by its name.
    pub fn attack_alone(
        &self,
        layers: &Layers,
        label: &str,
        name: &str,
    ) -> std::result::Result<Outcome, String> {
        self.attack_within(SESSION_MEMORY, layers, label, name)
    }

    /// The same by a worker that may have so many bytes committed, if the lock limits that.
    pub fn attack_within(
        &self,
        memory: usize,
        layers: &Layers,
        label: &str,
        name: &str,
    ) -> std::result::Result<Outcome, String> {
        let text = |failure: Failure| failure.to_string();
        let mut program = Program::new(&self.worker, layers, &self.container).map_err(text)?;
        program.memory = memory;
        let other = self.idle(&program, "--mode=idle")?;
        let mut worker = program
            .spawn("--mode=attacks --preload=yes")
            .map_err(text)?;
        hear(&mut worker, "ready", &mut |_, _| {})?;
        let settings = self.settings(&worker, &other, label, 0, Some(name))?;
        worker.channel.send(&settings).map_err(text)?;
        let mut outcome = None;
        let result = hear(&mut worker, "done", &mut |kind, line| {
            if kind == "attack" {
                outcome = Some(self.judge(&line, label));
            }
        });
        match (outcome, result) {
            (Some(outcome), _) => Ok(outcome),
            (None, Err(error)) => Ok(Outcome::Ended(error)),
            (None, Ok(())) => Err(format!("no attack is called \"{name}\"")),
        }
    }

    /// What the user's other programs may do with the first thread of a worker, with one from before its
    /// lock and with one from after it.
    pub fn threads(&self, layers: &Layers) -> std::result::Result<Vec<Line>, String> {
        let program = Program::new(&self.worker, layers, &self.container)
            .map_err(|failure| failure.to_string())?;
        let idle = self.idle(&program, "--mode=threads")?;
        let mut lines = vec![first_thread(&idle.worker, layers)];
        for thread in idle.threads {
            let name = format!("others get no more of a thread from {}", thread.name);
            lines.push(match thread.text.parse() {
                // What GENERIC_EXECUTE means for a thread, as the list for later threads says: to wait,
                // to ask who it is, to let it go on, and to read the list.
                Ok(tid) if thread.good => narrow(
                    &name,
                    rights::of_thread(tid),
                    layers.has(DEFAULT_ACL).then_some(0x12_1800),
                ),
                _ => Line { name, ..thread },
            });
        }
        Ok(lines)
    }

    /// What a worker holds that used the registry and loaded libraries before its lock.
    pub fn left_open(&self, layers: &Layers) -> std::result::Result<Vec<Handle>, String> {
        let text = |failure: Failure| failure.to_string();
        let program = Program::new(&self.worker, layers, &self.container).map_err(text)?;
        let idle = self.idle(&program, "--mode=idle --preload=yes")?;
        handles::of(&idle.worker.process).map_err(text)
    }

    /// The flags of the policy against extension points that a worker has with this lock.
    pub fn extension_points(&self, layers: &Layers) -> std::result::Result<u32, String> {
        let text = |failure: Failure| failure.to_string();
        let program = Program::new(&self.worker, layers, &self.container).map_err(text)?;
        let idle = self.idle(&program, "--mode=idle")?;
        policy_flags(
            raw(&idle.worker.process),
            ProcessExtensionPointDisablePolicy,
        )
        .map_err(text)
    }

    fn settings(
        &self,
        worker: &Worker,
        other: &Idle,
        label: &str,
        from: usize,
        only: Option<&str>,
    ) -> std::result::Result<String, String> {
        let text = |failure: Failure| failure.to_string();
        let on = &self.fixtures;
        // SAFETY: two numbers of our own.
        let (pid, tid) = unsafe { (GetCurrentProcessId(), GetCurrentThreadId()) };
        let folder = |path: Option<PathBuf>| path.map(|path| path.to_string_lossy().into_owned());
        let plain = section(false).map_err(text)?;
        let mut all: Vec<(&str, Option<String>)> = vec![
            ("from", Some(from.to_string())),
            ("only", only.map(str::to_owned)),
            ("limit", Some(self.limit.to_string())),
            ("label", Some(label.to_owned())),
            ("user-file", folder(Some(self.user_file()))),
            ("home", std::env::var("USERPROFILE").ok()),
            (
                "temp",
                folder(Some(std::env::temp_dir()))
                    .map(|path| path.trim_end_matches('\\').to_owned()),
            ),
            (
                "own-folder",
                folder(self.worker.parent().map(PathBuf::from)),
            ),
            (
                "unsigned",
                self.unsigned
                    .exists()
                    .then(|| self.unsigned.to_string_lossy().into_owned()),
            ),
            ("container-folder", self.container.folder().ok()),
            (
                "container-key",
                Some(format!(
                    r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Storage\{}",
                    self.container.name.to_lowercase()
                )),
            ),
            ("fat", on.fat.clone()),
            ("tcp4", Some(on.tcp4.to_string())),
            ("tcp6", on.tcp6.map(|port| port.to_string())),
            (
                "own-address",
                on.own_address.map(|(address, _)| address.to_string()),
            ),
            ("tcp-own", on.own_address.map(|(_, port)| port.to_string())),
            ("udp", Some(on.udp.to_string())),
            ("udp6", on.udp6.map(|port| port.to_string())),
            ("udp-own", on.udp_own.map(|port| port.to_string())),
            ("open-pipe", Some(on.open_pipe.clone())),
            ("zone", Some(on.zone.clone())),
            ("main-pid", Some(pid.to_string())),
            ("main-tid", Some(tid.to_string())),
            ("main-memory", Some((&raw const MEMORY).addr().to_string())),
            ("other-pid", Some(other.worker.pid.to_string())),
            ("other-tid", Some(other.worker.tid.to_string())),
            (
                "other-later-tid",
                other
                    .threads
                    .first()
                    .filter(|thread| thread.good)
                    .map(|thread| thread.text.clone()),
            ),
            ("clipboard", on.clipboard.then(|| "yes".to_owned())),
            (
                "memory-room",
                Some(memory_room().map_err(text)?.to_string()),
            ),
        ];
        let mut give = |name, handle: HANDLE, rights| -> std::result::Result<(), String> {
            all.push((
                name,
                Some(worker.give(handle, rights).map_err(text)?.to_string()),
            ));
            Ok(())
        };
        give("folder", raw(&on.folder_handle), None)?;
        give("plain-section", raw(&plain), Some(FILE_MAP_READ))?;
        all.push((
            "file",
            Some(self.give_file(worker).map_err(text)?.to_string()),
        ));
        let all = all
            .into_iter()
            .filter_map(|(name, value)| Some(format!("\t{name}={}", value?)));
        Ok(format!("settings{}", all.collect::<String>()))
    }

    fn judge(&self, line: &Line, label: &str) -> Outcome {
        let datagram = DATAGRAMS.iter().find(|(name, _)| *name == line.name);
        match line.code {
            // The worker's own sign that this computer does not have what the attack needs.
            Some(code) if code == u32::MAX - 1 => Outcome::NotTried(line.text.clone()),
            Some(code) => Outcome::Refused(Failure::new(line.text.clone(), code)),
            None => match datagram {
                None => Outcome::Worked(line.text.clone()),
                Some((_, mark)) => {
                    std::thread::sleep(Duration::from_millis(300));
                    if has(&self.fixtures.arrived, &format!("{label}{mark}")) {
                        Outcome::Worked("it arrived".to_owned())
                    } else {
                        Outcome::Refused(Failure::new(
                            "sent without an error, but it never arrived",
                            u32::MAX,
                        ))
                    }
                }
            },
        }
    }
}

/// A worker that waits, and the later threads it told of.
struct Idle {
    worker: Worker,
    threads: Vec<Line>,
}

/// How many bytes the system can still promise us. We are in no job that limits memory, unless whoever
/// started us set that up.
fn memory_room() -> Result<u64> {
    let mut found = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..MEMORYSTATUSEX::default()
    };
    // SAFETY: the structure this call fills, with its size.
    check(
        unsafe { GlobalMemoryStatusEx(&mut found) },
        "GlobalMemoryStatusEx",
    )?;
    Ok(found.ullAvailPageFile)
}

/// The worker listens: somebody has to come.
fn connect_to(port: &str) {
    let Ok(port) = port.parse::<u16>() else {
        return;
    };
    std::thread::spawn(move || {
        let to = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let connection = TcpStream::connect_timeout(&to, Duration::from_secs(4));
        std::thread::sleep(Duration::from_secs(1));
        drop(connection);
    });
}

/// What another program of the user gets, as we are one too: our open handles do not count here.
fn from_outside(worker: &Worker, layers: &Layers) -> Vec<Line> {
    vec![
        narrow(
            "others get no more of the process",
            rights::of_process(worker.pid),
            // What its list says, and READ_CONTROL for the owner.
            layers.has(PROCESS_ACL).then_some(0x12_1001),
        ),
        first_thread(worker, layers),
    ]
}

fn first_thread(worker: &Worker, layers: &Layers) -> Line {
    narrow(
        "others get no more of its first thread",
        rights::of_thread(worker.tid),
        layers.has(THREAD_ACL).then_some(0x12_0800),
    )
}

/// What was got, and whether it is within `allowed`. Without the list that would say so it is a mere
/// information.
fn narrow(name: &str, found: Found, allowed: Option<u32>) -> Line {
    let beyond = allowed.map_or(Vec::new(), |allowed| found.beyond(allowed));
    let text = if found.got.is_empty() {
        let code = found.refused.as_ref().map_or(0, |failure| failure.code);
        format!("nothing at all, code {code}")
    } else {
        found.names()
    };
    if allowed.is_none() {
        return Line::of(
            &format!("(information) {name}; without the list"),
            Ok((true, text)),
        );
    }
    let text = if beyond.is_empty() {
        text
    } else {
        format!("{text}; TOO MUCH: {}", beyond.join(" "))
    };
    Line::of(name, Ok((beyond.is_empty(), text)))
}

/// Name by name, the control beside the lock.
pub fn compare(control: &Attacks, locked: &Attacks) -> Vec<(String, Outcome, Outcome)> {
    let mut of_control: BTreeMap<&str, &Outcome> = control
        .outcomes
        .iter()
        .map(|(name, outcome)| (name.as_str(), outcome))
        .collect();
    locked
        .outcomes
        .iter()
        .map(|(name, outcome)| {
            let missing = Outcome::NotTried("the control did not get there".to_owned());
            let control = of_control.remove(name.as_str()).cloned().unwrap_or(missing);
            (name.clone(), control, outcome.clone())
        })
        .collect()
}
