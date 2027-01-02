//! Starting a worker in its lock (PORT.md 3.2, "Made for each worker"), and asking the system from outside
//! whether the lock is there ("What the main process checks").

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::OwnedHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_NO_TOKEN, HANDLE,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, SECURITY_CAPABILITIES, SecurityImpersonation, TOKEN_DUPLICATE,
    TOKEN_IMPERSONATE, TOKEN_QUERY, TokenAppContainerSid, TokenCapabilities, TokenImpersonation,
    TokenImpersonationLevel, TokenIsAppContainer, TokenRestrictedSids,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, VOLUME_NAME_DOS, VOLUME_NAME_NT};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
    CreateProcessW, DETACHED_PROCESS, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetCurrentProcess, GetExitCodeProcess, GetProcessMitigationPolicy,
    InitializeProcThreadAttributeList, OpenProcessToken, OpenThreadToken,
    PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, PROCESS_MITIGATION_POLICY,
    ProcessChildProcessPolicy, ResumeThread, STARTUPINFOEXW, SetThreadToken, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::Win32::System::WindowsProgramming::{
    PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT, PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
};

use crate::container::Container;
use crate::layers::{
    CONTAINER, DEFAULT_ACL, HANDLE_LIST, JOB, JOB_MEMORY, LPAC, Layers, NO_CHILDREN, PROCESS_ACL,
    SMALL_ENVIRONMENT, START_RESTRICTED, START_TOKEN, Shown, THREAD_ACL, TOKEN, UI_LIMITS,
};
use crate::lock::{Line, job_limits};
use crate::pipe::{Direction, Pipe, pair};
use crate::token;
use crate::win::{
    Descriptor, Failure, Result, Sid, check, describe, image, own, place, raw, system_root, wide,
};

/// All eight of `JobObjectBasicUIRestrictions`.
pub const ALL_UI_LIMITS: u32 = JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_EXITWINDOWS
    | JOB_OBJECT_UILIMIT_GLOBALATOMS
    | JOB_OBJECT_UILIMIT_HANDLES
    | JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;

pub const JOB_LIMITS: u32 = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

/// How many bytes a session may have committed, and a helper (`crates/sandbox/src/memory.rs`).
pub const SESSION_MEMORY: usize = 4096 << 20;
pub const HELPER_MEMORY: usize = 1024 << 20;

/// The attack on that limit, and two questions about memory that it may not reach.
pub const MEMORY: &str = "take more memory than a session may";
pub const SECTIONS: &str = "take more in sections of its own";
pub const MAPPED_SECTIONS: &str = "take more in sections of its own, and map them";

/// A job without a name.
pub fn job(limits: u32, ui_limits: u32) -> Result<OwnedHandle> {
    job_with(limits, None, ui_limits)
}

/// The same, and its process may have so many bytes committed.
fn job_with(mut limits: u32, memory: Option<usize>, ui_limits: u32) -> Result<OwnedHandle> {
    if memory.is_some() {
        limits |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    }
    // SAFETY: no attributes, so the handle cannot be inherited, and no name.
    let job = own(
        unsafe { CreateJobObjectW(null(), null()) },
        "CreateJobObjectW",
    )?;
    if limits != 0 {
        // SAFETY: all zero is a valid structure.
        let mut wanted: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        wanted.BasicLimitInformation.LimitFlags = limits;
        if limits & JOB_OBJECT_LIMIT_ACTIVE_PROCESS != 0 {
            wanted.BasicLimitInformation.ActiveProcessLimit = 1;
        }
        wanted.ProcessMemoryLimit = memory.unwrap_or(0);
        // SAFETY: the structure that belongs to this class, with its size.
        let ok = unsafe {
            SetInformationJobObject(
                raw(&job),
                JobObjectExtendedLimitInformation,
                (&raw const wanted).cast(),
                size_of_val(&wanted) as u32,
            )
        };
        check(ok, "SetInformationJobObject(extended limits)")?;
    }
    if ui_limits != 0 {
        let wanted = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: ui_limits,
        };
        // SAFETY: as above.
        let ok = unsafe {
            SetInformationJobObject(
                raw(&job),
                JobObjectBasicUIRestrictions,
                (&raw const wanted).cast(),
                size_of_val(&wanted) as u32,
            )
        };
        check(ok, "SetInformationJobObject(UI limits)")?;
    }
    Ok(job)
}

/// Whether this process is in a job.
pub fn in_a_job() -> Result<bool> {
    let mut inside = 0;
    // SAFETY: this process, no certain job, and a place for the answer.
    let ok = unsafe { IsProcessInJob(GetCurrentProcess(), null_mut(), &mut inside) };
    check(ok, "IsProcessInJob")?;
    Ok(inside != 0)
}

struct Started {
    process: OwnedHandle,
    thread: OwnedHandle,
    pid: u32,
    tid: u32,
}

/// What a process is started with besides its token.
#[derive(Default)]
struct With<'a> {
    container: Option<&'a Sid>,
    lpac: bool,
    handles: &'a [HANDLE],
    job: Option<HANDLE>,
    no_children: bool,
    mitigations: [u64; 2],
    small_environment: bool,
    process_acl: Option<&'a Descriptor>,
    thread_acl: Option<&'a Descriptor>,
    inherit: bool,
    breakaway: bool,
}

/// A worker's program and everything that is made once for it.
pub struct Program {
    /// Without links, with its drive letter: what a process is started with.
    path: PathBuf,
    /// The program itself, open for as long as it is used.
    file: OwnedHandle,
    pub layers: Layers,
    container: Option<Sid>,
    user: Sid,
    process_token: Option<OwnedHandle>,
    start_token: Option<OwnedHandle>,
    /// Ask to leave the job the main process is in itself (`CREATE_BREAKAWAY_FROM_JOB`). Not in the design.
    pub breakaway: bool,
    /// Limits for windows also when the main process is in a job itself. Not in the design: it leaves
    /// them out there, as jobs are inside one another only if neither has such limits.
    pub always_ui_limits: bool,
    /// What a worker may have committed, if the lock has that limit: a session's unless it is changed.
    pub memory: usize,
}

/// What `start_and` does before the worker's first instruction.
pub type BeforeItRuns<'a> = &'a mut dyn FnMut(&OwnedHandle) -> Result<()>;

pub struct Worker {
    pub process: OwnedHandle,
    pub thread: OwnedHandle,
    pub pid: u32,
    pub tid: u32,
    pub channel: Pipe,
    job: Option<OwnedHandle>,
    /// The limit its job was given.
    memory: Option<usize>,
}

impl Program {
    pub fn new(path: &Path, layers: &Layers, container: &Container) -> Result<Self> {
        Self::open_and(path, layers, container, &mut || Ok(()))
    }

    /// The same, with something in between when the program is open and nothing was started yet.
    pub fn open_and(
        path: &Path,
        layers: &Layers,
        container: &Container,
        between: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Self> {
        let ours = token::ours()?;
        let file = OwnedHandle::from(
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(path)
                .map_err(|error| Failure::of("opening the worker's program", &error))?,
        );
        let real = place(&file, VOLUME_NAME_DOS)?;
        // `C:\...`, which every part of Windows understands.
        let real = real.strip_prefix(r"\\?\").unwrap_or(&real);
        let mut program = Self {
            path: PathBuf::from(real),
            file,
            layers: layers.clone(),
            container: layers.has(CONTAINER).then(|| container.sid.clone()),
            user: token::user(raw(&ours))?,
            process_token: None,
            start_token: None,
            breakaway: false,
            always_ui_limits: false,
            memory: SESSION_MEMORY,
        };
        between()?;
        if layers.has(TOKEN) {
            let locked = token::locked(&ours)?;
            if layers.has(DEFAULT_ACL) {
                token::narrow_default(&locked, &program.user)?;
            }
            program.process_token = Some(locked);
        }
        if layers.has(START_TOKEN) {
            program.start_token = Some(program.make_start_token(&ours)?);
        }
        Ok(program)
    }

    pub fn user(&self) -> &Sid {
        &self.user
    }

    /// Whether this process runs the file we hold. A drive letter can be another one's in our logon, so the
    /// path it was started with says nothing; both names here are the kernel's own.
    fn runs_our_file(&self, process: &OwnedHandle) -> Result<()> {
        let (started, held) = (image(process)?, place(&self.file, VOLUME_NAME_NT)?);
        if started == held {
            Ok(())
        } else {
            Err(Failure::new(
                format!("ANOTHER PROGRAM was started: {started}, not {held}"),
                u32::MAX,
            ))
        }
    }

    /// SYNCHRONIZE, PROCESS_QUERY_LIMITED_INFORMATION and PROCESS_TERMINATE for the user; READ_CONTROL for
    /// the owner, who would otherwise have WRITE_DAC too.
    fn process_acl(&self) -> Result<Option<Descriptor>> {
        self.acl(PROCESS_ACL, "0x101001")
    }

    /// SYNCHRONIZE and THREAD_QUERY_LIMITED_INFORMATION.
    fn thread_acl(&self) -> Result<Option<Descriptor>> {
        self.acl(THREAD_ACL, "0x100800")
    }

    fn acl(&self, part: &str, rights: &str) -> Result<Option<Descriptor>> {
        if !self.layers.has(part) {
            return Ok(None);
        }
        Descriptor::parse(&format!(
            "D:P(A;;{rights};;;{})(A;;RC;;;OW)",
            self.user.text()?
        ))
        .map(Some)
    }

    /// The documented way: the program is made once, suspended, with an ordinary restricted token in the
    /// container; its token is copied; it ends without having run.
    fn make_start_token(&self, ours: &OwnedHandle) -> Result<OwnedHandle> {
        let ordinary = token::ordinary(ours, self.layers.has(START_RESTRICTED))?;
        if self.layers.has(DEFAULT_ACL) {
            token::narrow_default(&ordinary, &self.user)?;
        }
        let (process_acl, thread_acl) = (self.process_acl()?, self.thread_acl()?);
        // So that it does not stay behind, suspended, if we die in between.
        let holder = job(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0)?;
        let with = With {
            container: self.container.as_ref(),
            lpac: self.layers.has(LPAC),
            job: Some(raw(&holder)),
            no_children: self.layers.has(NO_CHILDREN),
            small_environment: self.layers.has(SMALL_ENVIRONMENT),
            process_acl: process_acl.as_ref(),
            thread_acl: thread_acl.as_ref(),
            breakaway: self.breakaway,
            ..With::default()
        };
        let donor = self
            .create(Some(raw(&ordinary)), "", &with)
            .map_err(|failure| {
                Failure::new(
                    format!("start token, process that gives it: {}", failure.step),
                    failure.code,
                )
            })?;
        let result = (|| {
            // A token taken from another program's process would be that program's choice.
            self.runs_our_file(&donor.process)?;
            let (mut primary, mut copy) = (null_mut(), null_mut());
            // SAFETY: a process handle with all rights and a place for the handle.
            let ok = unsafe {
                OpenProcessToken(
                    raw(&donor.process),
                    TOKEN_QUERY | TOKEN_DUPLICATE,
                    &mut primary,
                )
            };
            check(ok, "start token: OpenProcessToken")?;
            let primary = own(primary, "start token: OpenProcessToken")?;
            // SAFETY: a token handle with the right to be copied and a place for the handle.
            let ok = unsafe {
                DuplicateTokenEx(
                    raw(&primary),
                    TOKEN_QUERY | TOKEN_IMPERSONATE,
                    null(),
                    SecurityImpersonation,
                    TokenImpersonation,
                    &mut copy,
                )
            };
            check(ok, "start token: DuplicateTokenEx")?;
            own(copy, "start token: DuplicateTokenEx")
        })();
        // SAFETY: our own process, which never ran.
        unsafe { TerminateProcess(raw(&donor.process), 0) };
        result
    }

    /// Suspended, always.
    fn create(&self, token: Option<HANDLE>, arguments: &str, with: &With<'_>) -> Result<Started> {
        let root = system_root();
        let program = wide(&self.path.to_string_lossy());
        let mut line = wide(format!("\"{}\" {arguments}", self.path.display()).trim_end());
        let folder = wide(&format!(r"{root}\System32"));
        let environment = wide(&format!("LOCALAPPDATA={root}\\Temp\0SystemRoot={root}\0"));

        // Every value must stay where it is until the list is gone, so they all live in this frame.
        let capabilities = with.container.map(|sid| SECURITY_CAPABILITIES {
            AppContainerSid: sid.as_ptr(),
            Capabilities: null_mut(),
            CapabilityCount: 0,
            Reserved: 0,
        });
        let opt_out = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
        let restricted = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
        let jobs = [with.job.unwrap_or(null_mut())];
        let mut values: Vec<(u32, *const c_void, usize, &str)> = Vec::new();
        if let Some(capabilities) = &capabilities {
            values.push((
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                (&raw const *capabilities).cast(),
                size_of_val(capabilities),
                "SECURITY_CAPABILITIES",
            ));
            if with.lpac {
                values.push((
                    PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
                    (&raw const opt_out).cast(),
                    size_of_val(&opt_out),
                    "ALL_APPLICATION_PACKAGES_POLICY",
                ));
            }
        }
        if !with.handles.is_empty() {
            values.push((
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                with.handles.as_ptr().cast(),
                size_of_val(with.handles),
                "HANDLE_LIST",
            ));
        }
        if with.job.is_some() {
            values.push((
                PROC_THREAD_ATTRIBUTE_JOB_LIST,
                jobs.as_ptr().cast(),
                size_of_val(&jobs),
                "JOB_LIST",
            ));
        }
        if with.no_children {
            values.push((
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                (&raw const restricted).cast(),
                size_of_val(&restricted),
                "CHILD_PROCESS_POLICY",
            ));
        }
        if with.mitigations != [0, 0] {
            // One number where the second says nothing: a Windows before 1703 takes no second one.
            let numbers = if with.mitigations[1] == 0 { 1 } else { 2 };
            values.push((
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                with.mitigations.as_ptr().cast(),
                numbers * size_of::<u64>(),
                "MITIGATION_POLICY",
            ));
        }

        // SAFETY: all zero is a valid structure.
        let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        let list = AttributeList::new(&values)?;
        startup.lpAttributeList = list.pointer();

        let of_process = with.process_acl.map(|list| list.attributes(false));
        let of_thread = with.thread_acl.map(|list| list.attributes(false));
        let [of_process, of_thread] = [&of_process, &of_thread].map(|attributes| {
            attributes
                .as_ref()
                .map_or(null(), |attributes| &raw const *attributes)
        });
        let mut flags = CREATE_SUSPENDED
            | EXTENDED_STARTUPINFO_PRESENT
            | CREATE_UNICODE_ENVIRONMENT
            | DETACHED_PROCESS;
        if with.breakaway {
            flags |= CREATE_BREAKAWAY_FROM_JOB;
        }
        let environment: *const c_void = if with.small_environment {
            environment.as_ptr().cast()
        } else {
            null()
        };
        // SAFETY: all zero is a valid structure.
        let mut made: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: strings with their end marks, the environment with its two, and structures that live
        // until the call returns; the command line may be written to.
        let (ok, step) = unsafe {
            match token {
                Some(token) => (
                    CreateProcessAsUserW(
                        token,
                        program.as_ptr(),
                        line.as_mut_ptr(),
                        of_process,
                        of_thread,
                        with.inherit.into(),
                        flags,
                        environment,
                        folder.as_ptr(),
                        (&raw const startup).cast(),
                        &mut made,
                    ),
                    "CreateProcessAsUserW",
                ),
                None => (
                    CreateProcessW(
                        program.as_ptr(),
                        line.as_mut_ptr(),
                        of_process,
                        of_thread,
                        with.inherit.into(),
                        flags,
                        environment,
                        folder.as_ptr(),
                        (&raw const startup).cast(),
                        &mut made,
                    ),
                    "CreateProcessW",
                ),
            }
        };
        check(ok, step)?;
        Ok(Started {
            process: own(made.hProcess, step)?,
            thread: own(made.hThread, step)?,
            pid: made.dwProcessId,
            tid: made.dwThreadId,
        })
    }

    /// Steps 1 to 5. `arguments` come after `--channel` and `--layers`.
    pub fn spawn(&self, arguments: &str) -> Result<Worker> {
        self.start_and(arguments, &mut |_| Ok(()))
    }

    /// The same, with something in between when everything about the worker was checked and it has not run.
    pub fn start_and(&self, arguments: &str, before: BeforeItRuns<'_>) -> Result<Worker> {
        let mut layers = self.layers.clone();
        if !self.always_ui_limits && in_a_job()? {
            layers = layers.less(UI_LIMITS);
        }
        let has = |name| layers.has(name);
        let (ours, theirs) = pair(Direction::Both, &self.user, true)?;
        let channel = Pipe::new(ours)?;
        let memory = has(JOB_MEMORY).then_some(self.memory);
        let job = if has(JOB) {
            Some(job_with(
                JOB_LIMITS,
                memory,
                if has(UI_LIMITS) { ALL_UI_LIMITS } else { 0 },
            )?)
        } else {
            None
        };
        let (process_acl, thread_acl) = (self.process_acl()?, self.thread_acl()?);
        let handles = [raw(&theirs)];
        let with = With {
            container: self.container.as_ref(),
            lpac: has(LPAC),
            handles: if has(HANDLE_LIST) { &handles } else { &[] },
            job: job.as_ref().map(raw),
            no_children: has(NO_CHILDREN),
            mitigations: layers.mitigation_bits(),
            small_environment: has(SMALL_ENVIRONMENT),
            process_acl: process_acl.as_ref(),
            thread_acl: thread_acl.as_ref(),
            inherit: true,
            breakaway: self.breakaway,
        };
        let line = format!(
            "--channel={} --layers={} {arguments}",
            raw(&theirs).addr(),
            layers.text()
        );
        let started = self.create(self.process_token.as_ref().map(raw), &line, &with)?;
        // From here on dropping it ends the process.
        let worker = Worker {
            process: started.process,
            thread: started.thread,
            pid: started.pid,
            tid: started.tid,
            channel,
            job,
            memory,
        };
        drop(theirs);
        self.runs_our_file(&worker.process)?;
        if let Some(start) = &self.start_token {
            let thread = raw(&worker.thread);
            // SAFETY: the handle of a thread that is suspended, and a token to act with.
            check(
                unsafe { SetThreadToken(&thread, raw(start)) },
                "SetThreadToken",
            )?;
            // The system may take a token it does not trust the process with and quietly lower it to
            // "identification", with which nothing can be opened. Then the worker would only die later.
            let level = token::number(raw(&worker.thread_token()?), TokenImpersonationLevel)?;
            if level != SecurityImpersonation.cast_unsigned() {
                return Err(Failure::new(
                    format!("the start token was lowered to level {level}"),
                    u32::MAX,
                ));
            }
        }
        before(&worker.process)?;
        // SAFETY: our own thread handle.
        if unsafe { ResumeThread(raw(&worker.thread)) } == u32::MAX {
            return Err(Failure::last("ResumeThread"));
        }
        Ok(worker)
    }
}

/// `PROC_THREAD_ATTRIBUTE_LIST` and its memory.
struct AttributeList(Vec<u64>);

impl AttributeList {
    fn new(values: &[(u32, *const c_void, usize, &str)]) -> Result<Self> {
        // Room for one even when there is none: whether a list may have no room at all is not documented.
        let (count, mut size) = (values.len().max(1) as u32, 0);
        // SAFETY: asks for the size alone; that it "fails" is how it answers.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
        let mut room = vec![0_u64; size.div_ceil(8).max(1)];
        // SAFETY: the room is at least `size` bytes.
        let ok = unsafe {
            InitializeProcThreadAttributeList(room.as_mut_ptr().cast(), count, 0, &mut size)
        };
        check(ok, "InitializeProcThreadAttributeList")?;
        let list = Self(room);
        for (attribute, value, size, name) in values {
            // SAFETY: an initialized list with room for them all; the values outlive it (see `create`).
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    list.pointer(),
                    0,
                    *attribute as usize,
                    *value,
                    *size,
                    null_mut(),
                    null(),
                )
            };
            check(ok, &format!("UpdateProcThreadAttribute({name})"))?;
        }
        Ok(list)
    }

    fn pointer(&self) -> *mut c_void {
        self.0.as_ptr().cast_mut().cast()
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: it was initialized.
        unsafe { DeleteProcThreadAttributeList(self.pointer()) };
    }
}

impl Worker {
    fn thread_token(&self) -> Result<OwnedHandle> {
        let mut token = null_mut();
        // SAFETY: our own thread handle and a place for the handle.
        check(
            unsafe { OpenThreadToken(raw(&self.thread), TOKEN_QUERY, 1, &mut token) },
            "OpenThreadToken",
        )?;
        own(token, "OpenThreadToken")
    }

    /// Copies a handle into the worker: with the same rights, or with exactly these. The value is the
    /// handle's in the worker.
    pub fn give(&self, handle: HANDLE, rights: Option<u32>) -> Result<usize> {
        let mut copy = null_mut();
        // SAFETY: both processes are ours with all rights; a place for the handle.
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                handle,
                raw(&self.process),
                &mut copy,
                rights.unwrap_or(0),
                0,
                if rights.is_none() {
                    DUPLICATE_SAME_ACCESS
                } else {
                    0
                },
            )
        };
        check(ok, "DuplicateHandle into the worker")?;
        Ok(copy.addr())
    }

    /// The exit code, or none if it still runs when the time is over.
    pub fn wait(&self, limit: Duration) -> Option<u32> {
        let limit = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: our own process handle and a place for the number.
        unsafe {
            if WaitForSingleObject(raw(&self.process), limit) != 0 {
                return None;
            }
            let mut code = 0;
            (GetExitCodeProcess(raw(&self.process), &mut code) != 0).then_some(code)
        }
    }

    /// Asks the system itself. Each line is one thing that the lock promises.
    pub fn inspect(&self, layers: &Layers, container: &Container) -> Vec<Line> {
        let mut lines = Vec::new();
        let mut say =
            |name: &str, result: Result<(bool, String)>| lines.push(Line::of(name, result));
        let mut token = null_mut();
        // SAFETY: our own process handle and a place for the handle.
        let opened = unsafe { OpenProcessToken(raw(&self.process), TOKEN_QUERY, &mut token) };
        match check(opened, "OpenProcessToken").and_then(|()| own(token, "OpenProcessToken")) {
            Err(failure) => say("token of the worker", Err(failure)),
            Ok(token) => {
                let token = raw(&token);
                if layers.has(CONTAINER) {
                    say(
                        "in a container",
                        token::number(token, TokenIsAppContainer)
                            .map(|is| (is == 1, is.to_string())),
                    );
                    say(
                        "in our container",
                        container_sid(token).and_then(|sid| {
                            let text = sid.as_ref().map_or(Ok("none".to_owned()), Sid::text)?;
                            Ok((sid.as_ref() == Some(&container.sid), text))
                        }),
                    );
                    say(
                        "no capabilities",
                        token::groups(token, TokenCapabilities)
                            .map(|all| (all.is_empty(), format!("{} of them", all.len()))),
                    );
                }
                if layers.has(TOKEN) {
                    say("restricted to the null SID", restricted_to(token));
                }
            }
        }
        if let Some(job) = &self.job {
            let mut inside = 0;
            // SAFETY: two handles of ours and a place for the answer.
            let ok = unsafe { IsProcessInJob(raw(&self.process), raw(job), &mut inside) };
            say(
                "in our job",
                check(ok, "IsProcessInJob").map(|()| (inside != 0, String::new())),
            );
            say(
                "our job's limits",
                job_limits(raw(job), self.memory.as_slice()),
            );
        }
        for (name, result) in policies(raw(&self.process), layers) {
            say(name, result);
        }
        if layers.has(START_TOKEN) {
            say(
                "the first thread has no token of its own any more",
                match self.thread_token() {
                    Ok(_) => Ok((false, "it still has one".to_owned())),
                    Err(failure) => Ok((failure.code == ERROR_NO_TOKEN, describe(failure.code))),
                },
            );
        }
        lines
    }
}

/// The container's SID of a token, if it has one.
pub fn container_sid(token: HANDLE) -> Result<Option<Sid>> {
    let room = token::information(token, TokenAppContainerSid)?;
    // SAFETY: the system filled the room with `TOKEN_APPCONTAINER_INFORMATION`: one pointer to a SID that
    // lies in the same room, or none.
    unsafe {
        let sid = (*room
            .as_ptr()
            .cast::<windows_sys::Win32::Security::TOKEN_APPCONTAINER_INFORMATION>())
        .TokenAppContainer;
        if sid.is_null() {
            Ok(None)
        } else {
            Sid::copy(sid).map(Some)
        }
    }
}

pub fn restricted_to(token: HANDLE) -> Result<(bool, String)> {
    let sids = token::groups(token, TokenRestrictedSids)?;
    let mut texts = Vec::new();
    for (sid, _) in &sids {
        texts.push(sid.text()?);
    }
    Ok((texts == ["S-1-0-0"], texts.join(" ")))
}

/// The flags of one policy. The structures of the classes that are asked for are one `u32` of flags.
pub fn policy_flags(process: HANDLE, class: PROCESS_MITIGATION_POLICY) -> Result<u32> {
    let mut flags = 0_u32;
    // SAFETY: a process, and a place whose size the call is told.
    let ok = unsafe { GetProcessMitigationPolicy(process, class, (&raw mut flags).cast(), 4) };
    check(ok, &format!("GetProcessMitigationPolicy({class})")).map(|()| flags)
}

/// What `GetProcessMitigationPolicy` shows of the parts that are on.
pub fn policies(process: HANDLE, layers: &Layers) -> Vec<(&'static str, Result<(bool, String)>)> {
    let mut seen: BTreeMap<PROCESS_MITIGATION_POLICY, Result<u32>> = BTreeMap::new();
    let mut ask = |shown: Shown| {
        let flags = seen
            .entry(shown.class)
            .or_insert_with(|| policy_flags(process, shown.class));
        flags.clone().map(|flags| {
            (
                flags & shown.looked_at == shown.wanted,
                format!("flags {flags:#x}"),
            )
        })
    };
    let mut all: Vec<_> = layers
        .mitigations()
        .filter(|one| one.is_here())
        .filter_map(|one| one.shown.map(|shown| (one.name, ask(shown))))
        .collect();
    if layers.has(NO_CHILDREN) {
        // `AllowSecureProcessCreation` would be a way around it; the flag between only writes down.
        let shown = Shown {
            class: ProcessChildProcessPolicy,
            looked_at: 0b101,
            wanted: 0b001,
        };
        all.push((NO_CHILDREN, ask(shown)));
    }
    all
}

impl Drop for Worker {
    fn drop(&mut self) {
        // SAFETY: our own handles; ending what has ended already does no harm.
        unsafe {
            if let Some(job) = &self.job {
                TerminateJobObject(raw(job), 1);
            }
            TerminateProcess(raw(&self.process), 1);
            WaitForSingleObject(raw(&self.process), 5_000);
        }
    }
}
