//! Starting a process in everything that locks it in, and asking about it.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::SECURITY_CAPABILITIES;
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
    DETACHED_PROCESS, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetCurrentProcess, GetExitCodeProcess, GetProcessMitigationPolicy,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, PROCESS_MITIGATION_POLICY,
    ResumeThread, STARTUPINFOEXW, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::Win32::System::WindowsProgramming::{
    PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT, PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
};

use windows_sys::core::BOOL;

use super::security::{Descriptor, Sid};
use super::{Environment, Wide, check, own, size};

/// The mitigation policies that a process can be started with, always on: the first number of
/// `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` (winbase.h,
/// `PROCESS_CREATION_MITIGATION_POLICY_..._ALWAYS_ON`; `windows-sys` has only the oldest three).
pub(crate) mod creation {
    /// A damaged heap ends the process.
    pub(crate) const HEAP_TERMINATE: u64 = 1 << 12;
    /// Memory lies at random places.
    pub(crate) const BOTTOM_UP_ASLR: u64 = 1 << 16;
    /// Over the whole of 64 bits.
    pub(crate) const HIGH_ENTROPY_ASLR: u64 = 1 << 20;
    /// Using a handle that is not open ends the process.
    pub(crate) const STRICT_HANDLES: u64 = 1 << 24;
    /// No calls into the window part of the kernel.
    pub(crate) const NO_WIN32K: u64 = 1 << 28;
    /// No extension points: libraries that other programs put into every process.
    pub(crate) const NO_EXTENSION_POINTS: u64 = 1 << 32;
    /// No new executable memory, and no thread may be excepted.
    pub(crate) const NO_DYNAMIC_CODE: u64 = 1 << 36;
    /// Control flow guard, for the libraries that were built with it.
    pub(crate) const CONTROL_FLOW_GUARD: u64 = 1 << 40;
    /// Only libraries that Microsoft signed.
    pub(crate) const SIGNED_LIBRARIES: u64 = 1 << 44;
    /// No fonts that are not installed.
    pub(crate) const NO_FONTS: u64 = 1 << 48;
    /// No libraries from other computers.
    pub(crate) const NO_REMOTE_IMAGES: u64 = 1 << 52;
    /// No libraries that something untrusted wrote.
    pub(crate) const NO_LOW_IMAGES: u64 = 1 << 56;
    /// Libraries are looked for in System32 first.
    pub(crate) const SYSTEM32_FIRST: u64 = 1 << 60;
}

/// What a process is started with.
#[derive(Debug)]
pub(crate) struct Start<'a> {
    /// Its token; this process's own if `None`, which only tests leave out.
    pub(crate) token: Option<&'a OwnedHandle>,
    pub(crate) program: &'a Wide,
    /// The command line, the program's name first.
    pub(crate) line: Wide,
    pub(crate) folder: &'a Wide,
    pub(crate) environment: &'a Environment,
    /// The container, without capabilities and "less privileged".
    pub(crate) container: Option<&'a Sid>,
    /// The one handle it inherits. It must be inheritable.
    pub(crate) inherits: Option<&'a OwnedHandle>,
    /// The job it is in from its first instruction.
    pub(crate) job: &'a OwnedHandle,
    /// It may start no process, whatever its job allows.
    pub(crate) no_children: bool,
    /// Bits of [`creation`].
    pub(crate) mitigations: u64,
    /// Who may open the process.
    pub(crate) process_access: &'a Descriptor,
    /// Who may open its first thread.
    pub(crate) thread_access: &'a Descriptor,
}

/// A process that was started and has not run yet.
#[derive(Debug)]
pub(crate) struct Started {
    /// With every right.
    pub(crate) process: OwnedHandle,
    /// Its first thread, with every right.
    pub(crate) thread: OwnedHandle,
    pub(crate) id: u32,
}

/// Starts a process, suspended, without a console and without standard input, output and error.
pub(crate) fn start(what: Start<'_>) -> io::Result<Started> {
    let Start {
        token,
        program,
        mut line,
        folder,
        environment,
        container,
        inherits,
        job,
        no_children,
        mitigations,
        process_access,
        thread_access,
    } = what;

    // The list below only points to these, so they live in this frame, declared before it.
    let capabilities = container.map(|sid| SECURITY_CAPABILITIES {
        AppContainerSid: sid.as_ptr(),
        ..SECURITY_CAPABILITIES::default()
    });
    let less_privileged = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
    let handles: Vec<HANDLE> = inherits.iter().map(|one| one.as_raw_handle()).collect();
    let jobs: [HANDLE; 1] = [job.as_raw_handle()];
    let children = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    let mitigations = [mitigations, 0];

    let mut values: Vec<Value> = vec![Value::new(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)];
    if let Some(capabilities) = &capabilities {
        values.push(Value::new(
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            capabilities,
        ));
        values.push(Value::new(
            PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
            &less_privileged,
        ));
    }
    if !handles.is_empty() {
        values.push(Value::new(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles.as_slice(),
        ));
    }
    if no_children {
        values.push(Value::new(
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
            &children,
        ));
    }
    if mitigations[0] != 0 {
        values.push(Value::new(
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            &mitigations,
        ));
    }
    let list = AttributeList::new(&values)?;

    // No standard handles: a process without a console gets none of its parent's.
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size(&startup);
    startup.lpAttributeList = list.pointer();
    let (process_access, thread_access) = (process_access.attributes(), thread_access.attributes());
    let flags = CREATE_SUSPENDED
        | EXTENDED_STARTUPINFO_PRESENT
        | CREATE_UNICODE_ENVIRONMENT
        | DETACHED_PROCESS;
    let inherit: BOOL = (!handles.is_empty()).into();
    let environment: *const c_void = environment.as_ptr().cast();
    let mut made = PROCESS_INFORMATION::default();
    let ok = match token {
        // SAFETY: texts and an environment with their end marks, structures and a list whose values
        // all live until the call returns, and a command line of our own, which may be written to.
        Some(token) => unsafe {
            CreateProcessAsUserW(
                token.as_raw_handle(),
                program.as_ptr(),
                line.as_mut_ptr(),
                &process_access,
                &thread_access,
                inherit,
                flags,
                environment,
                folder.as_ptr(),
                (&raw const startup).cast(),
                &mut made,
            )
        },
        // SAFETY: as above.
        None => unsafe {
            CreateProcessW(
                program.as_ptr(),
                line.as_mut_ptr(),
                &process_access,
                &thread_access,
                inherit,
                flags,
                environment,
                folder.as_ptr(),
                (&raw const startup).cast(),
                &mut made,
            )
        },
    };
    check(ok)?;
    // SAFETY: the call made both handles for us.
    let (process, thread) = unsafe { (own(made.hProcess), own(made.hThread)) };
    Ok(Started {
        process: process?,
        thread: thread?,
        id: made.dwProcessId,
    })
}

/// One entry of an attribute list: what it is, and where its value is.
struct Value {
    attribute: u32,
    value: *const c_void,
    length: usize,
}

impl Value {
    fn new<T: ?Sized>(attribute: u32, value: &T) -> Self {
        Self {
            attribute,
            value: (&raw const *value).cast(),
            length: size_of_val(value),
        }
    }
}

/// `PROC_THREAD_ATTRIBUTE_LIST` in memory of our own.
struct AttributeList(Vec<u64>);

impl AttributeList {
    /// The values must outlive the list.
    fn new(values: &[Value]) -> io::Result<Self> {
        let count = u32::try_from(values.len()).map_err(io::Error::other)?;
        let mut length = 0;
        // SAFETY: asks for the length alone; that it "fails" is how it answers.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut length) };
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut room = vec![0_u64; length.div_ceil(8)];
        // SAFETY: the room has at least `length` bytes.
        check(unsafe {
            InitializeProcThreadAttributeList(room.as_mut_ptr().cast(), count, 0, &mut length)
        })?;
        let list = Self(room);
        for value in values {
            // SAFETY: an initialised list with room for them all, and a value with its length.
            check(unsafe {
                UpdateProcThreadAttribute(
                    list.pointer(),
                    0,
                    value.attribute as usize,
                    value.value,
                    value.length,
                    null_mut(),
                    null(),
                )
            })?;
        }
        Ok(list)
    }

    fn pointer(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_ptr().cast_mut().cast()
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: only an initialised list becomes this type.
        unsafe { DeleteProcThreadAttributeList(self.pointer()) };
    }
}

/// Lets a suspended thread run.
pub(crate) fn resume(thread: &OwnedHandle) -> io::Result<()> {
    // SAFETY: an open thread.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether a process has ended, without waiting.
pub(crate) fn has_ended(process: &OwnedHandle) -> io::Result<bool> {
    // SAFETY: an open process.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The exit code of a process that has ended.
pub(crate) fn exit_code(process: &OwnedHandle) -> io::Result<u32> {
    let mut code = 0;
    // SAFETY: an open process and a place for the answer.
    check(unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) })?;
    Ok(code)
}

/// The flags of one of a process's mitigation policies, of this process's if `None`. Only for
/// policies whose structure is one number of flags.
pub(crate) fn mitigation_policy(
    process: Option<&OwnedHandle>,
    policy: PROCESS_MITIGATION_POLICY,
) -> io::Result<u32> {
    let process = match process {
        Some(process) => process.as_raw_handle(),
        // SAFETY: a number that stands for this process.
        None => unsafe { GetCurrentProcess() },
    };
    let mut flags = 0_u32;
    // SAFETY: an open process, and a place whose size the call is told; it refuses a wrong one.
    check(unsafe {
        GetProcessMitigationPolicy(
            process,
            policy,
            (&raw mut flags).cast(),
            size_of_val(&flags),
        )
    })?;
    Ok(flags)
}
