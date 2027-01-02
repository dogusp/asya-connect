# Asya Connect on Windows and macOS

The design of the port (ROADMAP P1 and P2): how everything that Linux does in its own way is done on
Windows 10 and 11 and on macOS 14.4 and later. Written 2027-01-02. **Nothing in here is built.** What was
looked up names its source in square brackets (list at the end). What could not be confirmed is marked
**[measure: X]**, and section 11 describes the small program X that answers it. The
programs are written now and run in the build round, before the product's own build there (the owner,
2027-01-02: nothing is compiled until all code is written). Until then the parts are written after this design,
each assumption behind its interface, so that a measurement that says otherwise changes one file.

The rules this follows: one interface per thing a system does in its own way, one file per system behind
it, no `cfg` in logic; every session confined, and no session where it cannot be; no code shared with other
projects.

## 1. The decisions

| # | Question | Decision |
| --- | --- | --- |
| D1 | Server connection on Windows | The worker never gets the socket. The main process copies its bytes, unread, between the socket and two pipes. A socket handed over would keep the main process's right to the network (3.1) |
| D2 | Server connection on macOS | The socket itself is handed over, as on Linux |
| D3 | Lock on Windows | AppContainer without capabilities, "less privileged", with a restricted token that is allowed nothing, in a job, with mitigation policies; set from outside, finished by the worker |
| D4 | Lock on macOS | The measured Seatbelt profile, taken by the worker itself, checked from outside |
| D5 | Who makes shared memory | **The main process, on all three systems.** The worker asks for it. So no handle ever travels from a worker to the main process, on any system |
| D6 | Messages | Linux keeps `SOCK_SEQPACKET`. Windows (byte pipe) and macOS (stream socket pair) share one framing |
| D7 | A folder for a session | Linux and macOS: the lock has an exception for it. Windows: the main process opens each file and hands over its handle |
| D8 | Listening (tunnels, OIDC) | The main process accepts, on all three systems, and hands over each connection |
| D9 | Resolver helper | Linux only. Elsewhere a service of the system reads the DNS replies |
| D10 | Portal helper | Linux only. Windows gets a helper for file dialogs instead, macOS needs none |
| D11 | Reduced isolation | Exists on Linux only. Windows and macOS lock completely or start nothing |
| D12 | Pageant | Yes, through its named pipe; not through the older window messages |
| D13 | Files | A new crate `crates/fs` for private files, atomic replacement and locks, which vault, state, hostkeys and sources each do for themselves today |

D1, D5 and D8 change what ARCHITECTURE says for Linux or for all systems; section 12 lists that.

## 2. The worker's life, the same everywhere

```
main process                                        worker
------------                                        ------
WorkerProgram::open            (pinned once)
Channel::pair
WorkerCommand::spawn  ───────────────────────────►  hygiene, nothing read yet
Channel::bind_peer(&worker)
AsyncMainEndpoint::handshake ◄──── hello ────────►  WorkerEndpoint::handshake
                                                    warm_up()
                                                    lock(&Lockdown)      the walls stand, and were tried
                     ◄───────── Ready{facts} ─────  ready(facts)
Process::inspect(&expected)    asks the system itself
Isolation::from_report(facts)  both walls, or kill
send_stream / send_secret / send_buffer             only from here on
```

The order is the contract: no byte from a server, no credential and no memory goes to a worker before
`inspect` and `from_report` both agreed. Any error on the way kills the worker. The timeouts of ARCHITECTURE
2.2 hold on every system.

`warm_up()` runs before the lock because some libraries ask the system for something once and remember it:
one random number through `getrandom` and one through `aws-lc-rs`, `std::thread::available_parallelism`,
the processor's features (`is_aarch64_feature_detected!`, and AWS-LC, which reads `sysctl` names the macOS
profile refuses [awslc]). On Windows also one call of `GetUserDefaultLocaleName`, as Chromium does [cr-target].

## 3. Windows

Written for Windows 10 1809 and later. Each writer checks the "minimum supported client" of a call in Microsoft's
documentation; if Qt's own minimum is higher, that one counts.

### 3.1 The server's socket stays in the main process (D1)

**What Windows does.** An AppContainer has no network because the Windows Filtering Platform refuses its
connections. The filters do not look at who uses a socket: "the TCP/IP driver will capture the security
context of the creating process and store that for later use by the firewall" when the socket is made, and
they match on "the socket creator" [pz-net]. Chromium uses this on purpose: its sandboxed network service
gets sockets made by the broker, so that they may reach what the container may not [cr-sockbroker].

**What follows.** A socket our broker connected is the main process's for the firewall, whoever holds it.
`DisconnectEx` with `TF_REUSE_SOCKET` "prepares the socket handle to be reused", after which it "can be
passed to the AcceptEx or ConnectEx function" [ms-disconnectex]. A worker that was taken over could so end
the session's connection and make a new one with the same socket, to any address, with the main process's
rights. On Linux seccomp refuses `connect`; on macOS Seatbelt asks at the moment of the call and was measured
to refuse it. On Windows nothing in our lock would. That is no network wall, and without one nothing may
start.

**The decision.** For each connection the main process makes two one-way pipes and copies:

```
server ◄── TcpStream ──► relay task (main) ──► pipe "down" ──► worker
                                           ◄── pipe "up"   ◄──
```

- The relay never looks at a byte. It is a loop over two buffers of 64 KiB, in `crates/broker/src/relay.rs`.
  `hand_over` gives the worker's handles and, on Windows alone, the relay, so callers name no system. The "down" pipe
  is duplex on our side, while the worker's end may only read: a waiting read tells the relay at once that the worker
  let go or died. The reason of the end (`StreamEnded`) is sent before the pipe closes.
  The main process still parses nothing from a server.
- Two pipes and not one in both directions, so that each can end by itself: tunnels need TCP's half close.
  Server's end: close "down". Worker closes "up": `shutdown(SD_SEND)`.
- Back-pressure is the pipe's: the relay reads the next block from the server only after the last one is written.
  At most three blocks of 64 KiB wait per direction: in the relay, in `mio`'s copy and in the pipe.
- Why a connection broke is lost in a pipe. So the relay sends `ToWorker::StreamEnded { id, why }`
  (`Closed`, `Reset`, `TimedOut`, `Other`) before it closes, and the worker words its error by that.
- The worker then needs no Winsock at all, which is what makes the strong token of 3.2 possible: Winsock
  opens `\Device\Afd` by name, and so does `mio` for every socket (`\Device\Afd\Mio`, `afd.rs`) [mio].
  A pipe needs neither: it goes straight to the completion port.

The pipes: `CreateNamedPipeW` with the name `\\.\pipe\asya-connect-<32 hex digits from getrandom>`, one
direction each, `FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_TYPE_BYTE |
PIPE_REJECT_REMOTE_CLIENTS`, one instance, 64 KiB, an access list of the user alone. The main process
opens the other end itself at once with `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`, so nobody else can:
there is one instance and it is taken. Chromium makes its channels the same way [cr-channel]. Anonymous
pipes (`CreatePipe`) are not used because they cannot do overlapped I/O.

**The end of a pipe.** `mio` reports a write as done before it is, its `flush` does nothing, and it closes the handle only when the event loop
turns again. So neither side stops its runtime right after its last write: it drops the writing end, lets the loop turn until the pipe is
closed, and only then ends. A side that only writes learns that the other is gone at its next write, not before; the relay doesn't
wait for the worker's process (2027-01-02). Its read on "down" ends when the worker lets go or dies. What the worker wrote before is still
delivered: the server has 10 s from its last progress, then the socket is closed. If the server ended its side first and the worker goes on
writing, 120 s. A browser's relay lives 10 s at most, whatever it is doing.

The cost is one more copy and two more system calls per block. **[measure: W3]** the throughput; 2 Gbit/s on the
test machine is plenty for remote screens, and anything below 500 Mbit/s has to be looked into.

**Rejected:**
- `WSADuplicateSocketW`, which Chromium uses (`transferable_socket.cc`): works in an AppContainer, but see
  above. Also every setting of the socket is shared by all its holders [ms-dup].
- `DuplicateHandle` on a socket: the same hole, and Microsoft documents it only for `WSADuplicateSocket`.
- Connecting from inside the container with the capability `internetClient`: then the worker may connect
  anywhere.
- A process of its own for the relay: it would hold nothing worth taking, but would have to get the same socket,
  and would copy bytes that the main process can copy as safely.

### 3.2 The lock (D3)

What each part promises, and what not:

| Part | Files | Network | Other processes | Clipboard, windows |
| --- | --- | --- | --- | --- |
| AppContainer, no capabilities | only what names the container or "all application packages" | none that the worker itself opens, this computer included | none of the user's | not promised |
| "Less privileged" (LPAC) | also refuses what is given to all packages; some system files stay | as above | as above | as above |
| Restricted token, allowed nothing | nothing at all that has an access list | no service can be asked, so no name can be looked up either | nothing that has an access list | none |
| Job | – | – | makes none (`ActiveProcessLimit` 1); ends with the main process | reading and writing the clipboard refused, foreign window handles refused |
| No win32k | – | – | – | no call into the window part of the kernel works at all |

The **file wall** is the container together with the token; the **network wall** is the container. Chromium builds
its strongest sandbox from the same parts [cr-sandbox]. A restricted token alone is not enough: it says nothing
about TCP/IP. An AppContainer alone is not enough either: it may still read what is given to all packages,
and ask services, for instance to look up a name, which carries data out.

**Made once per run of the main process**, in `sandbox/src/windows/made.rs`:

1. `CreateAppContainerProfile("io.github.dogusp.AsyaConnect.worker", …, no capabilities)`, or
   `DeriveAppContainerSidFromAppContainerName` if it exists. One container for all workers; what keeps
   them apart is the token and each process's own access list. The uninstaller calls
   `DeleteAppContainerProfile`.
2. The **process token**: `CreateRestrictedToken` on a copy of our own, `DISABLE_MAX_PRIVILEGE` (which leaves `SeChangeNotifyPrivilege`), every group and the user
   "deny only" (except the logon and the integrity group), and one restricting SID: `WinNullSid`. An access must
   then be allowed to nobody, which no list does. Both tokens get a narrow default access list, as Chromium's `restricted_token.cc` does: without it other
   programs of the user could open the threads a worker makes later. **[measure: W1]**
3. The **start token**: no program can load its libraries with the process token. So the first thread acts
   with a better one until the worker gives it up, as in Chromium [cr-sandbox]. It has to belong to the same
   container. Documented way: make the worker's process once, suspended, with a restricted token in the
   container that has restricting SIDs itself (the user, its groups and the logon; without them Windows silently lowers the thread's token to
   "identification" when the process token is restricted, as Chromium's source says too), take its token with `OpenProcessToken` and `DuplicateTokenEx(SecurityImpersonation)`, and end
   that process without letting it run. The copy has `TOKEN_QUERY | TOKEN_IMPERSONATE` and no more. Before it is taken, the process
   is compared with the checked file, as every worker is (below). Chromium calls the undocumented `NtCreateLowBoxToken` instead;
   rejected for that reason. **[measure: W1]**

**Made for each worker**, in `sandbox/src/windows/spawn.rs`:

1. `CreateJobObjectW`, without a name. `JobObjectExtendedLimitInformation`: `KILL_ON_JOB_CLOSE`,
   `ACTIVE_PROCESS` = 1, `PROCESS_MEMORY` with what the role may take (4 GiB for a session, 1 GiB for a helper), `DIE_ON_UNHANDLED_EXCEPTION`, and no `BREAKAWAY`. `JobObjectBasicUIRestrictions`: all
   eight (`DESKTOP`, `DISPLAYSETTINGS`, `EXITWINDOWS`, `GLOBALATOMS`, `HANDLES`, `READCLIPBOARD`,
   `SYSTEMPARAMETERS`, `WRITECLIPBOARD`), **but only when the main process is in no job itself** (`IsProcessInJob`): Microsoft says that
   jobs nest only if neither sets these limits, and a terminal or an IDE may have put us into one. Without them nothing opens, because win32k
   is switched off for every worker, which closes the same things and more; that one is always demanded, here and in `inspect()`. The main process has the only handle, never inheritable. When it
   dies, however it dies, Windows closes the handle and ends the worker [ms-job].
2. `InitializeProcThreadAttributeList` with:
   - `SECURITY_CAPABILITIES`: the container's SID, `CapabilityCount` 0;
   - `ALL_APPLICATION_PACKAGES_POLICY`: `PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT` (this is LPAC);
   - `HANDLE_LIST`: **exactly one handle**, the channel. Without a list an inheritable handle that Qt or
     a driver made would go along. `bInheritHandles` must be `TRUE` for the list to count [ms-attr];
   - `JOB_LIST`: the job, so the process is in it from its first instruction;
   - `CHILD_PROCESS_POLICY`: `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`;
   - `MITIGATION_POLICY` (two `u64`), from the first instruction, always on (DEP and SEHOP are left out: Chromium's `process_mitigations.cc` says they are not valid for 64-bit Windows; heap termination cannot be asked for afterwards): heap termination, bottom-up and
     high-entropy ASLR, strict handle checks, **win32k system calls disabled**, extension points
     disabled, dynamic code prohibited, control flow guard, only Microsoft-signed DLLs, no fonts
     that are not installed, no images from other computers or with a low label, System32 first.
     The second number holds what Chromium sets there, each from the build that has it and only if Windows says that
     it knows it: indirect branch prediction restricted (16299), no file-system control calls (19045), no core
     sharing (26100). Nothing rests on these.
3. `CreateProcessAsUserW(process token, program, command line, process attributes, …)` with
   `CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS`; current folder
   `%SystemRoot%\System32`; an environment of `SystemRoot` and `LOCALAPPDATA` (pointing to `%SystemRoot%\Temp`)
   alone, since most other variables hold the user's name. The process attributes carry an access list
   that gives the user only `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE` and the
   owner only `READ_CONTROL` (see 6.9), and the thread attributes one that gives the user only `SYNCHRONIZE |
   THREAD_QUERY_LIMITED_INFORMATION`: without it another program of the user could open the first thread and set its registers. Our own handles come from this call and keep all rights.
4. **Is it our program?** The file is checked by its handle, but a process is started by a path, and another program
   of the user may be able to give `C:` another meaning in our logon. So before the process gets a token or runs,
   `QueryFullProcessImageNameW(PROCESS_NAME_NATIVE)` must equal `GetFinalPathNameByHandleW(the open file,
   VOLUME_NAME_NT)`; otherwise `SpawnError::ProgramChanged`. Libraries outside `\KnownDlls` are still found through
   the letter; only Microsoft-signed ones load. **[measure: W1]**
5. `SetThreadToken(first thread, start token)`, then `ResumeThread`.
6. The channel's handle value goes on the command line (`--channel=<decimal>`): it is a number, not a secret.

The worker's executable is built with the static C runtime (`-C target-feature=+crt-static`, by a build call of its own, as Qt
needs the dynamic runtime: `cargo build --release --locked -p asya-connect-worker --bin asya-connect-worker --target x86_64-pc-windows-msvc
--config "target.x86_64-pc-windows-msvc.rustflags=['-C','target-feature=+crt-static']"`, not tried yet) and loads nothing but Windows' own libraries. It must not import
`user32`, `gdi32`, `shell32` or `ole32`, which cannot start without win32k. A test reads its import table
(`crates/worker/tests/windows_imports.rs`); the packages' check looks for `vcruntime140.dll` and `api-ms-win-crt-*` too.

**One start at a time.** While `CreateProcessAsUserW` runs, an inheritable copy of the channel exists, and any process
started then with handle inheritance would get it. `asya_connect_sandbox::starting()` is the one lock for it.
`WorkerCommand::spawn` takes it itself; whoever starts a program in another way (B1, B5) takes it before and drops it
once the program has started, and never calls `spawn` while holding it. It costs nothing on Linux and macOS.

**The static C runtime** holds for the worker alone: Qt needs the dynamic one, so the worker is built by a call of its own with its own flags (B1, C3).

**What the worker does**, in `sandbox/src/windows/lock.rs`, inside `lock()`:

1. `SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)`,
   `WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP)`. (Before the lock, in `hygiene`.)
2. Ask for each fact: `GetTokenInformation` (`TokenIsAppContainer` = 1, `TokenCapabilities` empty),
   that its one restricting SID is exactly `S-1-0-0`, that it is "less privileged" (a Windows that does not know the question passes, and the worker's report says that it could not be asked), `QueryInformationJobObject(NULL, …)` for the limits, `GetProcessMitigationPolicy` for
   win32k, dynamic code, child processes, signatures and extension points, each only without its exceptions, such as a thread's opt-out. One that is missing is an error.
3. `RevertToSelf()`. `OpenThreadToken` must then fail with `ERROR_NO_TOKEN`. Then `RegDisablePredefinedCache` and
   `RegDisablePredefinedCacheEx`, as what was opened with the start token stays open and the registry's library
   remembers its roots; a failure is an error. The port to csrss stays open. Chromium can close it, which Windows
   does not support; W1 measures it with and without, and then it is decided.
4. **Try what must fail**, each with exactly the expected error: open `%SystemRoot%\System32\ntdll.dll`
   (`ERROR_ACCESS_DENIED`; before step 3 it could be read, so the test shows that the token is gone);
   `VirtualAlloc(PAGE_EXECUTE_READWRITE)` (`ERROR_DYNAMIC_CODE_BLOCKED`). A connection is tried by the tests, not at
   every start: Winsock cannot even begin here, so its failure would prove nothing about the container.

No tokio runtime and no thread exists before step 3: a thread made earlier would not have the start
token, but one rule is easier to check than two.

**What the main process checks**, `inspect()`, in place of Linux's `/proc/<pid>/status`:
`OpenProcessToken(worker, TOKEN_QUERY)` → in a container, its SID is ours, no capabilities, restricted;
`IsProcessInJob(worker, our job)`; the job's limits, its memory among them; `GetProcessMitigationPolicy(worker, …)` for the same five;
`OpenThreadToken(first thread)` → `ERROR_NO_TOKEN`. Because the process and thread handles come from `CreateProcessAsUserW`,
no number can be mistaken for another process. Only the first thread is asked for a leftover start token, since
it alone was given it.

**[measure: W1]** is the whole of this section in one program. Its questions: does our unsigned executable
start with "only Microsoft-signed DLLs" (the sources only speak of DLLs)?; does `getrandom`, `aws-lc-rs`, a
tokio current-thread runtime and a pipe work after step 3?; which handles are open then?; are all
attacks of section 9 refused? If one mitigation stops the worker, that one is left out, with the reason here. If the restricted
token does, this comes back to the design: the container alone is a weaker lock and is not chosen in silence.

**Rejected:** the restricted token alone (no network wall). The App Sandbox of MSIX packages (needs a
package and a signature). Windows Sandbox and Hyper-V (not in the Home editions). Running workers as another user
(needs an administrator). Killing the worker on a forbidden call, as seccomp does: Windows has
no such thing, so `StoppedBySandbox` never occurs there (3.5).

### 3.3 A folder a session may use (D7)

The token is allowed nothing, so no access list can let it in, and a handle to a folder does not
help: Windows checks each file opened relative to it against the token again. So the main process opens the
files, as Chromium's broker does, and hands over handles; a handle's rights are fixed when it is made.

- The worker sends `FolderRequest` (section 4.4): open, list, look, make a folder, rename, remove. The main process
  answers from `broker/src/folder/windows.rs`.
- **Names come from a worker and are hostile.** A path is a list of at most 64 names, each at most 255 UTF-16
  units, refused if empty, `.` or `..`, with a character below 32 or one of `\ / : * ? " < > |` (the colon would name
  another stream of a file), ending in a dot or a space, or reserved (`CON`, `NUL`, `COM1`…, also with an extension).
- Each name is opened with `NtCreateFile` relative to the parent's handle (`OBJECT_ATTRIBUTES.RootDirectory`),
  with `OBJ_DONT_REPARSE` and `FILE_OPEN_REPARSE_POINT`, one name at a time. What turns out to be a reparse point
  (link, junction) is refused, but for the cloud's (below).
- The worker gets `FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE`, and for writing `FILE_WRITE_DATA |
  FILE_APPEND_DATA` too. Never `DELETE`, `WRITE_DAC`, `WRITE_OWNER`, `FILE_EXECUTE`. Only for a regular file on a disk (`GetFileType`).
- **Cloud folders are let in** (2027-01-02): a reparse point with one of Microsoft's cloud tags (`IO_REPARSE_TAG_CLOUD*`) or the one of
  deduplication names no other place, only content that is elsewhere, and Windows 11 puts Documents and Desktop into OneDrive for many
  people. Refused, those folders could not be used at all. What it costs: a worker that was taken over can make this computer fetch
  files of that folder, which the user shared with it anyway.
- At most 64 open files per session and 32 requests waiting. Open files are not counted by what the worker says: the main process keeps
  a copy of each handle and asks Windows how many handles there are (`NtQueryObject`). **[measure: W7]**
- **Every file is marked before the worker has it** (`Zone.Identifier` = 3, by `asya_connect_fs::mark_downloaded`, which downloads use too): one it makes, and one that was there and is opened to be
  written. So a file that was opened for writing and then left alone has the mark too; it keeps its time. On a disk that can keep the
  mark, a file that couldn't be marked is refused, and a new one is removed again, as it is after any other error before the worker has it. A mark
  that is there and warns as much (zone 3 or 4) stays, with the addresses it names. A disk without streams (FAT, exFAT, many shares)
  can't keep it: the file is used without it, and a debug line says so, without a name.
- What is kept elsewhere (cloud, deduplication) is opened twice: first as itself, to see what it is, then for use. If the name stands for
  another file the second time, the answer is `InUse`.
- The limit of 64 counts handles. A worker that maps a file and closes the handle can go on reading it, and writing if it could before.
  No count shows that; the worker's memory limit and its life bound it.
- The right to write is also the right to make a reparse point of the file. So nothing opens it again by following, and when the worker
  is done with it: a cloud's tag stays, after a deduplication tag no deduplicated file is opened in this session any more, a
  tag that names another place (the name-surrogate bit, `0x20000000`) is removed, and so is one that stands for a program, a socket, a pipe or a device (APPEXECLINK, AF_UNIX,
  LX_FIFO, LX_CHR, LX_BLK), as no content hangs on it. Every other one is left and logged, as the content can hang on it (Azure File Sync,
  archives, WIM); no session opens such a file. If the look fails, no deduplicated file is opened in this session any more, and the log
  warns of it, unless the file was removed: then only its number is remembered, as it can have another name.
- A listing ends with the session, and fails behind 1,000,000 entries.
- Each session's requests are answered in order on one thread of its own.

**Rejected:** giving the container rights on the user's folder. It changes the user's access lists for good (a
crash leaves them behind), goes through every file below, fails on FAT and on most network shares, and would
need a weaker token. Copying into a folder of the container: twice the disk, and no answer for a shared folder in RDP.

### 3.4 Helpers on Windows

- **vault-client**, **import**: the same lock as a session. What they read comes as handles of files the main
  process opened, or as one-shot memory (4.3). The system's certificates come from the main process (6.8).
- **dialogs** (new): a file dialog loads other makers' code into the process that shows it (shell extensions).
  In the main process that code would sit beside the open vault. Chromium moved its dialogs into a process of
  their own [cr-dialog]; so do we, in a second small program, `asya-connect-dialogs.exe`: **not confined** (it is the user
  choosing among all their files), ended after each dialog, with nothing secret in any message. It speaks the
  channel of section 4 and is pinned like the worker. It has a type of its own, `UnconfinedProgram`, with the same checks; a worker's program cannot be started that way, and nothing a server sent and no credential may reach it. It gets the window's handle as the owner. It returns paths, which the main process opens by the rules of `PortalPath`.
  Same rule as for the portal helper: no secret ever passes through it. It is a program of
  its own because it needs `ole32` and `shell32`, which the worker must not import.

### 3.5 Starting, watching and ending a worker

- **Pinning the program.** `CreateFileW` with `FILE_SHARE_READ` alone, kept open for the life of the main process: while it
  is open Windows lets nobody write, rename or delete the file. Then the file and every folder above it are checked: the owner
  is the user, Administrators, SYSTEM or TrustedInstaller, and nobody else may write. OpenSSH for Windows uses this rule for its own
  files [w32-perm].
- **The end.** `RegisterWaitForSingleObject(process, WT_EXECUTEONLYONCE)` completes a oneshot, as tokio does for its own
  children; then `GetExitCodeProcess`. Drop: `TerminateJobObject`, `UnregisterWaitEx(INVALID_HANDLE_VALUE)`.
- **What an exit code means.** Below `0x8000_0000`: `Exited(code)`. From `0xC000_0000`: `Crashed(code)`, e.g. `0xC0000005` access
  violation, `0xC0000409` stack check or fast fail. Killed by us: our own flag, as today.

## 4. Messages and handover

### 4.1 Boundaries and bounds (D6)

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Channel | `socketpair(SOCK_SEQPACKET)` | `socketpair(AF_UNIX, SOCK_STREAM)` | one duplex byte pipe, made as in 3.1 |
| A message's end | the kernel's | our frame | our frame |
| Handles | `SCM_RIGHTS` | `SCM_RIGHTS` on the frame's first byte | `DuplicateHandle` into the worker, numbers in the frame |
| Who is there | an unnamed pair | an unnamed pair | a pipe whose only other end we opened ourselves |

macOS has no `SOCK_SEQPACKET` for local sockets. `SOCK_DGRAM` was rejected: it keeps boundaries, but does not say when the other side is gone,
and that is how a worker learns that the main process ended. Mach messages were rejected: they would do
everything, but need a second event loop beside tokio's. Windows' message pipes were rejected because one tested framing
for two systems is better than two ways; Chromium uses byte pipes and stream sockets with a header too [cr-channel].

**The frame** (`ipc/src/framed.rs`, pure, fuzzed on every system): 8 bytes, little-endian, then the payload.

```
0  u16  0xA5C0          anything else: the channel is broken, for good
2  u8   handles         0..=4
3  u8   0               anything else: broken
4  u32  payload bytes   1..=65536
8  on Windows: handles × u64, the handle's value in the worker
   payload (postcard, as today)
```

A reader reads exactly 8 bytes, then exactly what they say, and checks before it allocates. An end between two
frames is `PeerClosed`; inside one it is an error. After any error the channel is never read again.
The frozen hello stays as it is, inside the payload.

**Writing never blocks the main process.** `try_send` puts a frame into a buffer of at most four of the largest frames (today's
`SO_SNDBUF`) and writes what goes. A full buffer is `PeerBacklogged`, as today. `recv` also writes what is waiting. A handle stays owned by the
buffer until the first byte of its frame is written.

**macOS details.** `SO_SNDBUF` and `SO_RCVBUF` 256 KiB (the default is 8 KiB [xnu-unp]), `SO_NOSIGPIPE` on both ends (`MSG_NOSIGNAL`
is in the newest kernel source, but not known to be in 14.4). The main process first looks with `recvmsg(MSG_PEEK)` and an 8-byte control room: XNU blanks descriptors in a look and says `MSG_CTRUNC`, so a worker's descriptors never
enter the process, and the channel is broken. Every real read, on both sides, has room for 254 descriptors, the most one message can carry (XNU refuses more with `EINVAL`), since the kernel has already put them into the process when it finds that the room is too small. More
than the header says, or any on a payload read: close all, broken. Each one gets `FD_CLOEXEC` by `fcntl`, as
there is no `MSG_CMSG_CLOEXEC`; the gap does not matter because every process we start uses `POSIX_SPAWN_CLOEXEC_DEFAULT`. **A socket is kept by the sender
until the worker says it has it.** XNU's collector (`unp_gc`, run after any local socket of any process closes) shuts the receiving side of a
socket that only a message in flight still holds, so a connection whose sender closed its copy at once could arrive dead. The
worker answers each handed-over connection with its number (`Took`), and only then, or at the worker's end, the main process closes its own. Memory,
pipes and files are not touched by it. The same rule holds on Linux, where it costs nothing. What the main process keeps, its copies of what it sent and its end of the channel are closed on
threads that belong to this one worker and are started before it, as the last close can wait for a worker's `SO_LINGER`. At most 64 wait there; while they do, the next connection is refused and the session goes on. **[measure: M3]** forces the case.

**Windows details.** The worker's end is opened for overlapped I/O. Before the runtime exists (handshake, `Ready`, the panic
hook's `Fatal`) it is used with an event and `GetOverlappedResultEx` with a deadline. `mio` copies a write and reports it done before it is, so the
worker's last message before it exits is always sent this way; otherwise the exit would cancel it.

### 4.2 Handles only ever go to the worker (D5)

Today the worker makes the framebuffers and the vault-client helper its answer, and the main process checks what it gets. On macOS
the locked worker cannot make shared memory (the profile refuses it, and should). On Windows the main
process would have to fetch a handle out of a process that may be hostile. So it is turned around **on all three systems**:

- The worker sends `NeedBuffers { geometry }`. The main process checks the geometry (sides 1 to 16,384, 256 MiB at most), makes two
  buffers and sends each with `Buffer { id, geometry }` and one handle.
- At most one request open; a second one is a broken protocol. At most four buffers alive (two old ones still on the
  screen during a resize). The two pieces of memory are used again for every size that fits; new ones are at least 1.5 times
  larger, so a session's whole life takes at most 2 GiB. The requests are answered at most once per display frame.
- The main process maps only memory it made, with the size it knows. Every receiver in the main process refuses a message with a handle.

What that replaces: the seals, and the checks on arrival. On Linux the buffer keeps `F_SEAL_SHRINK | F_SEAL_GROW |
F_SEAL_SEAL`, because a holder of a `memfd` can still change its size; the worker's seccomp filter loses `memfd_create`, `ftruncate` and `fallocate`.

| | How (`ipc/src/memory/…`) | Why its size cannot change |
| --- | --- | --- |
| Linux | `memfd_create`, `ftruncate`, `fallocate`, seals, `mmap` | the seals |
| macOS | `shm_open("/ac-<24 hex>", O_CREAT\|O_EXCL\|O_RDWR, 0600)`, `shm_unlink` at once, `ftruncate`, `mmap` | "We only allow one ftruncate() per lifetime of the shm object" [xnu-shm], and ours is done |
| Windows | `CreateFileMappingW(INVALID_HANDLE_VALUE, sa, PAGE_READWRITE \| SEC_COMMIT, size)`, no name, `MapViewOfFile(FILE_MAP_READ)` | a section of the page file has the size it was made with |

On Windows `sa` carries an access list that is present and empty, so that nobody can raise the rights of a handle by duplicating it
(Chromium does the same [cr-shm]), and the worker gets a duplicate with `FILE_MAP_READ | FILE_MAP_WRITE` only. `SEC_COMMIT` takes the
memory when it is made, so reading it later cannot fail for want of memory.

**What the main process must still not trust**, on every system: the pixels, and that they stay the same while
it reads them. It maps read-only, copies with raw pointers, takes geometry and damage rectangles from its own
record and checks each rectangle against that, as today.

### 4.3 One-shot memory for secrets

`SecretFd` becomes `SecretMemory`: the same memory as above, from 1 byte to 8 MiB, made by the main process in both directions.

- **To the worker:** the main process writes the bytes, sends the handle, and keeps its side until the worker has
  read it or ended; then it overwrites and closes. The worker copies them
  once into `Zeroizing`, overwrites the memory and closes.
- **Back** (the vault-client's answer): the main process makes an empty one of `MAX_ANSWER_BYTES` and sends it with the request.
  The helper writes and sends `Done { len }`. The main process checks `len`, copies once, overwrites, and only then reads what it
  copied: the helper could still be writing.
- macOS and Windows cannot `pread` such memory, so it is mapped for the moment. While it is, it is kept out of the page
  file: `mlock`, `VirtualLock`. If that is refused (a limit), it goes on; macOS encrypts its swap, Windows does
  not unless the disk is, and section 10 says so.
- Linux keeps `pread`/`pwrite`. It maps the first 1 MiB only to lock it (`mlock`) and never looks at that mapping.

### 4.4 Interfaces of `crates/ipc`

```rust
// handle.rs: the one name for what a system hands over.
#[cfg(unix)]    pub type OwnedRaw = std::os::fd::OwnedFd;          // chosen once, here
#[cfg(windows)] pub type OwnedRaw = std::os::windows::io::OwnedHandle;

// channel.rs: shared. Its parts per system are in channel/{linux,macos,windows}.rs, one chosen by #[path].
pub struct Channel { /* sys::Raw */ }
pub struct ChildEnd { /* goes into WorkerCommand::channel and nowhere else */ }
impl Channel {
    pub fn pair() -> Result<(Channel, ChildEnd), Error>;
    /// The worker's side: fd 3, or the handle named by `--channel=`. Once per process.
    pub fn take(start: ChannelStart) -> Result<Channel, Error>;
    /// Who handles are duplicated into. Does nothing on Linux and macOS.
    pub fn bind_peer(&mut self, peer: PeerProcess) -> Result<(), Error>;
}
pub enum ChannelStart { Fixed, Named(u64) }
#[derive(Default)] pub struct PeerProcess { /* Windows: OwnedHandle with PROCESS_DUP_HANDLE */ }

// what each channel/<system>.rs has:
impl Raw {
    fn pair() -> io::Result<(Raw, ChildEnd)>;
    fn take(start: ChannelStart) -> Result<Raw, Error>;
    fn send(&self, bytes: &[u8], handles: Vec<OwnedRaw>, by: Instant) -> Result<(), Error>; // before the runtime
    fn recv(&self, by: Option<Instant>) -> Result<Packet, Error>;
    fn into_async(self) -> io::Result<AsyncRaw>;
}
impl AsyncRaw {
    fn try_send(&self, bytes: &[u8], handles: Vec<OwnedRaw>) -> Result<(), Error>;   // or PeerBacklogged
    async fn send(&self, bytes: &[u8]) -> Result<(), Error>;                         // the worker's side
    async fn recv(&self) -> Result<Packet, Error>;                                   // safe to cancel
}
pub(crate) struct Packet { bytes: Vec<u8>, handles: Vec<OwnedRaw> }

// stream.rs: a connection as the worker has it. stream/{unix,windows}.rs
pub struct ServerStream;                       // unix: TcpStream; Windows: two pipes
impl AsyncRead for ServerStream {}             // end of file when the server closed its side
impl AsyncWrite for ServerStream {}            // poll_shutdown closes our side only
pub struct StreamHandles(Vec<OwnedRaw>);       // COUNT is 1 on unix, 2 on Windows
impl StreamHandles {
    pub const COUNT: usize;
    pub fn into_stream(self) -> Result<ServerStream, Error>;   // checks as today's ConnectedSocket
}

// memory.rs: memory/{linux,macos,windows}.rs
pub(crate) struct Shared;                      // made, never received, by the main process
impl Shared {
    fn create(len: usize, use_: Use) -> io::Result<(Shared, OwnedRaw)>;   // ours, and the worker's handle
    fn receive(handle: OwnedRaw, len: usize, use_: Use) -> Result<Shared, Error>;       // worker only
    fn as_ptr(&self) -> *const u8;  fn as_mut_ptr(&mut self) -> Option<*mut u8>;  fn len(&self) -> usize;
}
pub(crate) enum Use { Pixels, Secret }

// shm.rs, secret.rs: shared, on top of it
impl ReadOnlyBuffer { pub fn create(geometry: BufferGeometry) -> Result<(Self, OwnedRaw), Error>; }
impl WritableBuffer { pub fn receive(handle: OwnedRaw, geometry: BufferGeometry) -> Result<Self, Error>; }
impl SecretMemory {
    pub fn holding(bytes: &[u8]) -> Result<OutgoingSecret, Error>;
    pub fn empty(capacity: usize) -> Result<(ExpectedSecret, OwnedRaw), Error>;
}
impl ExpectedSecret { pub fn take(self, len: usize) -> Result<Zeroizing<Vec<u8>>, Error>; }   // copies once, wipes
// the worker's side
impl ReceivedSecret {
    pub fn receive(handle: OwnedRaw, len: usize) -> Result<Self, Error>;
    pub fn read_and_wipe(self) -> Result<Zeroizing<Vec<u8>>, Error>;
}
impl AnswerRoom {
    pub fn receive(handle: OwnedRaw, capacity: usize) -> Result<Self, Error>;
    pub fn fill(self, bytes: &[u8]) -> Result<usize, Error>;      // the length for `Done`
}
```

`last_words` is on both endpoints, for after the lock. In the worker a protocol sees its folders as
`Folder::{open(path, How { write, create, new }), list, look, make_folder, rename, remove}` (`worker/src/folder.rs`); `list` gives
`FolderEntry`, `look` gives `EntryInfo`. The session's loop serves `Requests`. The command line says only `--folder=read` or
`--folder=write`, in order, never where a folder is.

`crates/ipc` has no runtime-free trait for this: a trait would have one implementation per build. The signatures above are
the interface, and a unit test in `channel.rs` runs the same cases against whichever file was chosen.

**Messages that change** (protocol version 3):

```rust
enum ToWorker   { …, Stream { id: SocketId }, StreamEnded { id: SocketId, why: StreamEnd },
                  Buffer { id: BufferId, geometry: BufferGeometry }, FolderAnswer { .. } }
enum FromWorker { …, NeedBuffers { geometry: BufferGeometry }, FolderRequest { .. } }   // Buffer is gone
enum SandboxReport {
    Linux   { landlock: LandlockStatus, seccomp: bool, namespaces: NamespaceStatus },
    Windows { container: bool, capabilities: u16, restricted: bool, job: bool, mitigations: u32, tried: u8 },
    Macos   { profile: bool, tried: u8 },
}
struct FolderRequest { id: u32, folder: u8, path: BoundedVec<BoundedString<1020>, 64>, what: FolderOp }
enum FolderOp { Open { write: bool, create: bool, new: bool }, List { after: u32 }, Look, MakeFolder,
                Rename { to: BoundedVec<BoundedString<1020>, 64>, replace: bool }, Remove }
```

`tried` and `mitigations` are bit sets with one named constant per bit. A report of another system than the one that
was built is a broken protocol. `FolderRequest` exists in every build, so that it is fuzzed on every system; only Windows answers it, others
treat one as broken.

The worker's view of a folder, `worker/src/folder.rs` with `folder/{unix,windows}.rs`, for RDP (SFTP has no folder: docs/SSH.md 9.2), written once:

```rust
pub struct Folder;   // unix: a descriptor and openat with O_NOFOLLOW; Windows: requests on the channel
impl Folder {
    pub async fn open(&self, path: &FolderPath, how: How) -> Result<std::fs::File, FolderError>;
    pub async fn list(&self, path: &FolderPath) -> Result<Vec<Entry>, FolderError>;   // bounded
    pub async fn look(&self, path: &FolderPath) -> Result<Entry, FolderError>;
    pub async fn make_folder(&self, path: &FolderPath) -> Result<(), FolderError>;
    pub async fn rename(&self, from: &FolderPath, to: &FolderPath, replace: bool) -> Result<(), FolderError>;
    pub async fn remove(&self, path: &FolderPath) -> Result<(), FolderError>;
}
```

## 5. macOS

### 5.1 The lock (D4)

**Without a folder**, as measured (`research/p1/macos-lock/RESULTS.md`) but for the last line **[measure: M1]**, through the public `sandbox_init(profile, 0, &err)`:

```
(version 1)
(deny default)
(allow sysctl-read (sysctl-name "hw.ncpu" "hw.pagesize"))
(when (defined? 'socket-option-set) (deny socket-option-set))
```

`(deny default)` does not refuse socket options: Chromium's network profile begins with it, allows none and sets them. With `SO_LINGER` a worker could make the
main process's `close` wait. A worker sets no option; the main process does, before it hands a connection over.

It is not widened for libraries that look up the processor: `warm_up()` asks before the lock.

**With folders**, the same four lines, and for each folder *n* **[measure: M1]**:

```
(allow file-read* (subpath (param "FOLDER_n")))
; only when the folder may be written:
(allow file-write-data file-write-unlink file-write-times (subpath (param "FOLDER_n")))
(allow file-write-create (require-all (subpath (param "FOLDER_n")) (vnode-type REGULAR-FILE DIRECTORY)))
(allow file-write-xattr (require-all (subpath (param "FOLDER_n")) (xattr "com.apple.quarantine")))
```

- The one attribute a worker may set: the mark of a download, before the file has content. Any other is refused. Setting and removing are one
  operation, so the lock cannot keep a worker from taking the mark off.
- No links, devices, pipes, modes, other extended attributes, no execution.
- The path comes as a parameter, through `sandbox_init_with_parameters`, and is never pasted into the profile: a
  folder's name may hold quotes. This function is not in Apple's header; Chromium declares it itself [cr-seatbelt]. It is used only for
  sessions with a folder, so that all others rest on the public one.
- The rule is about paths as the kernel sees them. The main process opens the folder (`O_DIRECTORY`),
  asks its real path with `fcntl(F_GETPATH)`, opens that one with `O_NOFOLLOW_ANY` (which refuses a link anywhere in a path, and `/tmp` is one),
  checks that it is the same folder (device and inode) and passes both. The worker asks the handed descriptor for its path, opens that path again and compares, and then works by
  `openat` with `O_NOFOLLOW`, one name at a time. If the user renames the folder meanwhile, access ends; that is an error message and no hole.
- How a locked worker fares in the folders macOS guards itself (Documents, Desktop, Downloads, other disks) is open: trying it puts a question
  on the user's screen. It matters for RDP's shared folder (SSH has none), and is tried by hand in the build round.
- A link inside that leads out is refused by the lock, since the rule is asked for the link's target. A **hard link** to a file outside is
  inside for the system. The user has to have made it, and section 10 names it.

**Rejected:** Apple's own profile "pure computation" (kills programs built with the new SDK, measured). `sandbox-exec` (files stay readable, measured). The App Sandbox
(needs entitlements and a real signature to mean anything, and gives a container folder instead of taking away). Endpoint Security (a permission from Apple). Sandbox
extensions (`sandbox_extension_issue_file`: private). Handing over files one by one as on Windows: not needed for a shared folder. SSH's transfers do it on every system, as there the user chooses each file (docs/SSH.md 9.2).

### 5.2 Starting a worker

`sandbox/src/macos/spawn.rs`, `posix_spawn` by absolute path, never `fork`:

- attributes: `POSIX_SPAWN_CLOEXEC_DEFAULT` (**this replaces `close_range`**: everything is closed but what the actions name),
  `POSIX_SPAWN_SETSIGDEF` (all), `POSIX_SPAWN_SETSIGMASK` (none blocked), `POSIX_SPAWN_SETSID`;
- file actions: `adddup2(channel, 3)`; `addopen` of `/dev/null` for 0, 1 and 2, as on Linux: an inherited terminal could be written to, and perhaps read, by a hostile worker;
  each folder's descriptor to 4 and up;
- environment: empty. Arguments: as on Linux.

Source of the numbers: the probe, which starts its worker this way.

**Pinning the program.** macOS has no `fexecve`. The main process opens the file, checks it and every folder above it (owner root or the user, nobody
else may write, but for the groups `wheel` and `admin`, since `/Applications` is `root:admin 0775`; access lists are read by `asya_connect_fs::check_program`) and remembers device and inode; before and after each start it compares them with what is at the path. Who can swap the file in between is the
user or root, and they could do anything to the main process too.

### 5.3 What the worker does

1. `setrlimit(RLIMIT_CORE, 0)`; `RLIMIT_NOFILE` 384 in `hygiene`, lowered in `lock` to the kind's own value (128, or 384 for an SSH session, docs/SSH.md 10.1); `ptrace(PT_DENY_ATTACH, 0, 0, 0)`.
   **These replace `PR_SET_DUMPABLE`**: no core file, no debugger. What they do not do is in section 10.
2. Handlers for `SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGABRT`, `SIGTRAP`, `SIGSYS`, on a stack of their own (it is per thread: Rust gives one to its main thread and to those it starts, threads started by C code have none), that only call `_exit(128 + n)`. Otherwise
   macOS writes a report with the registers and stacks into the user's `Library/Logs`, where a part of a password may be. The main
   process reads 129 to 159 as `Crashed(n)`.
3. The handshake. `warm_up()`. Rust asks the system for
   `available_parallelism` again each time; nobody needs it yet, and a session that does asks in `warm_up` and keeps the answer.
   `RLIMIT_AS`: the size it has and what its role may take, while there is one thread (more than one is an error). A system that takes even a limit of 1 MiB enforces none, and the
   user's own hard limit may be too low: both are errors, and there is no session. **[measure: M1]**
4. **The end of the main process.** The channel's end is the first sign, as on Linux. Beside it a thread waits in `kevent` for
   `EVFILT_PROC`/`NOTE_EXIT` of the parent, and calls `_exit`: a worker in the middle of a long computation would not
   read its channel. After registering, `getppid()` is asked again: if it changed, the parent is already gone. This needs to start before the lock.
   **[measure: M2]** that `kevent` goes on working inside it.
   **Nothing else is open:** the descriptors are listed (`proc_pidinfo`), and one that was not given is an error; the profile closes nothing.
5. The profile.
6. **Try what must fail:** open `/etc/passwd` and the user's home (`EPERM`; the home is left out when there is none in `/Users` or it was handed over. `/`, `/private` and `/private/etc` are refused as session folders, because they hold the file that proves the lock); `socket` and `connect` to `127.0.0.1:9` (`EPERM`, not `ECONNREFUSED`);
   `posix_spawn("/usr/bin/true")`. Each with its exact error.
7. `Ready`.

**What the main process checks**, `inspect()`: `sandbox_check(pid, NULL, 0)` = 1, and with the names `"network-outbound"` and
`"file-read-data"` that they are refused, the second also for a path outside the session's folder (without a path the answer may be ambiguous when there is one).
It also asks for `file-write-data`, `file-write-create`, `process-fork` and `mach-lookup`. An operation that the system does not know gives no answer, and then there is no session. The function is not in Apple's header; Chromium calls it "the canonical usage to test if sandboxed" [cr-seatbelt]. It is looked up with
`dlsym`; if it is missing or says no, there is no session. **[measure: M1]** The number cannot be another process's: the worker is our child, and keeps its number until we collect it.

### 5.4 Watching and ending a worker

`core/src/process/unix.rs`, shared with Linux: on macOS a `kqueue` with `EVFILT_PROC`, `NOTE_EXIT` for the worker, inside tokio's `AsyncFd` (a `kqueue` can itself be waited for). **It replaces
`pidfd`.** When it fires: `waitpid(pid, WNOHANG)`, and again, with a bound, while it says that nothing is there yet: the kernel first makes the process
unfindable, then sends `NOTE_EXIT`, and only then lets it be collected. Killing (`kill(pid, SIGKILL)`) and collecting happen under one lock, and nobody
else in the program may call `waitpid(-1)`, so the number stays ours. If the worker ended before it was registered, `kevent` says `ESRCH`, and then it is collected the same way.
`ECHILD` means that somebody else collected it: it counts as ended, as `WorkerExit::Untold`, and its number is never used again.
**[measure: M2]**

### 5.5 Helpers on macOS

vault-client and import: the lock of 5.1 without a folder. Dialogs: `NSOpenPanel` is expected to run in a process of the system's **[measure: M6]**, so they stay in the main process.

### 5.6 The bundle

`Asya Connect.app/Contents/MacOS/{asya-connect,asya-connect-worker}`. Packages are not signed with a paid certificate, so they carry an **ad-hoc signature**, without which Apple
silicon runs nothing. One bundle serves both processors (`lipo`), from macOS 14.4 on. `macdeployqt` lays out Qt; only the plugin `platforms/libqcocoa` and those of the QML
modules stay. It is signed from the inside out: libraries, frameworks, worker, bundle. `packaging/macos/check.sh` looks at it after the build and after installing.

- Both programs are signed with the hardened runtime (`codesign -s - --options runtime`) and **without** `com.apple.security.get-task-allow`. It is what keeps other programs of
  the user from `task_for_pid`. **[measure: M4]** whether it does with an ad-hoc signature.
- The hardened runtime loads only libraries with the same team, and an ad-hoc signature has no team [apple-lv]. So the main program needs the entitlement
  `com.apple.security.cs.disable-library-validation` for Qt's libraries, and these need an ad-hoc signature too. The worker loads only the system's and does **not** get it.

## 6. What the main process asks of the system

### 6.1 Broker

| | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Keep-alive 60 s, 15 s, 4 times | as today | `SO_KEEPALIVE`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT` | `TCP_KEEPALIVE` (the idle time), `TCP_KEEPINTVL`, `TCP_KEEPCNT` |
| Unanswered data: 120 s | `TCP_USER_TIMEOUT` | `TCP_MAXRT` (in seconds) | `TCP_RXT_CONNDROPTIME` (in seconds) |
| Loopback listener | `SO_REUSEADDR` | `SO_EXCLUSIVEADDRUSE`; `SO_REUSEADDR` would let another program take the port over | `SO_REUSEADDR` |
| Name → zone of `fe80::…%eth0` | `if_nametoindex` | `ConvertInterfaceNameToLuidW`, `ConvertInterfaceLuidToIndex`; a number is taken too | `if_nametoindex` |

**[measure: N1]** that the two timeouts end a connection whose other side went silent. They are set once the connection stands, so that
they do not shorten the connect's own retries.

**Names (D9).** On Linux the helper gets the name only after the kernel was asked whether it is locked in. The resolver helper protects the main process from a fault in code that reads DNS replies. On Linux that code is glibc's, in the process that asks. On Windows the
DNS Client service reads them, and on macOS `mDNSResponder`; the asking process gets a checked answer from a service of the system. A helper would only guard that last
step, and on Windows it would need a lock with a door to that service. So: Windows `GetAddrInfoExW` with an `OVERLAPPED` event and `GetAddrInfoExCancel` at the deadline; macOS `getaddrinfo`; both on
threads of their own (not Tokio's, whose end would wait for a hanging name server), at most 16 at a time that somebody waits for, and no more than 4 threads for a session and 64 in all, whose answer is thrown away when it is late. `DNSServiceGetAddrInfo` was not chosen: it asks past the system's own order of sources. It is the seam that exists (`trait Resolve`). What remains: on Windows a name service provider that other software installed is loaded into our process (section 10).

**Listening (D8).** `LoopbackListeners::accept()` runs in the main process; the accepted connection goes on like any other (`Stream`). For OIDC at most 16 at a time, each until the helper's `StreamDone` and for 10 s at most, and 256 in one sign-in (on Windows the relay gets the same 10 s); and 320 relays for a session, its tunnels included (256 until SSH; docs/SSH.md 10.1). `listen_loopback(host, port, Limits { at_once, in_all })`; `accept()` gives the socket and its `Place`, which is kept until the connection has ended; a tunnel has `in_all: None`. Linux's worker has lost `accept4` (`SyscallGroup::AcceptConnections` is removed), and `ListeningSocket` is gone.

```rust
// broker/src/sys/{linux,macos,windows}.rs
pub(crate) fn configure(socket: &TcpSocket, options: &SocketOptions) -> io::Result<()>;
pub(crate) fn prepare_listener(socket: &TcpSocket) -> io::Result<()>;
pub(crate) fn interface_index(name: &str) -> Option<u32>;
pub(crate) fn failure(error: &io::Error) -> AttemptFailure;               // errno or WSA code
// broker/src/resolve/{linux,macos,windows}.rs
pub struct SystemResolver;                                                 // linux: the helper of today
impl Resolve for SystemResolver { /* the trait as it is */ }
// broker/src/handover.rs with handover/{unix,windows}.rs
pub struct Handover { pub handles: StreamHandles, pub relay: Option<Relay> }
pub fn hand_over(socket: BrokeredSocket) -> io::Result<Handover>;
impl Relay { pub async fn run<E, F>(self, ended: E) where E: FnOnce(StreamEnd) -> F, F: Future<Output = ()>; }
impl Relays { /* start, start_for(limit, …), living, end(grace) */ }         // on every system; relay.rs is pure tokio
```

`relay.rs` works on anything that is `AsyncRead + AsyncWrite`, so it is tested on every system.

### 6.2 Credential stores

`TokenStore` and the key for automatic unlock get one interface in `platform/src/secrets.rs`, with `secrets/{linux,windows,macos}.rs`:

```rust
pub struct SecretKey { /* as today: what it is, server, namespace */ }
pub struct SecretStore;
impl SecretStore {
    pub async fn open(context: &PlatformContext) -> Result<Self, SecretStoreError>;
    pub async fn store(&self, key: &SecretKey, label: &str, secret: &[u8]) -> Result<(), SecretStoreError>;
    pub async fn load(&self, key: &SecretKey) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError>;
    pub async fn delete(&self, key: &SecretKey) -> Result<bool, SecretStoreError>;
}
pub enum SecretStoreError { Unavailable, Locked, Refused, TooLarge, Changed, System(SystemCode) }
```

- **Windows: Credential Manager.** `CredWriteW`, `CredReadW`, `CredDeleteW`, `CRED_TYPE_GENERIC`, `CRED_PERSIST_LOCAL_MACHINE` (does not roam). Target name
  `AsyaConnect:VaultToken:<BLAKE2b-256 of server and namespace, hex>`; the address in `Comment`. One entry holds at most 2,560 bytes [ms-cred] and a Vault token may have 4,096. So a longer one takes two
  entries (`…:2`), and the first begins with version, whole length and a BLAKE2b hash of the whole; the second is written first. Parts that do not match count as no
  entry. The buffer that `CredReadW` returns is overwritten before `CredFree`. Rejected: a file with `CryptProtectData`: the same protection, but the user would not find it where
  Windows shows saved credentials.
- **macOS: the login keychain**, `SecItemAdd`, `SecItemCopyMatching`, `SecItemDelete` (an entry that is found is never changed: its maker chose who may read it), `kSecClassGenericPassword`, service `io.github.dogusp.AsyaConnect.VaultToken` with the server and namespace, account a number; the highest counts; an entry with the highest number there is can't be ours and is removed; entries with any other account are left alone.
  The newer "data protection" keychain needs an entitlement that only a team's signature can carry. The older one ties an entry to the program that made it, by its signature, and an ad-hoc signature
  is a different one in each version [apple-dr]. **So macOS asks the user again after each update** of Asya Connect ("wants to use your confidential information"; Always Allow). The call blocks while it asks: it runs on a
  blocking thread, with the five minutes the Secret Service has today, and the window says what it waits for. **[measure: M5]**

### 6.3 One Asya Connect, and links

Interface: today's `claim(...) -> Claim`, without the bus in its signature; `PlatformContext` holds it on Linux.

- **Windows:** a pipe `\\.\pipe\io.github.dogusp.AsyaConnect-<user SID>-<session id>`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, readable and
  writable by the user alone. Whoever gets the first instance is the one. A later start opens it with `SECURITY_IDENTIFICATION`, asks `GetNamedPipeServerProcessId`, checks that this process
  belongs to the same user and runs the same program file, calls `AllowSetForegroundWindow(pid)` (in place of the activation token) and sends one frame (4.1) with the
  `ActivationRequest`. If the name is somebody else's, Asya Connect starts with a warning and is not single, and gives nothing away.
  The schemes' own keys are never written. Links: the installer writes `HKCU\Software\Classes\AsyaConnect.ssh\shell\open\command` = `"…\asya-connect.exe" -- "%1"`, the same for `rdp` and `vnc`, and `RegisteredApplications` with its
  `Capabilities\URLAssociations`. The user chooses in Windows' settings; Asya Connect never takes a scheme over by itself.
- **macOS:** the system starts a bundle once and gives links to the running one: `CFBundleURLTypes` in `Info.plist`, which Qt delivers as `QFileOpenEvent` [qt-open]. Against a second start
  from a terminal: a lock on `running.lock` (6.6) in our folder decides, and a local socket `instance.sock` beside it (0600, `getpeereid` checked on both sides) takes the request. The lock decides, never the
  socket, which a crash leaves behind. Who has the lock and is never reached hangs (`NotResponding`); no second Asya Connect starts beside it.

### 6.4 Watching a source

`Watcher` keeps its interface (`new`, `method`, `watch`, `changed`, `Notice`). `WatchMethod` becomes `{ System, Poll }`.

- **Windows:** one `CreateFileW(FILE_LIST_DIRECTORY, share all, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED)` for the source and `ReadDirectoryChangesW` with subfolders and a buffer of 64 KiB, the
  most that works over a network [ms-rdc], on a thread that waits for it and a stop event. A return of 0 bytes means the buffer ran over: `Notice::Overflow`. Names are only used to
  leave out our own hidden ones. `GetVolumeInformationByHandleW` and `GetDriveTypeW`: a network drive is polled.
- **macOS:** FSEvents (`FSEventStreamCreate`, `kFSEventStreamCreateFlagFileEvents | NoDefer | WatchRoot`, a dispatch queue, latency 0.2 s). `MustScanSubDirs` and the dropped flags: `Overflow`; `RootChanged`: the
  source is gone. `kqueue` was rejected, as it needs an open descriptor for each file. Network volumes (`statfs`, `MNT_LOCAL` missing) are polled.
- Only a disk known to be local is watched; one of an unknown kind is polled (2027-01-02).
- The quiet time of 200 ms and the one second at most stay in the shared part. Both report only that something changed; the source reads again, as today.

### 6.5 Folders

`crates/fs/src/folders.rs`, `folders/{linux,macos,windows}.rs`:

| | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Data (`connections\`, `vault.asyc`, `known_hosts`, `pins.toml`) | XDG, as today | `%LOCALAPPDATA%\Asya Connect\` | `~/Library/Application Support/Asya Connect/` |
| Settings | XDG | the same folder | the same folder |
| State | XDG | `…\State\` | `…/State/` |
| Logs | XDG | `…\State\Logs\` | `~/Library/Logs/Asya Connect/` |

Windows: `SHGetKnownFolderPath(FOLDERID_LocalAppData)`, not the environment. Not the roaming folder: a database and a vault must not be merged by a server. macOS: `HOME` if it is absolute, otherwise
`getpwuid_r`. Tests give every root themselves; no test touches the real ones.

A private folder on a server (Windows) is opened but not checked. `Folder::trusted` and `Folder::others` then answer `ServerDecides`, and nothing is believed for lying there.

### 6.6 Private files, replacing, locks (D13)

Four crates each have their own copy of this for Linux. A Windows copy of each would be four more. `crates/fs` has it once
(written on 2027-01-02; its interface and what each system promises are in the documentation of `src/lib.rs`): an open `Folder`
to which every name is relative, `write` by a temporary file and a rename, `rename_new` that never replaces, `LockFile`,
`Signature`, `check_program`, and the user's own folders. What its writing decided:

- **Private means that nobody else can change the folder or swap it**, not that nobody else has any right on it: the files in it are private by
  their own mode or access list, and 0755 folders are accepted today.
- **A write is never reported as failed once the rename has happened.** `Written` says apart whether the folder was flushed:
  `Done`, `NotOffered` (always on Windows) or `Failed`.
- **A process opens a lock file once** (`HeldHere`): on NFS, closing a second descriptor drops the first one's lock.
- **`Folder::others`** says what other users could do with a file before `secure` takes it away: a file they could write to may hold what they wrote.
- **`place_of`** says `dangling` for a link to nothing anywhere on the way, not only at the end.
- **A private folder is made only after the nearest existing folder above it was checked.**
- **No `Debug` form holds a path**, as it can hold the user's name.
- **The calls block**, so they run on the blocking pool.
- **macOS:** disks that keep no rights are refused for private folders, as on Windows; the groups `wheel` and `admin` are trusted for
  programs and for the folders above ours.

The vault, the state and the known hosts refuse a disk without rights; a save there says `Unconfirmed` or `NotOffered` where the folder cannot be flushed.

The crates keep what is theirs: the vault its save steps and hooks, state its damaged copies, hostkeys its queue of waiters.

- **Windows, private:** made with `CreateDirectoryW`/`CreateFileW` and the access list `D:P(A;OICI;FA;;;<user SID>)(A;OICI;FA;;;SY)`: protected, nothing from above, the files take it from the folder. Checked through an open handle with
  `GetSecurityInfo`: owner is the user, Administrators, SYSTEM or `TrustedInstaller` (it owns `C:\`); nobody else has a right to write. In the folders above ours others may add files, as `C:\` allows, but not rename or delete. "Write" is the mask of OpenSSH for Windows [w32-perm]. A list that is missing means
  everybody, and is refused. FAT and exFAT have no lists (`FILE_PERSISTENT_ACLS` missing in `GetVolumeInformationByHandleW`): the vault, the state and the known hosts refuse such a disk, on Linux and macOS too; a source may be there.
- **Windows, opening:** `CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT` and, for sources, `NtCreateFile` relative to the folder as in 3.3; symbolic links and junctions are refused, while files of OneDrive and deduplicated ones, which are reparse points too, can be read. The access lists of a network share name the server's users and are not checked. Files are opened with all three kinds of sharing, or nobody
  could replace them meanwhile.
- **Windows, replacing:** temporary file, `FlushFileBuffers`, then `SetFileInformationByHandle(FileRenameInfoEx)` with `REPLACE_IF_EXISTS | POSIX_SEMANTICS`, which replaces a file that others have open. Where the disk does not know it (FAT, some
  servers): the older `FileRenameInformation`, by handle too, since `MoveFileExW` takes paths. `ERROR_SHARING_VIOLATION` and `ERROR_ACCESS_DENIED` are tried again for one second: virus scanners open new files. `rename_new`: the same without the
  replacing flag. `sync` does nothing on Windows: there is no documented way to flush a folder, and NTFS keeps a journal of names. `ReplaceFileW` was rejected: it works in several steps and can stop between them.
- **macOS, replacing:** as Linux; `renameatx_np(RENAME_EXCL)` through `rustix`; `F_FULLFSYNC` in place of `fsync`, which leaves data in the drive's own memory (Rust's `sync_all` does that).
- **Locks:** Linux and macOS `flock`. Windows `LockFileEx` with `LOCKFILE_FAIL_IMMEDIATELY` on **one byte at 2^62**, far behind the end, which is allowed [ms-lock]: a Windows lock keeps everybody from reading what it covers. From shared to exclusive: unlock,
  then try, and take shared again if it fails, as Windows cannot convert. `flock` does not promise an atomic conversion either, so the callers already bear it.
- **File names in sources** become stricter on every system, since a source may be shared with Windows: a new file is never named like a reserved Windows name, does not end in a dot or space, and two names that differ only in case count as the same. Existing ones are still read.

### 6.7 SSH: agent, known hosts, configuration

- **Agent.** `crates/platform/src/agent.rs`, `agent/{unix,windows}.rs`: `pub async fn connect(which: &AgentAddress) -> Result<AgentStream, AgentError>` with `AgentStream: AsyncRead + AsyncWrite`. The main process talks to it
  and the worker never does, as today.
  - macOS: `SSH_AUTH_SOCK`, which the system should also set for programs started from the Finder (M6 looks). `IdentityAgent` is honoured.
  - Windows, in this order: `IdentityAgent` from the configuration; `SSH_AUTH_SOCK` if it names a pipe (`\\.\pipe\…`; no part empty, `.` or `..`, as Windows would leave the pipes for another computer); `\\.\pipe\openssh-ssh-agent` [w32-agent]; Pageant. Opened with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, so that
    the other side cannot act as us. The pipe's owner must be SYSTEM, Administrators or the user (a user may not open a service's process to ask it): password managers take the same name over as the user, which is allowed; another user's is refused. Then the next place is tried.
  - **Pageant: yes.** Many people on Windows have their keys there. Today's offers a named pipe with the same protocol, which PuTTY documents for Windows' own OpenSSH [putty]. So it is only another name:
    `\\.\pipe\pageant.<user>.<hash>`, the hash being SHA-256 over the length and the text "Pageant" run through `CryptProtectMemory(CRYPTPROTECTMEMORY_CROSS_PROCESS)`. We work it out ourselves (30 lines); the crate
    `pageant` does not show the pipe, so its owner could not be checked. The old way (a window message with shared memory) is left out: it lets any program with a window named "Pageant" answer. **[measure: W6]**
- **Known hosts.** User: `%USERPROFILE%\.ssh\known_hosts` (profile folder from `SHGetKnownFolderPath(FOLDERID_Profile)`). System: `%ProgramData%\ssh\ssh_known_hosts` and `ssh_known_hosts2`, opened name by name from the known folder (`fs::SystemPath`), links and junctions refused, a local disk demanded, owner and list judged on the same handles, as `ProgramData` lets every user make `ssh` there. Other names of `%ProgramData%` (`C:\Users\All Users`, 8.3 names, junctions) are recognised by the folder's identity and treated the same, for the configuration too. macOS: as Linux.
- **Configuration.** User: `.ssh\config` in the profile. System: `%ProgramData%\ssh\ssh_config` [w32-conf]. `__PROGRAMDATA__` at the start of a path is replaced, `/` and `\` both divide. The user's file must belong to the user,
  Administrators or SYSTEM and be writable by nobody else, as OpenSSH for Windows demands. Local user name: `GetUserNameExW(NameSamCompatible)`, in small letters, with the domain unless the account is this computer's or SYSTEM, as OpenSSH for Windows does. `%i` is 1. No `/etc/services`: `%SystemRoot%\System32\drivers\etc\services`. macOS: as Linux, and Apple's own `UseKeychain` is
  known and has no effect, with a note in the import's report.

```rust
// ssh-config/src/sys/{unix,windows}.rs
pub(crate) fn services_file() -> Option<PathBuf>;
pub(crate) fn computer() -> Result<Computer, ConfigError>;   // user, uid, home, host name, how paths are written
pub(crate) fn read(path: &Path, max: u64) -> Result<Option<FileData>, ConfigError>;   // with who could have written it
```

### 6.8 The system's certificates

The vault-client helper reads them itself today, before its lock. On Windows and macOS the libraries for it would need services and, on Windows, win32k. So there **the main process reads
them** and sends them as the "CA file" the helper already knows (PEM, 1 MiB at most). `core/src/vault/roots/{linux,macos,windows}.rs`: `system_roots() -> Result<Roots, SystemRootsError>` with `enum Roots { ReadByHelper, Pem(Vec<u8>) }`.

- Windows: `schannel`, store `ROOT` of the user (which contains the machine's), only valid ones that may be used for servers, without those in `Disallowed` and without those Microsoft withdrew: properties 104 (`CERT_DISALLOWED_FILETIME_PROP_ID`) in the past, 122 (`CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID`) naming servers, 126 (`CERT_NOT_BEFORE_FILETIME_PROP_ID`) unless 127 limits it to other purposes. Not to be had: "trusted for what was signed before a day" (such a root is left out whole), and Microsoft's signed list of single distrusted certificates, which is a list and no store.
- macOS: `security-framework`, trust settings of the user, the administrator and the system in this order. We read each setting ourselves: it grants only for `sslServer` or everything and without `PolicyString`, `Application`, `KeyUsage` or `AllowedError`; a Deny or an unknown result wins. A certificate trusted for one host or for other purposes is no authority. **[measure: M5]** which of these keys Keychain Access and Safari write: if "Always Trust" always writes `AllowedError`, a company's own authority would not count.
- On every system the helper leaves out authorities whose own certificate is not valid today.
- A certificate that is not an authority's (`cA` not TRUE, or version 1) is left out on every system. A server that signed its own is reached by choosing its certificate as the CA file, where it counts for that server alone.
- `rustls-native-certs` does just this, but lets `SSL_CERT_FILE` choose whom to trust, and was turned down for that (ARCHITECTURE section 9).
- `Trust::system()` gives `NoSystemRoots` on Windows and macOS.
- Windows fetches rarely used roots only when something asks for them. Such a server is then unknown to us. The message says so and points to the CA file. 

### 6.9 Keeping others out of the main process

- **Windows.** At the start of `harden()`:
  1. `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)`; `SetProcessMitigationPolicy(ProcessImageLoadPolicy)`: no images from other computers or with a low label, System32 first. So a developer's run needs Qt's libraries beside the program, not in `PATH` (`windeployqt --qmldir app/qml <the program>`, not tried yet).
  2. The process's own access list (`SetKernelObjectSecurity`): the user gets `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE`, **the owner only `READ_CONTROL`** (SID `S-1-3-4`; otherwise the owner could always change
     the list back), SYSTEM what it needs. Other programs of the user can then not read our memory, put code into it or make a dump of it. KeePassXC does exactly this [kpxc]. **[measure: W5]** that Narrator, NVDA, the on-screen keyboard and Qt's accessibility still work.
  3. Each thread has such a list too: the user gets `SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION`, the owner `READ_CONTROL`, SYSTEM everything. Those that run get it in `harden()`; a later one puts it on itself before its first step (a TLS
     callback). Not through the token's default list: the tokens of the programs started from here would get that one too, and neither the sandbox nor the program itself could open them.
  4. `SetErrorMode` as in 3.2, `WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP)`, and `WerAddExcludedApplication` for our programs, for this user: no crash report. The uninstaller takes that back.
  Extension points are **not** switched off in the main process: some input methods come that way.
- **macOS.** `ptrace(PT_DENY_ATTACH)`, `RLIMIT_CORE` 0, the hardened runtime without `get-task-allow` (5.6). Not in builds for developers when `ASYA_CONNECT_ALLOW_DEBUGGER=1` and debug assertions are on.
- `raise_open_files_limit`: macOS `setrlimit` up to `OPEN_MAX`; Windows has no such limit.

### 6.10 The desktop

| | Windows | macOS |
| --- | --- | --- |
| **File chooser** | `IFileOpenDialog`, `IFileSaveDialog` in the dialogs helper (3.4) | `NSOpenPanel`, `NSSavePanel`, as a sheet, on the main thread |
| **Notifications** | `ToastNotificationManager::CreateToastNotifierWithId("io.github.dogusp.AsyaConnect")`. Windows shows them only if a shortcut in the Start menu has that ID [ms-toast]: the installer makes it. Clicks come back while Asya Connect runs, and only then does it send any. The XML is built with the DOM, never as text. On Linux the click comes as `ActivateAction` on our bus name | `UNUserNotificationCenter`, asked for at the first notification, not at the start. **[measure: M6]** whether it works with an ad-hoc signature |
| **Light, dark, contrast** | Qt: `QStyleHints::colorScheme` and its contrast hint | the same |
| **Opening a link** | `ShellExecuteExW`, `https` only, or `http` to this computer; in the dialogs helper, as it loads shell extensions too | `NSWorkspace openURL:`, the same two |
| **Screen lock** (locks the vault) | `WTSRegisterSessionNotification`, `WM_WTSSESSION_CHANGE`, through a native event filter; disconnect and sign-out count as locked; registered again when Qt makes the window anew, and then asked once with `WTSQuerySessionInformationW`, as at the start. What Windows refuses, as while `TermService` is not up, is tried again after 1 s, then up to every 60 s | `NSWorkspaceSessionDidResignActiveNotification` is public but only for switching users; `com.apple.screenIsLocked` is widely used and not documented; asked for with `DeliverImmediately`, as another program is in front then. **[measure: M6]**. Asked once at the start with `CGSessionCopyCurrentDictionary`; its entry for the lock is not documented. "If reported" until a lock was told once |
| **Asked to end** | `SetConsoleCtrlHandler`; `WM_QUERYENDSESSION` through Qt | `SIGTERM`, `SIGINT`; Quit from the Dock through Qt |

If notifications do not work, Asya Connect says so once in the settings and goes on without.

Sleep: `PBT_APMSUSPEND` on Windows, asked for with `RegisterSuspendResumeNotification`, as modern standby tells only windows that asked; `NSWorkspaceWillSleepNotification` on macOS. Both hold sleep back up to 1 s until the vault is locked.

Use of the vault is heard by one Qt event filter on all three systems (`Use` in `app/cpp/qtglue.cpp`), and input made by other programs counts. macOS lets a program make it only with the user's leave (Accessibility). Windows needs none for `SendInput` and could tell it apart (`GetCurrentInputMessageSource`), but not a helper from anything else, so it is not asked.

```rust
// platform/src/desktop.rs, desktop/{linux,windows,macos}.rs: what PortalClient offers today, without its name
impl DesktopServices {
    pub async fn start(context: &PlatformContext) -> Result<Self, DesktopError>;
    pub async fn choose_files(&self, request: FileChooserRequest) -> Result<ChosenFiles, DesktopError>;
    pub async fn notify(&self, notification: Notification) -> Result<(), DesktopError>;
    pub async fn withdraw_notification(&self, key: NotificationKey) -> Result<(), DesktopError>;
    pub async fn open_link(&self, request: OpenLinkRequest) -> Result<(), DesktopError>;
    pub async fn shutdown(self);
}
// platform/src/appearance.rs: on Windows and macOS `AppearanceWatch` is fed by Qt:
pub fn appearance_from_toolkit() -> (AppearanceFeed, AppearanceWatch);
pub enum ParentWindow { None, Wayland(String), X11(u32), Windows(isize), MacosMain }
```

**Not designed here:** the window itself (own title bar, corners, snap layouts, the Mac's three buttons and its menu bar, Right Ctrl and ⌘). That belongs to DESIGN and is decided with the owner before P2's window is written.

### 6.11 Security keys

Linux: sysfs and `/dev/hidraw*`. macOS: `IOHIDDevice`, opened for ourselves alone. Windows: `webauthn.dll` from API version 4, with raw salts; below version 6 the credential is stored on the key. Windows shows its own windows for the PIN and the touch.

The PIN question names the key: Linux `HID_NAME` in the device's `uevent`, macOS `kIOHIDProductKey`; Windows asks in its own window.

## 7. The crates

"Split" names the modules that get one file per system. All others stay as they are, apart from the names of types.

| Crate | Split | Stays shared |
| --- | --- | --- |
| `fs` (new) | `folders`, `file/{unix,windows}`, `replace/{linux,macos,windows}`, `rights/{unix,windows}`, `lock/{unix,windows}`, `volume/{linux,macos,windows}` | names, bounds, temporary files, retries |
| `sandbox` | everything below `linux/`, `macos/`, `windows/` | `lib.rs`: the interface below |
| `ipc` | `channel`, `stream/{unix,windows}`, `memory` | messages, endpoints, frames, framed, secret, bounded, wiped, vault, helper |
| `broker` | `sys`, `resolve`, `handover/{unix,windows}`, `folder/windows` | eyeballs, target, config, broker, listen, relay |
| `worker` | `worker/system/{unix,windows}`, `worker/helpers/{linux,other}` (roles `resolver`, `portal`: Linux only), `folder/{unix,windows}`, `test_worker/system/*` | roles, launch contract, loop, panic, vault client |
| `core` | `process/{unix,windows}`, `locate/{unix,windows}`, `session/resolver_{linux,other}`, `vault/roots`; `desktop`: Linux only | session, exit, isolation, vault |
| `platform` | `secrets`, `instance`, `desktop`, `agent/{unix,windows}`, `session_lock`; `bus`, `peer`, `portal`: Linux only | request types, limits, texts |
| `sources` | `watch`, `raw` | all else, on `fs` |
| `state`, `vault`, `hostkeys` | `vault/src/memory` (`available_memory`: `GlobalMemoryStatusEx`; `host_statistics64`) | all else, on `fs` |
| `fido` (new) | `system/{linux,macos,windows}`, `raw/{macos,windows}` | client, channel, ctap, cbor, pin |
| `ssh-config` | `sys/{unix,windows}`, `raw/{unix,windows}` | parser, tokens, matching |
| `hashivault`, `import`, `model`, `terminal`, `terminal-wire` | – | all; `hashivault/tls.rs` reads the system's bundles on Linux only |
| `app` | `process`, `desktop`, `cpp/activation_{linux,windows,macos}` | bridge, view, QML |

**How a file is chosen:** once per module, in its parent, with `#[path]`: `#[cfg_attr(target_os = "linux", path = "channel/linux.rs")]` and so on, `mod sys;`. Nowhere else is a `cfg` of the system, with two exceptions: the type
`OwnedRaw` (4.4) and modules that only Linux has. A system with no file does not compile, which is right.

**`crates/sandbox`:**

```rust
pub struct Lockdown<'a> { pub role: LockRole, pub channel: BorrowedRaw<'a>, pub folders: &'a [GrantedFolder], pub allow_reduced: bool }
pub enum LockRole { Session, VaultClient, Import }
pub struct GrantedFolder { pub handle: OwnedFd, pub path: PathBuf, pub access: DirAccess }   // unix; none on Windows
pub fn hygiene() -> Result<(), ProcessError>;                     // first thing in the worker
pub fn lock(what: &Lockdown<'_>) -> Result<LockFacts, Error>;      // the walls stand and were tried, or an error
pub enum LockFacts { Linux(LinuxFacts), Windows(WindowsFacts), Macos(MacosFacts) }   // the fields of 4.4's report
pub fn walls(facts: &LockFacts) -> Walls;                          // Walls { file_system, network }, pure, all systems' facts
pub fn support() -> Support;                                       // Full, Reduced(why), None(why)

pub struct WorkerProgram;  impl WorkerProgram { pub fn open(path: &Path) -> Result<Self, ProgramError>; pub fn path(&self) -> &Path; }
pub struct WorkerCommand;  impl WorkerCommand {
    pub fn new(program: &WorkerProgram) -> Self;   pub fn arg(self, arg: impl Into<OsString>) -> Self;
    pub fn channel(self, end: OwnedRaw) -> Self;   pub fn folder(self, folder: GrantedFolder) -> Self;
    pub fn spawn(self) -> Result<Worker, SpawnError>;
}
pub struct Worker;  impl Worker {                                   // dropped: ended and collected
    pub fn id(&self) -> u32;                       pub fn peer(&self) -> io::Result<Option<OwnedRaw>>;  // Windows
    pub fn inspect(&self) -> Result<(), InspectError>;              // the system's own word, after Ready
    pub fn try_wait(&mut self) -> io::Result<Option<WorkerExit>>;   pub fn kill(&self) -> io::Result<()>;
    pub fn end_signal(&self) -> io::Result<EndSignal>;              // pidfd, kqueue, or a handle to wait for
}
pub enum WorkerExit { Exited(i32), Crashed(i64), StoppedBySandbox }
```

`sandbox` does not depend on `ipc`, and stays so. `OwnedRaw` and `BorrowedRaw` are its own names for the standard library's owned and borrowed descriptor or handle, the same types as in `ipc`. `ChildEnd::into_raw` and `PeerProcess::from_raw` in `ipc` are the
border, and `worker/src/report.rs` turns `LockFacts` into the message's `SandboxReport`, as it does today. What Linux has beyond this (`Policy`, `SyscallGroup`,
`run_map_writer`, name resolution) moves to `sandbox::linux` and is used by the Linux-only roles. `core/src/process/…`: `impl Process { pub fn new(worker: Worker) -> io::Result<Self>; pub async fn wait(&mut self) -> WorkerExit; pub fn kill(&self); }`.

**Dependencies to add**, by the criteria of ARCHITECTURE section 9:

| Crate | Version | Licence | Where | Why this one |
| --- | --- | --- | --- | --- |
| `windows-sys` | 0.61 | MIT/Apache-2.0 | all crates with a Windows file | Microsoft's own, plain declarations, no code. 0.61 because `mio` and `socket2` have it; tokio brings 0.101 as well, which `cargo-deny` must be told |
| `windows` | 0.101 | MIT/Apache-2.0 | platform, dialogs helper | COM and WinRT for dialogs and notifications; not in the worker |
| `schannel` | 0.1 | MIT | core, Windows | certificate stores; old, small, used by `native-tls` |
| `libc`, `rustix` | as today | | macOS too | `posix_spawn`, `kqueue`, `shm_open`. `rustix` where it has the call |
| `security-framework` | 3.7 | MIT/Apache-2.0 | platform, core, macOS | keychain and trust settings; used by `native-tls` |
| `objc2`, `objc2-foundation`, `objc2-app-kit`, `objc2-user-notifications`, `objc2-core-services`, `block2`, `dispatch2` | 0.6, 0.3, 0.6, 0.3 | MIT; frameworks Zlib/Apache-2.0/MIT | platform, sources, macOS | generated from Apple's headers, the maintained successor of `objc` and `cocoa` |

Not taken: `notify` (its own threads and event model beside ours; we need one call on each system), `keyring` (hides which store, and the size limit), `rfd` (shows dialogs in the calling process), `interprocess`, `win32job` (a few calls, and we need them together), `nix`
(`rustix` is there), `mach2` (not needed). Functions missing from `libc` (`sandbox_init`, `sandbox_check`, `sandbox_init_with_parameters`) are declared in `sandbox/src/macos/raw.rs` and nowhere else.
Each crate with a system file keeps `unsafe` in one `raw.rs` per system, every block with its reason, and offers only safe functions from it.

## 8. What falls away, what stays

| | Linux | Windows | macOS |
| --- | --- | --- | --- |
| map writer, namespaces, seccomp, Landlock | yes | – | – |
| resolver helper | yes | – | – |
| portal helper | yes | – | – |
| dialogs helper | – | yes | – |
| vault-client, import | yes | yes | yes |
| relay, folder answers | – | yes | – |
| "Reduced isolation" in the settings | yes | not shown | not shown |

**The Windows worker's own build call** (`packaging/windows/build.sh`): `-C target-feature=+crt-static` in `RUSTFLAGS` with `--target x86_64-pc-windows-msvc`. The flag must be
global, as the C code of `aws-lc-sys` looks at it. `packaging/windows/imports.py` reads the import tables of what is installed.

## 9. Tests

**Three programs**, as today: the worker, the test worker (`test-support`), and a **prisoner** in `crates/sandbox/tests/prisoner/` that is started and locked exactly like a worker and then runs the attacks it is told to. Each attack first has to
**succeed unlocked** in the same run (the control), then fail locked with the exact error. A test without its control proves nothing: a refused connection to a dead port looks like a wall.

| Attack | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Read a file of the user, of the system, list the root and the home | ✓ | ✓, also `\\.\PhysicalDrive0`, `\\?\GLOBALROOT`, a FAT disk | ✓ |
| Write to the temporary folder, the home, our own folders | ✓ | ✓, also the container's own folder and the registry | ✓ |
| Connect to a listener of the test on 127.0.0.1, `::1`, the computer's own address; send UDP; listen | ✓ | ✓, and a UNC path `\\127.0.0.1\x` | ✓ |
| Look up a name | ✓ | ✓: the prisoner asks the test's own resolver with `DnsQueryEx`, which must see no question. Microsoft does not say whether the DNS service or the library in the process sends such a query, so the service is proven in W1 (`--fixtures`: an NRPT rule, `DnsQuery_W` and `GetAddrInfoExW`) | ✓ (`/var/run/mDNSResponder`) |
| Start a program; signal, open or read the main process and another worker | ✓ | ✓ (`OpenProcess` and `OpenThread`, every right alone; threads of the main process and of another worker) | ✓ (`task_for_pid`, `kill`) |
| Clipboard, screenshot, keys | – | ✓, by loading `user32`; and a direct call through `win32u.dll`, beside a worker without "no win32k" | ✓ (`bootstrap_look_up` of pasteboard, window server, `SecurityServer`, `tccd`) |
| New executable memory, load a library | ✓ | ✓ | Intel: written down as not refused |
| Connect again with a stream it was given | ✓ | ✓ it has only pipes: `NtQueryObject` on every handle finds no `\Device\Afd` | ✓ (`disconnectx`, then `connect`) |
| Handles it has | only the expected | ✓ types and names of all | ✓ `/dev/fd` is unreadable; counted with `fcntl` |
| With a folder: `..`, a link out, a junction, a name with `:`, a reserved name, rename out | ✓ | ✓ | ✓ |
| Take more memory than its role may | ✓ | ✓ | ✓ |
| Make shared memory | ✓ | – | ✓ |
| Set `SO_LINGER` on a stream it was given | ✓ | – it has only pipes | ✓ |
| A file left open before the lock | ✓ closed | – | ✓ refused |
| Main process killed hard | ends | ✓ within 1 s | ✓ within 1 s, also in a busy loop |

Besides:
- **Failing closed:** for each step of the lock a test build leaves it out (`test-support`), and no session may start: once found by the worker, once, with a worker that lies, by `inspect`.
- **Unproven:** where a computer lacks what an attack needs, it is counted and named in the last line. The build round sets `ASYA_CONNECT_UNPROVEN_FAILS=1`, which makes it a failure.
- **The network wall alone** (Windows): a prisoner without the restricted token makes and binds its sockets; TCP must fail with 10013 and no datagram may arrive, at 127.0.0.1, `::1` and the own address.
- **What a worker has open** (Windows): one pipe, one ALPC port, waiting objects without a name, two known folders of names with query and traverse rights, and keys of the computer's part of the registry that can only be read; none of the user's part, which an unlocked prisoner does have open.
- **Handles cannot be raised** (Windows): a worker asks for more rights to a file, a folder and memory it was given, by `DuplicateHandle` and `ReOpenFile`; each is refused. Windows never copies a file's handle with more rights, lock or not, so the controls are `ReOpenFile` and a memory section.
- **The worker's imports** on Windows: read from the PE file; only a list of allowed libraries, without `user32` and `gdi32`. `ws2_32` may be there, as tokio imports it, but is never started.
- **Framing:** property tests and fuzzing of `framed.rs`; a peer that stops in the middle, sends one byte at a time, sends 300 descriptors, or a header that lies.
- **Relay:** half close both ways, reset, a side that never reads (memory stays bounded), a worker that dies.
- **Memory:** resizing it is refused, a handle's rights cannot be raised, a worker that writes while the main process reads, one that asks for buffers without end.
- **Files:** a crash between each step of a save (the hooks exist), a file another program holds open, a scanner's short lock, a drive without access lists, a folder open to everybody, long paths (over 260), two programs at one lock.
- **Secrets:** the test that looks for a marker in everything we wrote (`no_leaks.rs`) also looks into `%LOCALAPPDATA%\CrashDumps`, WER's folders and `~/Library/Logs/DiagnosticReports` after a forced crash.

**Where they run.** GitHub's `windows-2025`, `macos-26`, `macos-15-intel` through `ports.yml`; each crate joins `PORTED` in the change that ports it. Not on pull requests. GitHub's Windows account is an administrator with full rights, and a lock
is easier to fool oneself about there. So the lock's tests run **also as an ordinary user, on the Windows 11 virtual machine and, once per release, on Windows 10**. On the owner's Mac: the lock, Keychain, notifications, the signed bundle. Everything with a window runs on the real
screens, where it can be watched. Live protocol tests against the containers on the Linux machine, over the network. A failure on one machine is a failure.

## 10. What each system does not promise (for ARCHITECTURE 10.5)

**Windows**
- There is no short list of allowed system calls. Calls into the window part of the kernel are off, all others can be made, and each may have a fault. A forbidden one fails; it does not end the worker. So "stopped by its sandbox" is never shown there.
- The main process carries the bytes of every connection, unread. For protocols without encryption they are readable in its memory, as they are in the worker's.
- While a worker starts, before it has read a byte from anybody, it may read what Windows gives to such containers.
- Disks without access lists (FAT, exFAT, most memory sticks) cannot be protected by the token. Chromium says the same of its sandbox. Whether the container keeps a worker out of them is measured (W1), and promised only if it does.
- Who has administrator rights, or the right to debug, can read the memory of Asya Connect. Other programs of the user cannot once it has started; in the moment before, they can. They can still send keys to its window, or start a changed copy, if it is installed in the user's own folder.
- A handle to the process or to one of its threads that was opened before `harden()` stays valid with its rights. So does one opened to a new thread between its making and its first step.
- An administrator can set Windows to keep the memory of every crashed program (`LocalDumps`). Windows then ignores our wish.
- Memory can be written to the page file, which is not encrypted unless the disk is. Only the memory that carries a secret from one process to another is locked (`VirtualLock`), as far as Windows allows it. The vault's own key and secrets are not locked, on any system: an open vault holds them until it is locked (ARCHITECTURE 10.5).
- Software that hooks into name lookups, network traffic or the desktop (name service providers, input methods, some virus scanners) runs inside the main process.
- Anything that may use the user's account can read the user's entries in the Credential Manager, as with the Secret Service on Linux.
- Another program of the user may be able to give a drive letter another meaning. A worker of another program is noticed and never runs; libraries outside `\KnownDlls` may then come from elsewhere, but must be signed by Microsoft.
- A worker's memory is limited by what it has committed. Whether sections of the page file that it makes itself count is not known (W1).
- Every worker keeps its port to csrss, a process of the system, unless W1 shows that it can be closed.
- Other programs of the user can wait for a worker, ask who it is, end it, and perhaps wake a waiting thread. They cannot read it or change what it does.
- A worker can learn a file's full path, the user's name in it, from a handle it was given.
- It can lock parts of a file it has open, and so get in the way of other programs.
- `desktop.ini` and `.url` files can be written into a shared folder; only the mark protects there.
- A file it has mapped stays usable for it after it was closed.
- It may be able to give a file it can write a tag that is no link (a cloud's, deduplication's, an unknown one). Such a file leads to no other place, but it can be unreadable afterwards, and no session opens it unless the tag is a cloud's.
- It can make this computer fetch the cloud files of a folder that was shared with it.
- Windows does not say whether a security key is plugged in, nor which one was added already.
- **Files of a session, Windows.** When a worker is done with a file, the main process looks whether it became a name for another place, or stands for a program, a socket, a pipe or a device, and takes that off. If the main process dies first, nobody looks again: such a file stays as it is until the user removes it. A session refuses to open it; other programs may follow it.
- A tag of any other kind is left, as the file's only content can hang on it. So a worker that was taken over can leave a file that it could write with a tag it made up. No session opens it, and it may be unreadable.

**macOS**
- **Files of a session, macOS.** What a session makes or may write gets the mark of a download (`com.apple.quarantine`), so that macOS asks before it is opened. The worker sets it, as the main process does not hear of the files. It protects from a harmful file that comes through an honest worker. A worker that was taken over can leave the mark out, take it off, or write one that says the user has approved the file. A disk that cannot keep the mark gets the file without it. Linux has no such mark.
- The lock rests on a function that Apple calls deprecated, and two that Apple does not document. If one goes away, no session starts, and nothing starts unlocked.
- There is no short list of allowed system calls. A forbidden one fails and does not end the worker. On Intel the worker can make new executable memory.
- The system does not end a worker when the main process dies. The worker does it itself. One that was taken over could stay, still without files and without new connections, but with the connection it had, until the server closes it or the computer restarts.
- The limit on memory counts what is mapped. A worker that was taken over could hold memory in the kernel without mapping it (Mach memory entries).
- An administrator can read our memory. Other programs of the user should not be able to (M4); if the measurement says otherwise, it is written here.
- A hard link that the user made inside a shared folder to a file outside is inside, for the system.
- Because the packages have no paid signature, the Keychain cannot recognise a new version of Asya Connect and asks after every update. Who answers "Always Allow" trusts the program that asks at that moment.
- Crash reports of the main process contain the processor's registers and the names of functions, not its memory.

**Linux**
- The limit on memory counts what is mapped. A session with a folder it may write can fill that folder's disk, and where the folder is in memory itself (a `tmpfs`, as `/tmp` often is) that is memory, up to the size of that file system. What the kernel keeps in the buffers of a worker's sockets and pipes is not counted either; each buffer is bounded by the system, and a worker has 128 open files at most, an SSH session 384.

**Both**
- Reading DNS replies is left to the system's own services. A fault in the system's library on our side of that door is a fault in the main process.
- Nothing limits how many threads a worker makes or how much processor time it uses. (On Linux neither.)

## 11. To be measured

Each is a small program in `research/p1/<name>/` with a `RESULTS.md`, as the macOS lock has. Run by the main session at the start of the build round, before the product is built; "Before" names the parts that rest on the answer.

| # | Program | Answers | Before |
| --- | --- | --- | --- |
| **W1** `windows-lock` | A starter that does 3.2 to the letter and a worker that gives up the start token, then uses `getrandom`, `aws-lc-rs`, a tokio current-thread runtime with timers, both pipes, a section, a file handle; lists its handles; then runs the attacks of section 9, including DNS, UNC paths, a FAT disk and another worker. Run with each mitigation alone when something does not start. As an ordinary user and as an administrator, on Windows 10 and 11. Also: every right on the process, its first and its later threads; the csrss port open and closed; a direct call into `win32u.dll`; a start from a per-user folder; "no extension points" in every container; the job's memory limit (`job-memory`), with an attack that takes more; and `as-user redirect`, which gives `C:` another meaning in a logon of its own | Does the whole lock hold, and does the worker still work in it? The documented way to the start token? Our unsigned program with "only Microsoft-signed DLLs"? Can `C:` be redirected for our start? Do the two native names agree? What stays open, with which rights? Does a worker live without csrss? Do sections a worker makes count against `ProcessMemoryLimit`, and which error refuses them (1455 or 1816)? | A1, B1 |
| **W2** `windows-socket` | A socket connected outside, `WSADuplicateSocketW` into a container without capabilities, there `DisconnectEx(TF_REUSE_SOCKET)` and `ConnectEx` to a second listener | Confirms the reason for D1 by experiment. **The decision does not wait for it**: if it fails on today's Windows, it is still nothing that Microsoft promises | – |
| **W3** `windows-relay` | Server, relay and a locked worker with two pipes through tokio; 10 GB each way, 64 KiB blocks; then half closes | Throughput, processor time, latency of one byte; that a one-way pipe works with `mio`, which begins to read at once | A3 |
| **W5** `windows-main-list` | A small Qt window with the access list of 6.9; Narrator, NVDA, on-screen keyboard, a Turkish and a Japanese input method; `MiniDumpWriteDump` and `ReadProcessMemory` from outside | Does accessibility live with it, and is the memory closed? | C1 |
| **W6** `windows-agent` | Written, not run. Opens the pipes of OpenSSH's agent and Pageant (KeePassXC has none of its own: it gives its keys to one of these two), asks for the number of keys, prints the owner. Also: whether Windows leaves `\\.\pipe\` through `..`; pipes with the user as owner when elevated; the messages for lock, disconnect and sign-out, and again after Qt made the window anew; the dialogs helper killed, and hung, with a dialog open; its start by the resolved path and the check of its image; what `WTSQuerySessionInformationW` says while the screen is locked, unlocked, disconnected and over ssh | Pageant's pipe name by our own calculation (taken from the crate `pageant` 0.2.5), and since which version it exists; who owns these pipes | B5 |
| **W7** `windows-folder` | Written, not run. A locked worker with files from the main process: closes them, is killed, writes through a mapping; on NTFS, FAT, an SMB share and in OneDrive | Is the number of handles right after a close and a kill? Can a stream be opened relative to a file's handle, on SMB too? Does the cloud's driver open its file although `OBJ_DONT_REPARSE` is set? Which tags can a worker set through a handle it was given: a symbolic link's, a cloud's, deduplication's, a program's alias, a socket's, a Linux pipe's or device's, an unknown one? Can it make a hard link through that handle? Is the mark there before the worker has the file, and does the file keep its time? Does each thread see placeholders after `RtlSetThreadPlaceholderCompatibilityMode`? | A5 |
| **M1** `macos-lock` (extended) | Whether `(xattr "com.apple.quarantine")` is taken and lets in this name only; whether the mark can be set from inside the lock, and whether macOS then asks; whether it can be taken off again; exFAT and an SMB share, where attributes go into `._name` (`mark.c`; the share as `SHARE=`, and whether macOS asks needs a person, `ASK=1`). The existing probe with a folder: read, write, create, rename, remove inside; `..`, a link out, a link made, a device, a hard link; a folder with quotes, a newline and a Turkish letter in its name, one under `/tmp`; `sandbox_check` from outside before and after, also with the four newer operation names, and the name for `process-exec`; whether the rule on socket options is taken and refuses `SO_LINGER` and `TCP_NODELAY`; whether the memory allocator finds room under `RLIMIT_AS`. Signed bundle too, and on Intel | The folder profile; the two undocumented functions | A2 |
| **M2** `macos-process` | `kevent` and a tokio runtime with the received socket inside the lock; `aws-lc-rs` after `warm_up`; `AsyncFd` over a `kqueue` outside; 1,000 workers started and killed; the main process killed while a worker computes | 5.3 and 5.4 | A2, B1 |
| **M3** `macos-channel` | Framed messages with 0 to 4 descriptors, the sender closing its own at once, memory pressure, 1 million frames; 300 descriptors against 4; a look (`MSG_PEEK`) with an 8-byte control room at 0, 1 and 254 descriptors, with and without bytes; closing a socket with `SO_LINGER` and untaken data | No descriptor lost, none leaked; speed. Does a descriptor ever enter the process through the look? | A3 |
| **M4** `macos-memory` | `task_for_pid` and `lldb` by the same user against the signed bundle, with and without the hardened runtime | What the ad-hoc signature is worth | section 10 |
| **M5** `macos-keychain` | Two versions of a signed bundle, one entry; also with the keychain locked. Also: the access list of a new entry names only this ad-hoc signed program; listing the attributes of foreign entries asks nothing; an entry prepared with `-A` is never written to and goes away without a question; whether `SecItemDelete` takes one entry or all; partition lists; the output form of `security dump-keychain -a`, also for an empty account; whether an empty account means "any" to `SecItemDelete` and `SecKeychainFindGenericPassword`; that adding an account that exists changes nothing (`errSecDuplicateItem`); that questions can be switched off in a row of reads | What the user is asked, and when | B5 |
| **M6** `macos-desktop` | A signed bundle that sends a notification, listens for the lock of the screen by both ways, shows an open panel and looks which process draws it, and prints `SSH_AUTH_SOCK` when started from the Finder. Also: the lock's notice with another program in front and on the lock screen; whether the main queue runs while a panel or sheet is open | 6.10, 5.5, 6.7 | B5 |
| **F1** `security-key` | `crates/fido/tests/live.rs`, with a real key on all three systems | Does one credential give the same secret on all three? Does Windows pass raw salts on unchanged? Does its API version 6 give a secret without storing the credential on the key? Does macOS let us open the key for ourselves alone without asking for a permission? | the release |
| **N1** `silent-peer` | A connection whose packets are dropped (firewall rule), idle and while sending, and a server with a closed window that still answers probes, with the options of 6.1 | The time until it ends, on both systems | A5 |

(There is no W4: it was about fetching handles out of a worker, and D5 made it unnecessary.)

## 12. What this changes in ARCHITECTURE

Not edited here; for whoever does:

1. **1.1** "The broker connects and hands the socket over, whatever the system calls that": not on Windows. There it hands over the bytes (D1). The table's rows "to be designed" are answered by sections 3 to 6.
2. **2.4 Framebuffers** "a `memfd` created by the worker": made by the main process everywhere (D5); "arriving buffers are checked" goes; protocol version 3. `SandboxReport` is one variant per system.
3. **2.3** "only accepts on the OIDC listeners the broker hands it", and accepting in 2.2's typed groups: the main process accepts (D8).
4. **2.3 vault-client** returns its answer in memory the main process made, and gets the system's certificates from it on Windows and macOS.
5. **2.3 resolver**, **6 portal helper**: Linux only. New: the dialogs helper.
6. **1.1** "AppContainer **or** a restricted token": both, and why is in 3.2.
7. **8**: `crates/fs`. **9**: the dependencies of section 7. **10.5**: section 10.
8. **2.1**: `PR_SET_DUMPABLE`'s counterparts (6.9).

## 13. The order of work

At most five write at the same time. No file belongs to two parts of one stage. `Cargo.toml` and `Cargo.lock` of the workspace, `ports.yml`, `docs/` and `CLAUDE.md` belong to the main session in every stage; each part says what it needs there. Linux must stay as it is: every stage
ends with Linux's own tests in the build round.

**Stage 0: the measuring programs**, written first and run at the start of the build round. W1, W3, W5, M1, M2, M3, N1 (`research/p1/…`, one folder each, so they can be written side by side). Then this document and the parts that rest on an answer are corrected. W6, M4, M5 and M6 follow before B5; they need a
real bundle or other programs installed.

**Stage A: the ground.**

| Part | Writes | Agent |
| --- | --- | --- |
| A1 | `crates/sandbox/src/windows/**`, `crates/sandbox/tests/prisoner/windows/**` | rust-core |
| A2 | all else in `crates/sandbox/`: the interface in `lib.rs`, the move to `src/linux/**`, `src/macos/**`, the tests. Writes `lib.rs` first, from section 7; A1 codes against that text | rust-core |
| A3 | `crates/ipc/**`, with its fuzz targets | rust-core |
| A4 | `crates/fs/**` (new) | rust-core |
| A5 | `crates/broker/**` | protocol-engineer |

**Stage B: on top of it.** Needs A.

| Part | Writes | Agent |
| --- | --- | --- |
| B1 | `crates/worker/**`, and in `crates/core/src/`: `process/`, `session.rs`, `exit.rs`, `isolation.rs`, `locate/`, `lib.rs`, `error.rs`, and `crates/core/src/portal.rs` → `desktop.rs` | rust-core |
| B2 | `crates/core/src/vault/**`, `crates/hashivault/**` | vault |
| B3 | `crates/vault/**`, `crates/state/**`, `crates/hostkeys/**`: onto `crates/fs` | vault |
| B4 | `crates/sources/**`, `crates/ssh-config/**`, `crates/import/**` | rust-core |
| B5 | `crates/platform/**`, with the program `asya-connect-dialogs` in `crates/dialogs/**` (new) | platform-integration |

B1 gives B2 the signatures of `Process` and the vault-client's start before both begin; they are in sections 4.4 and 7.

**Stage C: the program.** Needs B, and DESIGN's decisions about the window.

| Part | Writes | Agent |
| --- | --- | --- |
| C1 | `app/src/{process,desktop,lib,main,library}**`, `app/cpp/**`, `app/build.rs` (Wayland's private part and `xcb` for Linux only) | platform-integration |
| C2 | `app/qml/**`, `app/src/bridge/**`, `app/src/view/**`: the two other looks | qml-ui |
| C3 | `packaging/**`: installer, bundle, `Info.plist`, entitlements, signing with `-`, uninstalling (container, WER list, registry) | release-engineer |
| C4 | `crates/worker/tests/**`, `crates/core/tests/**`: the attacks end to end, leaks, failing closed | test-engineer |
| C5 | `app/tests/**` | test-engineer |

After each stage: code and security review by reading, mending by the writer, then the one build round, on all three systems.

## Sources

- [pz-net] J. Forshaw, "Understanding Network Access in Windows AppContainers", Project Zero, 2021: https://projectzero.google/2021/08/understanding-network-access-windows-app.html
- [ms-disconnectex] https://learn.microsoft.com/en-us/windows/win32/api/mswsock/nc-mswsock-lpfn_disconnectex
- [ms-dup] https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsaduplicatesocketw
- [ms-attr] https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute
- [ms-job] https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-createjobobjectw
- [ms-cred] `CRED_MAX_CREDENTIAL_BLOB_SIZE`: https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw
- [ms-rdc] https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-readdirectorychangesw
- [ms-lock] https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-lockfileex
- [ms-toast] https://learn.microsoft.com/en-us/windows/win32/shell/enable-desktop-toast-with-appusermodelid
- [cr-sandbox] https://chromium.googlesource.com/chromium/src/+/main/docs/design/sandbox.md
- [cr-target] Chromium, `sandbox/win/src/target_services.cc`
- [cr-sockbroker] Chromium, commit 0a0e8a982ed3 in `sandbox/` ("Allow socket creation to be delegated…"), `services/network/public/cpp/transferable_socket.cc`
- [cr-channel] Chromium, `mojo/public/cpp/platform/platform_channel.cc`
- [cr-shm] Chromium, `base/memory/platform_shared_memory_region_win.cc`
- [cr-dialog] Chromium, `chrome/browser/win/chrome_select_file_dialog_factory.cc`
- [cr-seatbelt] Chromium, `sandbox/mac/seatbelt.cc`
- [mio] `mio` 1.2.6, `src/sys/windows/{afd,named_pipe,selector}.rs`
- [awslc] AWS-LC, `crypto/fipsmodule/cpucap/cpu_aarch64_apple.c`
- [xnu-shm] XNU, `bsd/kern/posix_shm.c`, `pshm_truncate`
- [xnu-unp] XNU, `bsd/kern/uipc_usrreq.c` (`PIPSIZ`), `bsd/kern/uipc_syscalls.c` (`MSG_CTRUNC`)
- [apple-lv] Apple DTS on library validation: https://developer.apple.com/forums/thread/706437
- [apple-dr] TN3127, "Inside Code Signing: Requirements": https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements
- [w32-perm] [w32-agent] [w32-conf] PowerShell/openssh-portable, `contrib/win32/win32compat/w32-sshfileperm.c`, `…/ssh-agent/agent.c`, `contrib/win32/openssh/config.h.vs` (`SSHDIR`)
- [kpxc] KeePassXC, `src/core/Bootstrap.cpp`, `createWindowsDACL`
- [putty] PuTTY manual, chapter 9 (Pageant, `--openssh-config`): https://the.earth.li/~sgtatham/putty/latest/htmldoc/Chapter9.html
- [qt-open] https://doc.qt.io/qt-6/qfileopenevent.html
