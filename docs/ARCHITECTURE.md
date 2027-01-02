# Asya Connect architecture

How Asya Connect is built and why. This is the plan every change follows; a change that needs a
different plan changes this document first. Decisions carry their date; the measurements behind
them are in `research/m0/`, each with a `RESULTS.md` that says how to reproduce it.

## 1. What Asya Connect is

One window that keeps remote connections (SSH, RDP, VNC) in folders, opens them in tabs, and keeps
their credentials safe; native on Linux, Windows and macOS, the same product on every system,
distribution and desktop. The look and behaviour are in `docs/DESIGN.md`; the order of work is in
`docs/ROADMAP.md`.

Three properties shape everything below, in this order:

1. **No credential leaks**, whatever a server, a shared folder or an imported file does.
2. **A hostile server cannot reach beyond its own session**: not the vault, not the user's files,
   not other sessions.
3. **It feels native and immediate**: keys go to the remote side, screens are smooth, nothing
   blocks the window.

### 1.1 Linux, Windows and macOS (the owner, 2026-12-30)

All three are in the first release. **Everything below this section was designed and written for Linux
and is not ported yet**: Asya Connect has not run on Windows or macOS. This section says what holds for the
port; each part's own section gains its Windows and macOS side when that part is designed.

- **One interface per thing a system does in its own way**, in the crate it belongs to, with one file per
  system behind it. The logic above names no system and has no `cfg`.
- **The three properties above hold on every system.** A session's process is confined everywhere, and a
  session that cannot be confined does not start. The locks are not equal: what one does not promise is
  written in section 10.5.
- **The worker still opens no connection of its own.** The broker connects and hands the socket over,
  whatever the system calls that.
- **The port comes before the protocols**, so that SSH, RDP and VNC are written once, on the finished
  layer.

| What | Linux (written) | Windows | macOS |
| --- | --- | --- | --- |
| Confining a worker | Landlock, seccomp, namespaces | AppContainer without capabilities, a restricted token that is allowed nothing, a job and the mitigations | Seatbelt, by a profile of our own |
| Starting it, its messages and the server's connection | `clone3`, `SOCK_SEQPACKET`, `SCM_RIGHTS` | `CreateProcessAsUserW`, a pair of pipes, a relay in the main process | `posix_spawn`, a stream socket with our framing, `SCM_RIGHTS` |
| Screens | sealed `memfd` | a section of the page file | POSIX shared memory, its name removed at once |
| Keeping others out of the main process | `PR_SET_DUMPABLE` 0 | an access list of its own for it and each of its threads, safe library folders, no crash reports with its heap | `PT_DENY_ATTACH`, no core dumps, the package's hardened runtime |
| The vault's key and the Vault token | Secret Service | Credential Manager | Keychain |
| SSH agent | the socket of `SSH_AUTH_SOCK` | OpenSSH's named pipe | the socket of `SSH_AUTH_SOCK` |
| File chooser, notifications, light and dark, links | portals, through the portal helper | the system's own | the system's own |
| One Asya Connect | the name on the session bus | the first pipe of a name made of user and session | a locked file and a socket in our own folder |
| Folders and private files | XDG, modes | `%LOCALAPPDATA%`, access lists | `~/Library`, modes |
| Changes in a source | inotify, polling where it doesn't work | `ReadDirectoryChangesW`, polling where it doesn't work | File System Events, polling where it doesn't work |

**The macOS lock (measured 2027-01-02, `research/p1/macos-lock/`):** `sandbox_init` with a profile of our
own that denies everything by default, taken by the worker itself before it reads anything. Apple calls the
function deprecated, and macOS 27 kills a program built with the newest SDK that asks for Apple's own profile
"pure computation"; our own profile holds with the old and the new SDK, with a socket and shared memory handed
over afterwards. If Apple takes the function away one day, no worker starts there, and the tests say so.

## 2. Processes

```
                         ┌───────────────────────────── main process: Asya Connect ─────────────────────────────┐
 Secret Service ◄─D-Bus─►│  interface (draws, reports input)                                                   │
 portals        ◄─D-Bus─►│  core: sources · vault · credential resolution · known hosts · settings · sessions  │
 ssh-agent      ◄─unix──►│  broker: opens sockets, files and folders for workers; signs for SSH auth           │
                         └──────┬──────────────────────┬───────────────────────────┬────────────────────────────┘
                     socketpair │ + fds          socketpair │ + fds               socketpair │ + fds
                         ┌──────▼──────┐        ┌──────▼──────┐              ┌───────▼────────┐
  remote server ◄─TCP───►│ session     │  ...   │ session     │              │ helper:        │◄─HTTPS─► HashiCorp Vault
  (fd from broker)       │ worker      │        │ worker      │              │ vault-client / │          / OpenBao
                         │ (one per    │        │             │              │ import         │
                         │  session)   │        │             │              │                │
                         └─────────────┘        └─────────────┘              └────────────────┘
                       confined: Landlock + seccomp + no_new_privs (+ namespaces where available)
```

### 2.1 The main process

Holds the interface and the core. It owns everything worth stealing (the unlocked vault, the
HashiCorp Vault token, the known-hosts store, the user's files) and therefore **parses nothing a
server wrote**: no protocol, no terminal output, no image codec, no HTTP response from a remote
system. What it does parse:

- the user's own settings and local state;
- **source files**, which may come from a shared folder others can write: parsed with bounds by a
  memory-safe parser (`toml`), size-limited, fuzzed, and shown as plain text (DESIGN principle 7);
- **messages from workers**, which are treated as hostile (a worker may be compromised by its
  server): a bounded, versioned decoder, fuzzed (section 4).
- **one structure a server wrote: its SSH host key or host certificate**, forwarded by the worker,
  because trusting it means checking it against the user's known hosts and certificate
  authorities, which a confined worker must not hold (2026-12-22). It is decoded by `ssh-key`
  under fixed bounds (32 KiB, 256 principals), the CA signature verified over the exact bytes
  received, and fuzzed (`ssh_cert_parse`);
- **what a security key answers** (2027-01-02, `crates/fido`, Linux and macOS; on Windows the system's
  own service reads it): HID reports and small CBOR maps, read by our own bounded decoder without
  `unsafe`, fuzzed (`fido_answers`). A helper would be a second process that holds the PIN and the
  secret that opens the vault, and would protect neither.

It disables core dumps and ptrace attachment (`PR_SET_DUMPABLE` 0) **at start, before it reads any
secret, and never turns them back on**: a tracer that attached while a process was dumpable, or a
`/proc/<pid>/mem` descriptor opened then, keeps its access after dumpable is cleared (shown by the
review of `crates/sandbox`). It keeps secrets in zeroising types (`zeroize`, `secrecy`).

The first thing `main` does (`app/src/process/`, one file per system), before any thread starts or any argument is
read: `PR_SET_DUMPABLE` 0 and `RLIMIT_CORE` 0/0 (Asya Connect does not start if either fails). On
Windows it restricts where libraries come from, gives the process its own access list and keeps its
heap out of crash reports; on macOS it refuses debuggers and core dumps. There too it does not start
if one of these fails, except for Windows' list of programs without crash reports, which is only a
warning. The
launcher's activation token (`XDG_ACTIVATION_TOKEN`, `DESKTOP_STARTUP_ID`) is read and removed
from the environment while the process still has one thread, and the environment is never
written after that. Before the runtime starts, the soft `RLIMIT_NOFILE` is raised to the hard
limit (a source folder tree and many sessions need descriptors; every worker sets its own lower
limit, and a proxy command gets back the one from before). SIGTERM and SIGINT take the same path as closing the window, so later starts wait from that
moment. The single-instance name is released only after the sources have ended, so the next start reads
what this one wrote, and the vault is closed before: beside the sources, in the same 4 seconds (Windows gives 5 at a
sign-out). The protection of threads on Windows has a gap between a thread's making and its first step; a
program of the user can hit it, but needs it for nothing it could not do anyway
(`app/src/process/windows.rs`). A signal that arrives before the window is
created ends Asya Connect without showing it, and one that arrives while it is being created closes
it as soon as it is shown.

### 2.2 Session workers

One process per session (`asya-connect-worker`, a separate executable started with `clone3` and
`execve`, so it gets a fresh address space and ASLR layout, never a `fork` of the main process). A
worker runs the protocol (SSH with its terminal, SFTP and tunnels; RDP; VNC), decodes everything the
server sends and produces only: terminal grids and damage, framebuffer damage in shared memory, file
transfer progress, and typed events.

It is confined **before it reads a single byte from the network**:

- `no_new_privs`, all capabilities dropped, `PR_SET_DUMPABLE` 0, core dumps off, every fd closed
  except the ones it was given (`close_range`);
- **Landlock** (newer ABIs used when present; ABI 4 is the full wall on its own, older ABIs only
  together with the namespaces below): no file system access at all, except
  a folder the user explicitly shared with the session (RDP drive redirection), handed over as a
  directory fd and allowed by path. An SSH session has no folder: the main process opens each file of
  a transfer and hands over that one (docs/SSH.md 9.2). No TCP bind or connect; abstract
  Unix sockets and signals scoped (ABI 6);
- **seccomp-bpf** allow-list (built with `seccompiler`): no `socket`, `connect`, `bind`, `open`
  of new paths outside Landlock's rules, `ptrace`, `process_vm_*`, `execve`, `mount`, `bpf`,
  `userfaultfd`, `io_uring`, keyring calls; violations kill the process (`SECCOMP_RET_KILL_PROCESS`)
  and the main process reports "the session was stopped by its sandbox";
- where unprivileged user namespaces are available (not inside Flatpak): new user, mount, IPC,
  UTS, cgroup and network namespaces (no interfaces) and an empty root, as a second wall.

A worker **opens no connections of its own**. The broker in the main process resolves the name,
connects (to the server itself, to an HTTP or SOCKS proxy, or to the RD Gateway) and hands the
connection over: on Linux and macOS the socket (`SCM_RIGHTS`), on Windows two pipes, with a relay in
the main process that carries the bytes and never looks at one (docs/PORT.md 3.1). What a proxy or
a gateway says is read by the worker alone, which speaks that protocol too (2027-01-02): the main
process parses nothing that came from outside, a proxy's answer included. Each
jump host has a worker of its own (2027-01-02, docs/SSH.md 6.1): it opens a channel to the next one, and
the main process carries the bytes, unread, to that one's worker. A jump host that takes its worker over
sees the next connection only encrypted. Tabs that take the same way share its workers.
Listening sockets for local tunnels are opened by the broker and stay in the main process, which
accepts a bounded number of connections and hands each over (2027-01-02); connections a remote
tunnel needs to make on this computer are opened by the broker on request, only to the targets
the user configured for that connection.
A `ProxyCommand` is a child of the main process, run without a shell after approval and not confined:
it is the user's own program (docs/SSH.md 6.2).

The broker also carries ways (jump hosts, proxy commands, displays), at most 320 relays and ways for a
session, and runs the approved proxy command.

**The broker** (`crates/broker`, 2026-12-22) connects by Happy Eyeballs v2 (RFC 8305): AAAA and
A looked up in parallel through the system resolver (`getaddrinfo`, so `/etc/hosts`, nsswitch and
systemd-resolved apply), on Linux each family in its own short-lived resolver helper process
(section 2.3), killed when the lookup is cancelled or times out. It
says when it has locked itself in; the main process then asks the kernel, as for every worker, and only
after that sends the name, so a helper that is not locked in is ended and never learns it. On Windows (`GetAddrInfoExW`) and
macOS (`getaddrinfo`) a service of the system reads the DNS replies, so no helper stands between
(docs/PORT.md 6.1). At most 16 lookups at a time (no
`AI_ADDRCONFIG`, which breaks `localhost` on machines without a global
address), a 50 ms resolution delay, IPv6 first with the families interleaved, a 250 ms delay
between attempts. Timeouts: 10 s to resolve, 15 s to connect (the DESIGN's "timed out after
15 s"); the connect timeout is one value for all connections in Settings, 5 to 120 s, never per
connection (2026-12-22: above 120 s Linux's own SYN retries have given up). At most 16
addresses per family; addresses that are not one host (`0.0.0.0`, `::`,
multicast, broadcast: how DNS blockers answer) are never connected to. Host names are checked
before resolving: dotted-quad IPv4 only (shorthands such as `127.1` that the C library would read
as addresses are refused), IPv6 with a zone only where a zone means something (link-local, and
required there), IPv4-mapped answers treated as the IPv4 address they carry, the deprecated
IPv4-compatible form refused, names by RFC 1035/1123 (compared case-insensitively, without a final
dot), internationalised
names in their `xn--` form. The socket handed over is close-on-exec, blocking, `TCP_NODELAY`,
IPv6 sockets `IPV6_V6ONLY`, with keep-alive (60 s idle, 15 s interval, 4 probes) and `TCP_USER_TIMEOUT` 120 s, so a vanished
server is noticed in two minutes whether the session is idle or sending (Windows and macOS by their
own options, measured in N1). The broker's socket type
cannot be read or written: the main process never touches server data. The error says what
was tried, per address: refused, timed out, no route, name not found, and how long it waited.

How it is built (`crates/sandbox`, 2026-12-22):

- **Spawning**: the main process starts the worker with `clone3` (`CLONE_PIDFD |
  CLONE_CLEAR_SIGHAND`) and `execveat` on the pinned program; between the two the child makes
  only raw system calls on prepared data (where `clone3` answers `ENOSYS`, as under Flatpak's filter, and only
  then, `clone` with `CLONE_PIDFD` is used; every signal is blocked before the copy, and a handler that can't be
  reset in the child ends the start): no allocation and no C library function, because a
  raw clone of a threaded process can inherit a lock another thread held (glibc 2.44's
  `sigaction` takes the abort lock that `fork` and `posix_spawn` hold, and a worker started then
  hung for ever; a test starts 400 workers while other threads spawn programs). It resets every
  signal handler with `rt_sigaction`, clears the mask, closes every descriptor it is not given,
  sets `no_new_privs` and runs the worker with only the environment it was given. The pidfd
  rules out PID reuse; on macOS a `kqueue` and on Windows the process's handle take its place.
- **Inside Flatpak** the namespace wall cannot be built. Landlock, seccomp, `no_new_privs`, dropped
  capabilities and the limits remain. With Landlock below ABI 4 (Linux before 6.7) a session does not start
  unless the user allowed reduced isolation.
- **Not dumpable first, namespaces after.** The worker clears `PR_SET_DUMPABLE` before anything
  else and refuses to go on if it is already being traced (`TracerPid`). A user namespace created
  before `execve` would make the namespace the owner of the worker's memory, and one created while
  the worker is still dumpable opens a window in which Yama lets any program of the user attach;
  an attachment, or a `/proc/<pid>/mem` descriptor opened in that window, survives the later
  `PR_SET_DUMPABLE` 0. Both were found by the security reviews and proven (30 of 30 workers
  seized in the second case), and the tests now attach from an unrelated process during
  confinement and after it and must always be refused.
- **Namespaces inside the worker**: a non-dumpable process cannot write its own ID maps, and a
  forked helper that turned dumpable to write them was a copy of the worker's memory any program
  of the user could read (shown by the review). So the still single-threaded worker forks a child
  that, using raw system calls only and still non-dumpable, executes the worker program afresh in
  its map-writer role; that fresh image, holding nothing of the worker, creates the user
  namespace, writes `setgroups deny` and identity ID maps, and sends the namespace back as a
  descriptor. The worker checks it (a user namespace, owned by the user, whose parent is the
  worker's own; its ID maps exactly the worker's one user and group), joins it with `setns`,
  checks its identity, and only then makes mount, IPC,
  network, UTS and cgroup namespaces. The worker waits at most 5 s for the writer, then kills it
and reaps it if it can (a writer held by another program's tracer stays a harmless zombie). The worker's
  memory stays owned by the original namespace throughout. No PID namespace: a worker can neither fork, signal others
  nor read `/proc`, and PID 1 would change how it dies. The worker uses the namespace's
  capabilities once: host name `asya-connect`, a new `tmpfs` root holding only the allowed folders,
  each bound in (`open_tree` with `AT_RECURSIVE`, checked to be the same directory,
  `nosuid,nodev,noexec`, read-only when the folder is) at `/0`, `/1`…, `pivot_root`, the old root
  detached, the root made read-only, and the folders reopened from inside, so `..` ends at the
  empty root. Then it drops every capability, the bounding set included.
- **Order inside the worker**: one thread only, not dumpable and no core dumps, not traced,
  folders are directories (any other kept directory descriptor is refused), close every other
  descriptor, namespaces, `no_new_privs`, `RLIMIT_NOFILE` 128, and 384 for an SSH session, whose
  tunnels may have 256 connections (it also caps descriptors in flight
  through `SCM_RIGHTS`, 10.5), `RLIMIT_AS` at the size it has and what its role may take (4 GiB for a session,
  1 GiB for a helper; the arithmetic is in `crates/sandbox/src/memory.rs`; where the user's own
  hard limit is lower than that, the worker does not lock itself in and says so), the isolation decision, capability drop, Landlock (best effort up to ABI
  10), seccomp last. A failed namespace step is recorded, not fatal. **Full** isolation needs a
  file-system wall (Landlock, or the empty root with every folder bound) and a network wall
  (Landlock ABI 4, or the empty network namespace); otherwise the session is Reduced and starts
  only if the user allowed that. The rule is one pure function (`Walls::from_facts`); the worker
  reports facts (Landlock ABI, which namespace steps succeeded), never a verdict, and the main
  process applies the same function to them, so the two sides cannot disagree.
- **What the main process checks from outside** (2027-01-02): the worker has more seccomp filters than
  the main process (`Seccomp_filters`; inside Flatpak every process inherits one, with
  `no_new_privs`), `no_new_privs`, no tracer, and a limit on its memory that
  is no higher than its largest size so far (`VmPeak`) and what its role may take, so that a limit
  inherited from the user's shell, or a helper locked in as a session, does not pass. A kernel before 5.9 does not
  count filters; there a worker is refused if the main process is filtered itself. Landlock and the
  namespaces cannot be seen from outside; the filter is installed after them.
- **Folders are allowed by directory descriptor**, not by path, so they stay reachable after
  `pivot_root`. Read-only is read file and read folder; read-write adds writing, creating,
  removing and renaming files; never executing, symlinks, device nodes, fifos or sockets.
- **seccomp** is two filters stacked: a compatibility filter (`clone3` and `openat2` answer
  `ENOSYS` so the C library falls back to calls whose arguments can be checked; `openat` answers
  `EACCES` when no folder is allowed) and the allow-list, default `KILL_PROCESS`, with argument
  filters: `clone` only with thread flags, **no `PROT_EXEC` at all** (all code is mapped before
  confinement), no `memfd_create` (such memory is not counted by `RLIMIT_AS`; the main process
  makes everything that is shared), `fallocate` only with mode 0,
  `madvise` except `MADV_REMOVE`, `mlock` and `munlock` (russh locks the pages of its secrets), no file created with an execute, setuid or setgid bit
  (`openat` with `O_CREAT`/`O_TMPFILE`, `fchmod`), `futex` only wait and wake (no PI or requeue),
  `getsockopt`/`setsockopt` only for listed (level, option) pairs (`SO_LINGER` is left out on purpose:
  with it a worker could make the main process's `close` of a shared socket wait), short allow-lists for `fcntl`,
  `ioctl` and `prctl`, signals only to the worker itself, `prlimit` read-only, `sendto` without
  an address, `socketpair` only as a Unix stream pair (Tokio's signal driver makes one per
  process when its runtime starts; tokio's `signal` or `process` feature compiles it in, and
  Cargo turns those on for every crate built together with one that asks: the interface asks
  for `signal`, zbus's `tokio` feature in `crates/platform` for `process`; so a worker must
  survive it however it was built, and the sandbox, worker and broker tests build with it on
  purpose), and no send or receive call (`sendto`, `sendmsg`, `sendmmsg`, `recvfrom`,
  `recvmsg`, `recvmmsg`) with `MSG_OOB`: out-of-band data on a Unix stream is the kernel code
  behind CVE-2025-38236, exploited from Chrome's renderer sandbox, whose fix is the same rule;
  on TCP it is urgent data, which nothing of ours sends or reads (no `MSG_OOB` in our code,
  Tokio or mio; a call that used it would be killed in the tests). A golden test fixes the
  allow-list and each rule's conditions per architecture (x86_64 run in CI, aarch64 built in
  CI). Extra calls a session kind needs come as typed groups (folder files, socket options), never as hand-edited lists.
- `sendmsg`'s destination is not filtered, so a worker could address datagrams anywhere on a UDP
  socket: the broker never hands a worker a UDP socket unless Landlock ABI 10 (UDP rules) is
  enforced.
- An empty root alone would not be a wall for a folder: a directory descriptor opened before
  `pivot_root` still reaches its parents through `..` (found by the security review). That is why
  folders are bound into the new root and reopened from inside; the tests walk `..` with
  Landlock deliberately off and end at the empty root.
- `PR_SET_PDEATHSIG` is not used (it fires when the spawning thread exits); a worker exits when
  its IPC channel closes. Minimum kernel: 5.11 to spawn a worker at all (`CLONE_CLEAR_SIGHAND`,
  `CLOSE_RANGE_CLOEXEC`), 5.12 for the namespace wall (`mount_setattr`), 6.7 for Landlock ABI 4.

**The life of a worker** (`crates/worker`, `crates/core`, 2026-12-22). The main process finds
`asya-connect-worker` by its own absolute path (`/proc/self/exe`), never through `PATH`: a directory
set by the packager at build time, next to the `asya-connect` binary, then
`../libexec/asya-connect/`. It opens the file once at start (`O_PATH`), checks that it and every
folder above it are owned by root or the user and writable by no one else (as OpenSSH's
`StrictModes`; the one exception is a sticky folder of root's, such as `/tmp`, where an AppImage mounts itself:
the entry right below it must belong to root or the user and be no link, and a FUSE mount there must have been
made by root or the user, by `user_id` in `mountinfo`), and starts every worker from that descriptor (`execveat`): a program replaced later
by a new file (as package updates do) is never run by this Asya Connect; the descriptor fixes the
file, not its contents, so an in-place rewrite by its owner would be. Inside Flatpak
only the user is mapped, so root's files in a system-wide installation show the kernel's overflow owner
(65534). That owner is accepted only if `/proc/self/uid_map` does not map it, and only for the program and the
folders above it that are on the same mount as `/proc/self/exe`, which must have that owner too, where that
mount is read-only. Whoever installed those files installed the running program as well. Nothing that others may
write is accepted. The folders above the mount point must be root's or the user's; in bubblewrap that is `/`
alone, which belongs to the user. The
session manager in `core` spawns it with an empty environment and only its IPC channel
(descriptor 3), the role on its command line (`session`, `resolver` for the resolver helper
of 2.3, or `portal` for the portal helper of 6, which share the executable). The worker's first
act is to read its role, which takes no input but its own command line; then `RLIMIT_CORE` 0
and, for every role but `portal` (which must stay dumpable, section 6), `PR_SET_DUMPABLE` 0. A
bad role or argument ends it before it touches descriptor 3. It reads nothing but the handshake before it confines itself, then reports `Ready`
with facts, not a verdict: the Landlock ABI enforced, whether seccomp is on, and which namespace
steps succeeded (with the failing step and errno). The core decides with the same
`Walls::from_facts` (no seccomp, or Reduced when the user did not allow it, ends the session),
then checks the kernel's own view in `/proc/<pid>/status` (`Seccomp 2`, `NoNewPrivs 1`,
`TracerPid 0`) and ends a worker whose report disagrees; the result is the isolation shown in the
session header. No socket or credential is sent to a worker before `Ready`. Unless the user
allowed reduced isolation, a probe runs first and no process starts on a kernel that cannot give
full isolation. Timeouts: 5 s for the handshake and for `Ready`; a ping every 10 s, answered
within 10 s or the worker is killed; on close, 2 s to end by itself, then `SIGKILL` through the
pidfd (macOS: to a process not collected yet; Windows: `TerminateProcess`); a timeout may not exceed one hour. The worker runs one current-thread runtime (confinement needs one thread; RDP's codecs may
revisit this) and exits when its channel closes. A panic sends a `Fatal` report naming only the
place, never the message, and ends with exit 101; before the lock a panic is seen by the exit status
alone. Exits are classified for the interface: ended,
failed (with its code), stopped by its sandbox (`SIGSYS`), crashed (any other signal, including
a `SIGKILL` Asya Connect did not send, such as the OOM killer's), killed by Asya Connect. Test-only
behaviours (a forbidden call, a hang, a panic, a lying report) live in a separate program,
`asya-connect-test-worker`, built only for the tests; the shipped `asya-connect-worker` has no test
role with any features, and CI checks the release binary for the test program's marker string.

The main process starts every worker and helper through one interface (`core/src/process.rs`,
2027-01-02). A process gets a connection, a credential or memory only after two things agree: its own
report of its lock, and what the system says of it (`Worker::inspect`). If either is missing, it is
ended.

On Windows the main process keeps the socket, makes it non-blocking, and copies. A session has at
most 320 such relays (256 connections of tunnels, 32 of X11, the server, and room). It owns them, and they end with it: what the worker wrote last has 2 s to be
taken. `localhost` and every name below it are this computer's two loopback addresses and are never
looked up (RFC 6761 section 6.3). On macOS a lookup can't be stopped, so a session has at most 4
lookup threads, and all together 64.

If the kernel cannot give both walls (for example neither Landlock ABI 4 nor user namespaces, or
a folder that could be bound into the empty root only with Landlock missing), sessions do not
start and Settings →
Security says why; the user can allow reduced isolation (seccomp alone) explicitly, and every
session window then says so in its header.

`asya-connect --check-isolation`, and Check in Settings → Security, start a session's process the same way,
without a connection, folder or credential, and say what it achieved (`crates/core/src/check.rs`). If it is
refused, a second one that may run with reduced isolation is started only to name the missing walls. Exit
status: 0 full, 3 reduced, 1 no session can start. The packages' trials require 0.

### 2.3 Helpers

Short-lived confined processes with the same sandbox, for the other untrusted parsing:

- **import**: reads `~/.ssh/config`, `.rdp` files, Remmina, mRemoteNG and Remote Desktop Manager
  exports, CSV (file fds from the file chooser portal), returns validated connection records;
  secrets found in them go straight to the vault through the main process (section 3.3: the
  library, its bounds, the handling of secrets and the planned messages);
- **resolver** (2026-12-22; Linux only): turns a host name into addresses with the system resolver
  (`getaddrinfo`), so DNS replies and the NSS modules of `nsswitch.conf` are parsed and loaded
  outside the main process; glibc's resolver has had exploitable bugs (CVE-2015-7547). It needs
  the network for DNS, so it gets no namespaces; instead it loads the NSS modules named on the
  `hosts:` line of `nsswitch.conf` before confining itself, then Landlock allows only reading the
  resolver's files (`/etc/hosts`, `nsswitch.conf`, `resolv.conf`, `host.conf`, `gai.conf`,
  `mdns.allow`), connecting to the Unix sockets of systemd-resolved, nscd and Avahi (ABI 9;
  below it, Unix sockets are refused and glibc falls back to DNS), TCP and UDP to port 53 (and
  UDP to port 0, which glibc uses to sort addresses), and seccomp allows only the socket families
  and types a lookup uses (`NETLINK_ROUTE` the only netlink). It cannot limit which server's port
  53 is reached, nor UDP below ABI 10. It always has a file wall and never runs with reduced
  isolation: without Landlock it gets a user and mount namespace whose empty root holds only the
  resolver's files (the host network kept), and where neither exists it does not run and names
  do not resolve (addresses typed as numbers still connect). Below Landlock ABI 4 (TCP) and 10
  (UDP) its network is not limited: it can reach any port of any host, services on this computer
  included, though it can read nothing worth sending. An exploited resolver can still read
  `/etc/hosts` and the resolver files, list interface addresses, routes and neighbours through
  `NETLINK_ROUTE`, send TCP and UDP to port 53 and UDP to port 0 of any host, bind abstract Unix
  names while it lives and test whether any path exists. One lookup per family, at most 16 addresses each, at most 16
  helpers at a time, killed and reaped when the lookup is cancelled or times out. An NSS module
  outside the ones tested (sss, winbind, libvirt) may need calls the filter refuses; the lookup
  then fails and says so;
- **vault-client**: talks to HashiCorp Vault / OpenBao over HTTPS (socket from the broker, TLS
  in the helper), parses its JSON. It receives the Vault token for one request through a one-shot
  fd and returns the one secret or certificate asked for; it keeps nothing between requests and
  is started for each one. No file opens in it (every `open` answers `EACCES`), it makes no
  socket of its own, and during an OIDC sign-in it is given each of the browser's connections by the
  main process, which listens and accepts. Its library is
  `crates/hashivault`; the role, its messages and the main process's checks are in section 4.5.

### 2.4 Inter-process messages

`crates/ipc`, the same on the three systems but for one file per system behind each of its parts.
Written 2027-01-02; docs/PORT.md section 4 has the reasons. **Protocol version 4** (docs/SSH.md 3.1):
`Protocol` in both directions carries the bytes of a session's own protocol (at most 60 KiB,
`crates/ssh-wire` for SSH), to the worker with at most one secret or file beside it; `TookSecret`
acknowledges a secret, which the main process keeps until then; `Stream` says its kind. A file beside a
message is checked on arrival: a regular file on Linux and macOS, a disk file on Windows.

- **One channel per worker, one message per packet, at most 64 KiB.** Bulk data never goes through
  messages.

  | | Linux | macOS | Windows |
  | --- | --- | --- | --- |
  | Channel | `socketpair(SOCK_SEQPACKET)` | `socketpair(SOCK_STREAM)` | a duplex byte pipe whose other end we opened ourselves |
  | A packet's end | the kernel's | our frame | our frame |
  | Handles | `SCM_RIGHTS` | `SCM_RIGHTS` on the frame's first byte | duplicated into the worker, their numbers in the frame |
  | The worker finds it | on descriptor 3 | on descriptor 3 | by its number (`--channel=`) |

  The frame is 8 bytes (`0xA5C0`, the number of handles, 0, the payload's length), on Windows the
  handles' numbers, then the payload. Its reader is pure code, checks before it allocates, never
  reads past the frame it is in, and stays broken after an error; it is fuzzed on every system
  (`ipc_framed`).
- **Encoding**: `serde` + `postcard`, one `enum` per direction, with the protocol version checked in
  the first message. Every variable-length field has a stated maximum, enforced while decoding.
  Decoders are fuzzed (`cargo fuzz`) in both directions.
- **Handles go to the worker only.** The main process makes everything that is shared, with a size
  it knows, and hands it over; a packet with a handle from a worker is refused, on Linux and
  macOS before the kernel puts it into the process (on macOS the main process looks with `MSG_PEEK`
  before each read), and on Windows its numbers are never looked at. Each message type
  carries an exact number of handles, 4 at most in a packet.
- **Framebuffers**: the worker sends `NeedBuffers` with the screen's geometry, the main process
  answers with two buffers, each with its handle. At most one request is open and no frame comes
  while it is. The session keeps the memory of its two buffers and uses it again for every size that
  fits; new memory is made only when it is too small, and is then at least 1.5 times larger. So a
  worker that asks without end, and keeps its own mappings, holds at most 2 GiB in the whole life of
  its session, and dragging a window over a 5K screen costs about 640 MiB. At most four buffers exist
  in the main process (two old ones may still be on their way to the GPU). It answers at most once
  per frame of the display. A resize is another request. The worker draws into a buffer that is its own, sends the damage rectangles, and
  the buffer is the main process's until it releases it. The main process maps its view for reading
  only and uploads only those rectangles.
- **Why that memory cannot fault**: its size never changes. Linux: a `memfd`, every page allocated,
  sealed (`F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`); the worker's seccomp filter keeps it from
  punching holes (`fallocate`, `madvise(MADV_REMOVE)`). macOS: POSIX shared memory whose name is
  removed at once; the kernel allows one `ftruncate` in its life, and ours is done. Windows: a
  section of the page file, committed when it is made, with an empty access list, so that the worker
  cannot raise the rights of its handle. The pixels are another matter: the worker may change them
  at any moment. They are copied out through raw pointers, never looked at through a reference, and
  never parsed. They are `XRGB8888` (Qt `Format_RGB32`), rows packed.
- **Connections** are made by the main process (the broker). On Linux and macOS the worker gets the
  socket, and checks that it is a connected TCP socket; on Windows two pipes, one for each way, and
  the main process copies. **What was handed over is kept until the worker says `Took`**: macOS
  shuts down a socket that only a message on its way still holds, whenever any process closes a
  local socket. `StreamEnded` says why a connection broke where the worker cannot see it. None is
  sent before the worker reported `Ready`. The worker has the same socket, so it could make the main
  process's `close` wait (`SO_LINGER`). The worker's
  lock therefore allows no `SO_LINGER` (Linux, macOS), and what was kept is closed on a thread that
  belongs to this one worker and is there before the worker gets anything; without it nothing is
  handed over. A worker that holds up a close holds up only what it was given itself. At 64 connections
  on their way, or as many waiting to be closed, the next one is refused and closed, and the session
  goes on: a program can open that many at once through a tunnel, and the worker is not to blame. A
  worker that never takes them does not answer its liveness check either, and is ended for that. The main process makes the socket non-blocking
  before it hands it over.
- **Secrets** (a credential, the vault-client's answer) travel in memory of their own, 1 byte to
  8 MiB, made by the main process for both directions and named in no message. The worker
  reads it once into wiped memory and overwrites it. The main process keeps its side until the worker
  has read it or ended, and overwrites it again; of an answer it overwrites the whole room, whatever
  length was said. The memory is kept out of the swap as far as the system allows (10.5).
- **Folders on Windows**, where a worker can open no file: `FolderRequest` and `FolderAnswer`, at most
  32 waiting, each number used once at a time. The paths in them are bounded and **not** checked:
  whoever answers checks every name. On Linux and macOS a request is a broken protocol.
- **A protocol's own messages** (version 4) travel in one pair of variants, `Protocol`, as at most 60 KiB of
  bytes that `crates/ipc` does not look into. Each protocol has a crate for them (`ssh-wire`), whose
  decoder is bounded, refuses trailing bytes and is fuzzed. `Carries` says what goes along: nothing, one
  secret or one file, and only to the worker. `Stream` says whether it is the server's connection or
  one from another worker or program (`StreamKind`).
- **Terminal grids**: the worker sends changed rows (cells with text, attributes and colours) in
  batches at the display's refresh rate at most; scrollback stays in the worker and is asked for
  by range.
- **Nobody waits for a worker.** The main process tries each send once; what the system does not take
  waits in a buffer of four of the largest frames, and beyond that the worker is ended. On macOS and
  Windows that buffer is emptied while receiving, so an endpoint always has a receive waiting. A
  worker that produces faster than the window draws drops intermediate frames, never queues them.
  Four events wait for the interface. While they
  do, nothing more is read from the worker, but whoever gives a connection or ends the session is
  answered all the same: asking and listening are two handles (`Session`, `SessionEvents`). Every
  receive takes part in the runtime's budget, so a worker that never stops sending cannot keep
  other tasks from running.
- **Any error ends the session**, whichever it is. Only when a send says that the worker is gone does
  the main process go on receiving, up to the end, as the last message may say why. A worker's last
  message is sent so that it arrives although the process ends; the panic hook has a way of its own
  that needs neither memory nor a runtime.
- **Limits**: 2 framebuffers per session, 256 damage rectangles per message, sides of 1 to 16,384
  pixels and at most 256 MiB per buffer, 64 connections on their way (one more is refused), 1,024 bytes of text in a
  worker's fatal report, 4,096 custom metadata entries over all versions of a Vault secret. Bounded strings and lists refuse a stated length above their limit before
  allocating, and allocate once; decoding refuses trailing bytes.
- **The hello is frozen**: message 0 in both directions is "index 0, then a varint version" and is
  read by a prefix decoder that ignores anything appended, so two different builds always report
  a version mismatch, never a decode error.
- **The worker's report** (`Ready`) has one variant per system and holds facts, never a verdict; a
  report of another system is a broken protocol.
- **No `SO_PEERCRED`**: on a socketpair it names the pair's creator at both ends, so it proves
  nothing; the channel is trusted because it is an unnamed pair whose ends only the two processes
  hold, on Windows a pipe with a random name that only this user may open and that has one other end,
  already taken.

### 2.5 Credentials in use

- **Passwords** (SSH, RDP, VNC, keyboard-interactive answers) go to the worker that needs them
  through one-shot memory that the main process makes (2.4), at the moment of use; the worker reads, uses and zeroises.
- **SSH private keys never leave the main process.** The worker asks the main process to sign the
  authentication challenge, as with an ssh-agent; the main process signs only for the session
  that is authenticating, only with the key that connection names, and only during
  authentication. It builds the signed bytes itself from the session id, the user and the key (RFC 4252
  section 7), so it signs nothing a worker wrote but that id, and only after it checked that the
  server's accepted host key signed it. What that does not prove is in 10.5. Nothing of a sign-in, a
  password either, is sent before that check. Keys in the user's `ssh-agent` are used the same way, the
  main process relaying the request.
- **Agent forwarding** (off by default, per connection) is relayed by the main process, which asks
  before each use until the user switches that off, and says what the signature is for as far as the
  signed bytes prove it (docs/SSH.md 10.5).
- **HashiCorp Vault certificates**: the vault-client helper asks Vault's SSH engine to sign the
  connection's public key; the certificate (public) goes to the worker, the signing still happens
  in the main process.
- **Host keys and certificates**: the worker sends what the server offered; the main process
  decides against its known-hosts store and the pinned certificates, asks the user when needed
  (DESIGN, host key screens) and answers. The worker cannot skip the check: authentication is
  not offered to it before the answer.

## 3. Data

All paths follow the XDG base directories.

| What | Where | Format |
| --- | --- | --- |
| Default source | `$XDG_DATA_HOME/asya-connect/connections/` | folders and TOML files (3.1) |
| Other sources | any folder the user adds, local or mounted (NFS, SMB, synced) | same |
| The vault | `$XDG_DATA_HOME/asya-connect/vault.asyc` and `vault.asyc.bak` | 3.2 |
| That changes of the vault were lost, until the user has read it | `$XDG_DATA_HOME/asya-connect/vault-loss` | one word, then the names of copies that hold the changes (3.2) |
| Known hosts | `$XDG_DATA_HOME/asya-connect/known_hosts` | OpenSSH format; the user's `.ssh/known_hosts` and the system's files read, never written |
| Pinned certificates | `$XDG_DATA_HOME/asya-connect/pins.toml` | per (source local id, connection id), as 10.3 keys local trust: SHA-256 of the certificate |
| Settings | `$XDG_CONFIG_HOME/asya-connect/settings.toml` | TOML, versioned (`crates/settings`, `docs/SETTINGS-FORMAT.md`): preferences, the list of sources and where credential names lead; never a secret and never a permission, but for `lock_after` and `lock_with_screen`, which weaken only the lock. A damaged file is left as it is until the user starts afresh |
| Local state | `$XDG_STATE_HOME/asya-connect/state.sqlite` (folder 0700, file 0600) | SQLite (3.4): recent connections, window and tree state, per-user overrides and switches, approvals of powers, credentials and certificate roles of HashiCorp Vault the user allowed for a service, host and port; never a secret |
| Logs | `$XDG_STATE_HOME/asya-connect/logs/` | rotating, redacted (section 7) |

### 3.1 Sources

A first start means that there is no settings file; only then the default source is made. An empty or
unreadable list of sources isn't a first start, and a default folder that vanished is not made anew.

A source is a folder. Every connection is one file `<name>.toml`; every folder is a directory with
an optional `folder.toml` (name, notes, defaults for its connections). Each file carries
`format = 1`, a stable `id` (UUID v7, so a rename or move keeps history and local state), and only
non-secret fields: a credential is named (`credential = "team-deploy"`), never stored. Only what
changes how the server behaves, or how it is reached and checked, is a connection field (terminal
type, SFTP start folder, keep-alive, the SSH Advanced fields; RDP load balancing info,
administrative session, insisting on NLA, keyboard layout; VNC shared session, only when encrypted,
certificate authority file); appearance and habits (font size, colours, cursor,
scrollback, bell, copy on select, the paste question, hidden files, download folder, picture
quality, frame limit, desktop effects, monitors, the shared folder's path) are
per-user overrides in local state, so one person's choices never change a team's file
(2026-12-22, DESIGN "The M2 screens").

- **Writes are atomic**: a temporary file in the same directory, `fsync`, `rename`, `fsync` of the
  directory. File names are derived from the connection name, restricted to a safe character set.
- **Changes by others** are noticed by the system on a local disk (inotify,
  `ReadDirectoryChangesW`, File System Events) and by polling (every 10 s, and when the window gains
  focus) everywhere else (NFS, SMB, FUSE, a disk of a kind we don't know). Each file's
  content hash is remembered; a file that changed while the user edits the same connection opens
  the conflict screen (DESIGN, `conflict.png`); nothing is overwritten silently.
- **One source, three systems** (2027-01-02): a source made on one system opens on the others. File
  names we make differ from their neighbours in more than case or Unicode form, and none is reserved
  on Windows. What another program put there and one system cannot open is reported there, and
  reported as a warning on the systems that can. Paths over 260 characters work on Windows too.
- **A change whose answer never came** (a share that went away during a save) is an outcome of its
  own: the source is read again, and the user is told that it is not known whether it was made.
- **Unreachable sources** keep their last read connections, marked offline and read-only, until
  they come back. A move or copy between sources is never held for an offline one (2026-12-22):
  it writes one source and deletes from the other, and half done it would leave the connection
  in both or in neither; the user is told to try again.
- **Names** (2026-12-22): a name is used once per folder (connections and folders together) and
  once among the sources, compared after NFC normalisation under Unicode's full, locale-free
  case folding; Asya Connect writes names in NFC. New, rename and move refuse a taken name; a
  duplicate is "(copy)", "(copy 2)"…; imports add " (2)" to a colliding name. One
  implementation, `crates/model/src/names.rs`, with the folding and the character tables at one
  Unicode version (18.0). A duplicate someone else wrote into a shared folder is loaded, marked
  and left to the user to rename, never refused or renamed silently (DESIGN "Names").
- **A source is known by a local id** (UUID v7, in the settings with its folder and name), not
  by its path, so local state keyed by (source, id) survives moving the source (2026-12-22).
  Adding a folder that is already a source, inside one or holding one is refused. Moving a
  source copies everything to an empty folder, verifies each copy by content, then switches;
  the old folder is never deleted by Asya Connect (DESIGN "Adding and moving a source").
- **A jump names an id, looked up in its own source first** (2027-01-02). Ids are unique only
  inside a source, and a file cannot name a source: its id is local to each computer, its name and
  folder differ per user. So a jump means the connection with that id in the connection's own
  source; only if there is none, the one in the user's other sources, when exactly one has it;
  several are ambiguous and none is taken. Reasons: a copied source keeps using its own bastions, a
  shared source can go through a bastion each user keeps themselves, and nothing is guessed. What
  was found, (source, id) of every hop with its host, port, user and host-key settings, is part of
  the powers digest (10.3), so a planted connection with a bastion's id, or a hop that moved, asks
  again. `ConnectionIndex` (`crates/model/src/jump.rs`) resolves, walks the route and answers which
  connections use an item as their jump host (format: `docs/source-format.md` "Jump hosts").
- **What a source did not load is not absent** (2027-01-02, from the security review). A jump host
  whose file in the connection's own source could not be used is an error, never looked up in
  another source; so is one that is not found while that source has files of unknown id.
- **Folders carry defaults** (2027-01-02): user, sign-in and jump host. The connection's own value
  wins, then the nearest folder's, each value apart; "none" is a value, so a connection in a folder
  with a jump host can still go directly. A folder whose file cannot be read leaves them unknown, and
  a connection that needs its jump host is not opened. `Effective` (`crates/model/src/effective.rs`)
  is the only place that resolves them and says where each came from; powers, routes and the
  editor all use it. The user, sign-in and jump host of an import are written only when its file
  says them.
- **A shared source is every source but My connections** (2027-01-02). Only wording depends on it;
  approvals do not (10.3).
- **The SSH host-key settings are connection fields** (2027-01-02): `HostKeyAlias`,
  `UserKnownHostsFile`, `GlobalKnownHostsFile` and `RevokedHostKeys`, of the connection and, as each
  jump host is a connection, of every hop. Leaving an alias out of an import would show a false
  "key changed". All four are powers.
- **A jump host that is not found** (moved to another source, deleted, changed by someone else)
  is reported on every connection that names it and stops their connecting at that step; a jump
  is never skipped and never resolved to another connection of the same name (2026-12-22).
- **Limits**: files over 64 KiB, nesting deeper than 32 folders and sources over 100,000 items are
  refused with a message; unknown keys are kept on rewrite (forward compatibility) and shown in
  Advanced.

**The list of sources is followed while Asya Connect runs** (2027-01-02). A source that is taken out of the
settings does first what it was asked for; its deleted items are then final. Settings that are damaged,
missing or only partly readable end no source.

### 3.2 The vault (decided 2026-12-22, measured in `research/m0/vault-kdf/`)

One encrypted file per user, never in a source. Its specification goes to `docs/VAULT-FORMAT.md`
with test vectors in M2; the decisions:

- **Key hierarchy**: a random 256-bit vault key encrypts the contents. It is stored wrapped by one
  or more key-encryption keys: one derived from the master password with **Argon2id**, one random
  key kept in the Secret Service for "unlock automatically when I log in", and one for each FIDO2 security key
  the user added (up to 8): the key's `hmac-secret` answer, given only with its PIN, makes an HPKE key
  pair to which the vault key is sealed. The public keys are kept in the encrypted contents, so a new
  vault key is sealed for every security key without any of them plugged in. A security key opens the
  vault alone; the password keeps working. **Changing the password also replaces the vault key** (and the
  key in the Secret Service), 2026-12-22: rewrapping only would let any older copy of the file
  (a backup, a damaged copy kept after a recovery, a home-folder backup elsewhere) still yield the
  current vault key with the old password, which the vault review proved. Every save rewrites the
  whole file anyway, so the new key costs nothing. The detailed format is `docs/VAULT-FORMAT.md`.
- **Argon2id** (RFC 9106), version 0x13, 4 lanes, 16-byte random salt, 32-byte output. Default
  cost **256 MiB, 3 passes**; never below RFC 9106's second recommendation (64 MiB, 3 passes),
  which is used only when the machine cannot spare the memory. The parameters are stored in the
  header, so they can be raised later without breaking old vaults.
- **XChaCha20-Poly1305** (192-bit random nonce per write, safe to choose at random) for the
  contents and for each wrapped key, with the whole header as associated data, so any change to
  the header or the contents is detected and the file is refused, never half-read.
- **Contents**: CBOR (RFC 8949, deterministic encoding), versioned, with each credential's kind
  (password, SSH key with passphrase, certificate, API token), its name, notes and timestamps.
  The user name of any kind can be changed alone (`set_user`), without its secret being typed again.
- **Writes**: whole file, atomic (temporary file, `fsync`, `rename`), previous version kept as
  `.bak`. The vault file is compared with the version that was opened at the start and again right
  before the rename. An error from the rename is not believed: the file is read, and only when that
  does not tell is the outcome reported as unknown; the next save
  then goes on from whichever version is there, also after several such saves, as each has temporary
  files of its own. A
  backup that is not simply an older version of this vault (a restore or a sync tool put an older
  vault file back, it is another vault, a newer Asya Connect wrote it, it cannot be read) is made the user's alone,
  moved aside as `vault.asyc.kept-<seconds>`, and the user is told (2027-01-02). The same bytes are
  kept once; nothing deletes such a file by itself, and the interface tells their number and size.
  After a change of the password the user is told which of them still open with the password they had. Files of the vault that
  others could open are made the user's alone at opening, and the user is told. Vaults are small (thousands of entries at most); whole-file encryption keeps the format
  simple to specify and to audit.
- **Crates**: RustCrypto `argon2`, `chacha20poly1305`, `blake2` (with `zeroize`), `zeroize`,
  `secrecy`; `hpke` (RFC 9180: X25519, HKDF-SHA256, ChaCha20-Poly1305) for the security keys' slots. The contents' CBOR is one fixed structure, written and read by our own code in its
  canonical form only (every length checked before anything is allocated, secrets copied once
  into wiped memory, the decoded value encoded again and compared byte for byte); `ciborium`
  builds hostile inputs in the tests only.
- **Lock**: by hand, after an idle time (15 minutes by default, measured also by the wall clock, so that
  sleep counts), when the session locks or the computer goes to sleep, and when Asya Connect closes.
  Locking drops the vault key and every decrypted secret, the entry Undo would bring back and a key
  waiting for the keyring; it ends a conversation with a security key and an opening under way. Unsaved
  changes are saved first, once; the user is told if that fails, in the window and at every start until
  it was read, never only in the log. Open sessions continue. Use is a key, button, wheel or touch in our
  windows, not pointer movement or a held key. Input made by another program counts too, on every system:
  screen keyboards, voice control, switches and remote control work that way, and the vault must not lock
  under who needs them. A program that wants to keep the vault open this way could as well read the master
  password as it is typed. What a screen reader does through the accessibility interface, without a key or
  a click, does not count yet. While the settings cannot be read, the strict default holds.
  The time limit is looked at before every use, not only by a timer, so whoever wakes the computer finds the
  vault locked. If the vault file was changed by another program, a lock writes the open vault beside it as a
  copy; the user can also save it over the other version, which is kept. A closing program waits four seconds
  for the save, the application 3.5 s, and 0.4 s more to write down a loss. If a copy took the changes, nothing is
  lost, and the next start names the copy.
- **Passwords**: a new one has at least 8 characters (NIST SP 800-63B); how strong it is beyond that is
  advice, by our own estimator, as `zxcvbn` leaves unwiped copies. When the computer can afford higher
  Argon2id costs than the vault has, they are worked out after an unlock with the password and written by the
  next save. A forgotten password is replaced only with a security key; an open vault alone is not enough.
- **Exports**: a file format of its own with its own password (`docs/VAULT-FORMAT.md` 14), never in the
  clear; the vault's password is asked for it.
- **No credential store** (a Linux session without a bus): password and security keys work.
- **One place** (`core/src/vault/own.rs`, 2027-01-02): the main process opens, changes, saves and locks
  the vault only through `OwnVault`, which the application keeps in `app/src/vault.rs` (`Keeper`). Changes come one after the other on a blocking thread. An entry
  whose save failed stays in memory; a change of the password, keyring or security keys whose save
  failed is taken back whole. The vault is not held while a security key is touched: if the file was
  changed meanwhile, nothing is written.

**Every change of the vault goes through the `Keeper`** (2027-01-02), which keeps a mark on the disk while a
change waits to be saved. The same file holds the names of backups that were moved aside, until the user has
read of them.

### 3.3 Imports (`crates/import`, 2026-12-22)

Other managers' files become folders and connections of a source. Every imported file is
untrusted (10.2): it may be written to crash, stall or fool the reader, and its text may try to
look like something else. The readers in `crates/import` work only on bytes they are handed:
they open no file, reach no network, log nothing and run nothing.

| Format | Read | Not read (the import says so) |
| --- | --- | --- |
| `~/.ssh/config` | every concrete `Host` name, resolved by `crates/ssh-config` as `ssh` would: `HostName`, `Port`, `User` (empty when it is the local user), the first `IdentityFile` by path (home written `~/`), `ProxyJump`, `ProxyCommand`, the keep-alives (`ServerAliveInterval`, `ServerAliveCountMax`), and the host-key settings (`HostKeyAlias`, the known-hosts files, `RevokedHostKeys`) | patterns; the keywords `crates/ssh-config` reads but does not carry (`NOT_CARRIED`: agent and X11 forwarding, forwardings, algorithms…); a host-key setting a connection cannot hold; unevaluated `Match` criteria and includes that did not come along, which are listed (a host whose way depends on one is skipped) |
| `.rdp` (one connection per file, named after it) | UTF-16LE with its byte order mark, or UTF-8; `full address`, `alternate full address`, `server port`, `username`, `domain`, the gateway (`gatewayusagemethod` 1, or 2 always used; 0 and 4 are none; 3 is the system's own setting, which the report names), the screen, `use multimon`, clipboard, sound, printers, smart cards, drives as a chosen folder | `password 51` (DPAPI, one Windows account), commands and RemoteApp, the redirections Asya Connect lacks, unknown settings (each listed), display and performance settings (one note); a signature is not checked |
| Remmina `.remmina` (one connection per file) and `remmina.pref` | SSH, SFTP (as SSH), RDP, VNC; `group` as folders; SSH sign-in (password, identity file with passphrase, agent); the SSH tunnel as a jump host shared by the profiles whose tunnels are the same in everything, sign-in and command included; profiles from before Remmina 1.4; RDP and VNC settings; passwords (3DES-CBC under `remmina.pref`'s `secret`) | SPICE, X2Go, web, commands, local sockets (`unix://`); an RDP proxy or a VNC repeater (the profile is skipped); passwords kept in the desktop keyring (`.`) |
| mRemoteNG `confCons.xml`, format 2.6 to 2.9 (mRemoteNG 1.75 and later) | folders, RDP, VNC and SSH-2 connections, inheritance, `SSHTunnelConnectionName` as the jump host; passwords (AES-256-GCM, PBKDF2-HMAC-SHA1) under mRemoteNG's built-in password or the user's; full-file encryption with the user's password | Telnet, rlogin, raw, SSH-1, web, PowerShell and the other protocols; a VNC proxy or PuTTY's `-proxycmd` (the connection is skipped); passwords under a Windows (DPAPI) key, Twofish, Serpent, CCM, EAX, or the encryption of files older than 2.6 (the connections are imported without them) |
| Remote Desktop Manager `.rdm` (XML) and its JSON form | `RDPConfigured`, `SSHShell` and `VNC` entries, `Group` folders and paths, `Url`/`Host`, user, domain, description, a password in clear text, `CredentialConnectionID` to a `Credential` entry; `Terminal/Host`, `Terminal/HostPort`, `VNC/Host`, `VNC/Port` and `RDP/UserName` from exported files (Devolutions publishes no schema) | `SafePassword` (encrypted by a scheme Devolutions does not document), files encrypted with a master key (refused with a hint to export without one), other entry types; an entry with a gateway, proxy, tunnel, VPN or jump host that is not switched off, at any depth and in lists too (skipped); unknown fields listed |
| CSV (`docs/import-csv.md`) | a header row naming `host` and any of `name`, `protocol`, `port`, `user`, `folder`, `domain`, `key_file`, `credential`, `notes`, `jump` (or `jump_host`), `password`; RFC 4180 quoting; comma, or semicolon or tab | other columns (listed); a row with a value in one that names a proxy, gateway, tunnel or the like (skipped) |

- **Credentials** found in a file (mRemoteNG, Remmina and RDM passwords, Remmina key
  passphrases, a CSV `password` column) are never part of a connection and never written to a
  source. Each comes apart as a found secret (`FoundSecret`: kind, value in a wiping
  `SecretString` that prints `[REDACTED]`, a suggested credential name), listed once however
  many connections use it (the same password for the same user is one credential), with the
  connections that use it and for what (sign-in, gateway, key passphrase). The import screen
  offers to keep each in the user's vault under a credential name; once kept, the import writes
  that name into the connections (`Import::assign_credential`), which then reference it as any
  connection does (3.1); a credential or key file the file itself named is never replaced. A key
  passphrase goes into a `key_passphrase` entry with its key file's path and is found by it; the
  connection keeps signing in with the key file. A secret the user does not keep is dropped with
  the import. A password the reader cannot open (no key, a wrong key, a Windows-only key, an
  unsupported cipher, past the work bound below) leaves its connection without it, with a note
  saying why; a file encrypted as a whole fails with a typed error asking for its password.
  Passwords are taken exactly as written, spaces at their ends included. The report warns of a
  file anyone can read the passwords of: in clear text anywhere in it, or under mRemoteNG's
  built-in password. A command or a note that looks as if it holds a password is carried, as it
  is the user's own text, and marked (`Note::MayHoldSecret`). Values are borrowed from the file's
  text rather than copied; what has to be copied (an escape, a decryption) is wiped (`zeroize`),
  except `serde_json`'s scratch buffer for escaped strings (10.5), and the caller wipes the input
  bytes it handed over.
- **Bounds** (`crates/import/src/limits.rs`): 16 MiB per file, 10,000 files and 64 MiB per
  import; 100,000 items and 32 folder levels (a source's limits); XML 48 levels deep, 1,000,000
  elements and as many attributes, 1,024 attributes per element, and 128 MiB for the tree they
  become, counted while it grows; 64 KiB per value (the encrypted
  list of an mRemoteNG file: a whole file); 4,096 keys per `.rdp` or Remmina file and per Remote
  Desktop Manager entry, 1,000,000 fields and objects per Remote Desktop Manager file; JSON nesting by
  `serde_json`'s limit of 128; 10,000 secrets (what a vault holds) of at most 16 KiB, 32 MiB
  together; 64 notes per item, 512 about the file and 10,000 skipped items listed, the rest
  counted; mRemoteNG's key derivation 1,000 to 50,000 rounds per value (its own range) and 2^25
  rounds per import in all, after which the remaining passwords are reported, not opened.
  **A value many connections share is read once**: mRemoteNG's inherited values, a Remote Desktop
  Manager credential and a tunnel are held once, a found secret is looked up by a keyed hash and
  then compared exactly, and all that connections, folders and notes do keep for themselves, their own
  size with their text, is at most 256 MiB; a connection past it is skipped. CSV is read row by row and JSON entry by entry, so no
  second copy of the file is built. When an item has more notes than are kept, the ones the user
  has to decide about stay, then what was changed, then the rest. XML is read by `quick-xml` with
  any document type declaration refused, so no entity can be declared, expanded or fetched; only
  XML's five entities and character references are read. Control, direction and invisible
  characters are data: a value that becomes a model field is checked by its type (names and notes
  have them replaced with U+FFFD and say so; a host, user or path with them is refused), and
  whatever a report quotes from a file is a `Label`, sanitised and cut at 128 characters, an
  address without what stands before its `@`. Errors quote no file content, only positions.
- **What a connection becomes**: fresh ids (a file's own ids are never reused); a host the
  model refuses skips the connection with the reason; a refused user, domain or path is left
  out with a note and asked for when connecting; a port that is the protocol's default is no
  port.
- **A route is carried whole or the connection is skipped** (2027-01-02, from the review of the
  imports): what goes through a jump host, a gateway, a proxy, a repeater or a proxy command that
  cannot be carried is never imported as a direct connection, with or without a note, because its
  sign-in would go to whatever answers for that name on the local network. So a connection is
  skipped, with the reason, when its jump host (an `ssh_config` hop, a Remmina tunnel, an mRemoteNG
  tunnel name, a CSV `jump`) is missing, skipped or cannot be told apart from another of that
  name; when its gateway is on but has no host, one the model refuses, or a use that is not
  documented; and when its proxy command is too long or holds control characters. Only a route the
  file itself switches off is left out with a note, and only its own switch counts: one for the
  proxy says nothing about a jump host beside it. A route kept outside the file (PuTTY's saved
  sessions, Windows' own gateway setting) cannot be known, and the report tells the user to look
  there. A `ProxyCommand` is imported switched off (10.3); until the user approved it the
  connection is not opened at all, not directly either.
  **Where the file does not say for certain, the connection is skipped too**: a host of an
  `ssh_config` for which a `Match` that is not evaluated (`exec`, `localnetwork`, `version`, or one
  that follows from another such block) would set the way or the list of revoked keys; a Remote
  Desktop Manager field nobody documents whose name, or the name of any object it is in, says
  gateway, proxy, jump, tunnel or VPN; an mRemoteNG value marked as inherited where no folder above
  has it is the connection's own; and a Remmina tunnel is off only where the profile says so, an
  old `ssh_enabled` that is off switching off no newer `ssh_tunnel_enabled`. An `Include` that did
  not come along may hold anything: the report says so first, and names the hosts it stands in.
- **Paths of files** (a key, lists of host keys) are carried as they are written, with a drive
  letter too (`C:\…`): the file does not say which system it is from, and the path is refused only
  when it is used on a system where it means nothing. One of another computer or a device
  (`\\server\…`, `//server/…`, `\\?\…`) is left out with a note, and a list of revoked keys there
  skips the connection (10.3).
- **Jump hosts of `ssh_config`** become one connection per way: `ProxyJump root@bastion:2200`
  beside a `Host bastion` with another user and port makes a second jump host, named
  `root@bastion:2200`, and a hop reached through different hops before it is a connection for
  each. Hosts that are the same in everything carried, behind the same hops, are one.
- **What the user is asked about**: each connection lists its powers and the credentials its
  file names (`ImportedConnection::approvals`), read from the connection itself and not from what
  the file or the helper says, and the report has a note for each. The core asks (10.3).
- **Names** follow DESIGN "Names": unique per folder under Unicode's canonical caseless match
  (`NFD(fold(NFD(x)))`, full case folding without the Turkic mappings), written in NFC; a name
  taken in the import gets " (2)", " (3)"…, and `Import::place_into` does the same against the
  folder the import goes into. The comparison is the model's (3.1, "Names").
- **What Asya Connect has already** (`Import::skip_present`) is left out, and connections that went
  through it go through the existing one. The same means the same server by the same way: protocol,
  host, port, user, gateway, proxy command and host-key name, and all of that for every jump host
  before it. 192.0.2.5 behind one site's jump host is not 192.0.2.5 behind another's. An imported
  jump host stays where the existing one could not be found without doubt from the source the
  import goes into. Both sides are compared with what the folders above them say, the import's as
  if it were already in the folder it goes into.
- **What the screen needs** (`docs/design/to-draw.md`, boards A1 to A3):
  `Import::needed_jump_hosts` gives the jump hosts that ticked connections go through and the user
  did not tick, with who needs them; `Import::take_only` takes the ticked ones and those jump
  hosts, each with a note saying for whom, and leaves out the rest with the folders and secrets
  only it used; `Import::not_carried` groups what was not carried by setting and reason, one row
  each with the connections it concerns. The order is: tick (`take_only`), leave out what is there
  (`skip_present`), name (`place_into`), keep credentials (`assign_credential`), write.
- **Undo of an import** belongs to the core. It needs nothing but what an import already has: every
  connection's id is new and is the id that is written, so the core records the source, the ids
  and paths of the folders and connections it wrote, each file as written, and the vault entries
  the user had it make, and takes back exactly those. One that was edited since, or that another
  connection goes through by now, is the user's and is asked about, never removed silently; a
  connection `skip_present` left out was not written and is not touched.
- **The import helper** (2.3) runs these readers. Planned messages, in `crates/ipc` beside the
  vault-client role (`ImportRequest`, `ImportAnswer`):
  - main → helper: one request naming the format, the files' names and, for `ssh_config`, the
    local context (user, uid, home, host name) the import is read with; the files' bytes, and
    the mRemoteNG password or `remmina.pref` when given, arrive in one-shot memory passed with the
    request (bulk data and secrets are never in a message, 2.4). The user's own `~/.ssh/config`
    is read by the main process with `crates/ssh-config` and imported there, since it reads
    files that the helper cannot.
  - helper → main: the folders, the connections (by index into the folders, with their notes
    and credential uses), the skipped items and the file notes, in as many bounded messages as
    needed, then a done message with the counts; the found secrets' values in memory the main
    process gave it for that (`AnswerRoom`, 2.4; length-prefixed, wiped by the main process after reading), never in a message.
  - The main process decodes every record through the model's types again, rebuilds the
    `Import`, and takes it only if `Import::check` holds (indices, connection checks, every jump
    host there and its chain, names once per folder, ids, each secret's size, kind and use, and
    the bounds of secrets, notes and skipped items); then the user picks what to import.
  The helper needs no network and no files: Landlock with no file access, seccomp, and it ends
  when it has answered.
  - **Its memory is limited by the system as well**, so that a mistake in a bound above ends the
    helper and not the user's session: 1 GiB more than it has at its start, over the roughly
    700 MiB that the bounds add up to at their worst (the files 64, one of them decoded 16, its tree
    up to twice 128 while it grows, what is kept 256, secrets 32, the answer being written). Set by
    the sandbox for the role `Import`, before the first byte is read, and no import where it cannot be
    set. Linux: `RLIMIT_AS`, hard and soft, at the size the process has (`VmSize`) and 1 GiB. Windows:
    `ProcessMemoryLimit` 1 GiB in the worker's job, set by the main process before the helper runs; it
    counts committed memory. macOS: `RLIMIT_AS` too, which the kernel enforces for every new mapping
    (`vm_map_enter` in xnu). Its count includes the system's shared libraries, and the kernel takes no
    limit below it, so the smallest limit it takes is looked for, and 1 GiB is added; what `task_info`
    tells can be less. A helper that reaches the limit ends, and the import
    fails with "The file could not be read".

### 3.4 Local state (`crates/state`, 2026-12-22)

What belongs to this user on this computer and is never shared, in one SQLite file used by the
main process only. Each method blocks; the core calls it from `spawn_blocking` (or before the
event loop starts), never on the interface thread.

- **What it holds**: recent connections (the newest 50); the window's size, the pane's width,
  what is expanded in each source's tree (by item path, as file managers do, since a folder has
  an id only once its properties are saved; at most 100,000 rows a source) and the current row;
  per-user overrides of a connection's appearance and habits (3.1, DESIGN "The M2 screens"), each
  "as in Settings" until set; switches that hold for every connection (the line-break paste
  question, 4.4: a connection's own override, else the switch, else ask); approvals of powers
  (10.3) with their time and Withdraw; credentials and certificate
  roles of HashiCorp Vault the user allowed for a service, host and port (10.3). Everything
  about a connection is keyed by (the source's local id, the connection id), never by the id
  alone; a source's local id is `asya_connect_model::SourceId`. A certificate role is kept with
  who signs: the Vault server's address, its namespace and the mount of its SSH engine, so the same
  role name on another server is asked about again. The schema is at version 3 (2027-01-02): version 2
  added the table `certificate_targets`; version 3 the choices for remote screens, what was approved (beside
  its digest, so that a change can be shown), VNC servers allowed without encryption, what is allowed for
  everything, the certificate limits already told (500), what is asked once, the agent key a server took
  last (1,000 servers), the place each allowed credential led to, host keys that verified
  servers announced (at most 16 each; they allow nothing), hosts of the user's own `~/.ssh/config` they
  approved, by digest, and the HashiCorp Vault servers the user
  signs in to. On Windows the local state is not opened from a share: what the user
  allowed is believed because nobody else can change the file, and there nobody can say so.
- **What it does not hold**, by this document: the list of sources with their local ids,
  folders and names is in the settings (3.1); pinned certificates stay in `pins.toml` beside the
  known hosts, because losing local state only asks again, while losing a pin would turn a
  changed certificate into a new one. **No secret**: no column can hold a password, key,
  passphrase or token (a test fixes every table and column and refuses such names); a
  credential is only named.
- **The file**: its folder is claimed for the user alone (0700; on Windows a protected access list,
  which SQLite's `-wal` and `-shm` take over), resolved once; it must belong to the user, every
  folder above it to the user or the system, and nobody else may change them. We make the database
  file, private, before SQLite opens it by the resolved path with `SQLITE_OPEN_NOFOLLOW`. That flag
  does nothing on Windows, so the file's identity is compared before reading and at the end of
  opening. On Linux and macOS existing files are checked by name and never opened by us: closing any
  descriptor of a file drops every POSIX lock the process holds on it, SQLite's included. The name is always a resolved absolute path: the bundled SQLite is
  built with `SQLITE_USE_URI`, so a name starting with `file:` would be read as a URI with
  options, and one starting with `/` never is.
- **One handle per process, several processes**: a process opens the store once and shares
  that handle between its threads; a second open of the same store (`crates/fs` opens a lock file once per
  process, so another spelling of the path counts too) is refused (`AlreadyOpen`), a mistake
  of the caller rather than a second user. Asya Connect opens the store only after it has taken its
  single-instance name on the session bus, so normally one process has it open; a second
  graphical session of the same user (another seat, a nested session) is a second process and
  shares the file through SQLite's locks. Every handle holds a shared lock (`flock`; `LockFileEx` on Windows) on
  `state.sqlite.lock` (made 0600 beside the database) for its whole life, which tells a handle
  that finds the database damaged whether another process has it open (tested with two
  processes on a local file system). One handle per process is what keeps that meaning on
  every file system: `flock(2)` documents that NFS clients carry a `flock` as a POSIX lock on
  the whole file, which belongs to the process and is dropped when any of its descriptors of the
  file closes; with one descriptor per process, neither matters. Asya Connect has not been run with
  its state on NFS. A handle that finds damage takes the lock exclusively and judges the file again,
  as another process may have recovered it in between.
- **Journal and durability**: the write-ahead log with `synchronous = NORMAL` on local file
  systems (measured on btrfs: 0.03 ms a commit, 24.8 ms with `FULL`, during which another handle
  waits); writes that take a permission away or make a check stricter (a withdrawn approval or
  credential, an approval replacing one of other powers, a forgotten connection or source, the
  line-break paste question switched on, a connection's overrides unless they switch that
  question off, a connection's choices for remote screens, as a shared folder is among them) commit with `FULL`, so they are on the disk before the call returns and a power
  cut cannot bring the laxer state back; a lost approval is only asked again. On
  network and FUSE file systems (NFS, SMB, sshfs…, by `statfs`), where the log's shared memory
  cannot work, the rollback journal with `FULL`. On macOS `fullfsync` and `checkpoint_fullfsync` are
  on. Busy timeout 5 s, tried every millisecond
  (SQLite's own handler sleeps up to 100 ms between tries and starved a writer waiting for
  another that commits back to back with `FULL`); writes take the lock at their start
  (`BEGIN IMMEDIATE`). Hardening, as the file is parsed in the main process: the
  defensive flag, no trusted schema, no triggers or views, no double-quoted strings, `ATTACH`
  neither creating nor writing (and at most none attached), extension loading switched off
  explicitly (it is compiled into the bundled SQLite, off by default), `cell_size_check` on;
  deleted rows are zeroed (`secure_delete`). Every setting is read back and a refused one is an
  error. SQLite's limits are lowered on every connection: no string, blob or row over 64 KiB
  (`SQLITE_LIMIT_LENGTH`; the largest value written is the 32 KiB of approved powers, and its row
  is the largest, so 64 KiB leaves room for later versions while a value planted by something
  else cannot make SQLite allocate up to its default of a gigabyte; such a value fails with
  `SQLITE_TOOBIG` and counts as damage), SQL text 64 KiB, 64 columns, and small bounds on
  expression depth, function arguments, parameters and program size; not the number of schema
  objects, whose error (`SQLITE_ABORT`) cannot be told from a passing failure, so extra objects
  are left to the schema comparison below. Tables are
  `STRICT` with `CHECK`s on every bound, besides the typed values' own checks.
- **Versions**: the header's application id (`asyc`) says the file is ours and the user version
  which schema it holds; at opening, the schema (`sqlite_schema`: every object's type, name,
  table and statement) must be exactly the one that version has, as its migrations make it on an
  empty database, or the file is not ours. Migrations are appended, never edited, each in one immediate
  transaction with its version number, and never drop data; each version keeps a frozen fixture
  that every later version must open with its data (`tests/migrations.rs`). A database of a
  newer version is refused and not written at all, and Asya Connect runs with a store in memory. Both
  numbers are read before anything else is asked of the file, so what this build would take for
  damage in a newer one is never judged.
- **Damage**: a database that is not a regular file (nor its `-wal`, `-shm` or `-journal`),
  belongs to another user, could be written to by others (one they could
  only read is made private; taking their rights away would not take back an approval they wrote), has other names (hard links), is not a database, fails SQLite's
  `quick_check`, holds a value over the length limit, is another program's or has a schema
  other than its version's, is moved aside with its SQLite files to
  `state.sqlite.damaged-<seconds>[-<n>]` (within one second `n` above every copy of that second
  still there, so pruning never makes a new copy sort as old; never replacing a file; closed
  without a checkpoint, so it is kept as found, and a stale log never reaches the fresh
  database), the newest three copies kept (the copy just made always among them, whatever time
  the clock gave its name), and a fresh one made; the interface says so once. A set that never held data (an empty
  file, or one SQLite page with no application id, and no log) is removed instead of kept, so it
  can never push a real copy out. Moving happens only with the lock file held exclusively: if
  another process has the database open, it is left as it is and this Asya Connect runs with a store
  in memory, since moving it would split the state (a Withdraw in one would not reach the other). A
  file of the user's that the user still cannot read or write (an immutable file, a security
  module) is not damage either: moving it aside would not help, and every start would push a
  real copy out; it is refused and Asya Connect runs in memory. Being local and unshared, nothing of
  the store is precious: approvals are asked again, never granted.
- **Bounds** on what came from a source or a user: item paths 4,096 bytes (the sources' own
  rule, `ItemPath`), colour scheme names 64 characters on one plain line, download folders full
  paths of 4,096 bytes, font sizes 6 to 72 logical pixels, scrollback 100,000 lines, window sides 32,767.
  Reading is bounded too: a tree with more expanded rows than Asya Connect saves gives its first
  100,000 in the order of their paths, the same every time; the recent list's order numbers are
  renumbered from 1 when they reach the end of their range.
- **For SSH** (docs/SSH.md; the code is not written yet): the fingerprint of the agent's key that worked last for a
  host; and the host keys a server **announced** (`hostkeys-00@openssh.com`) while its known key was
  verified, with fingerprint and date, at most 16 for a host. An announced key is not a trusted one: it only
  makes the question milder when the server later shows it. Both are forgotten with the host's saved key.

## 4. Protocols

### 4.1 SSH: `russh` (measured 2026-12-22, `research/m0/protocols/`)

**russh** =0.67.1, in the worker alone, with `ssh-key` =0.7.1 and our own SFTP client (docs/SSH.md 2). What
follows was measured with russh 0.66 and `russh-sftp`. Live against OpenSSH
7.9, 8.3, 8.8 and 10.6 and Dropbear (214 checks): post-quantum key exchange
(`mlkem768x25519-sha256`, OpenSSH 10's default; `sntrup761x25519-sha512`), strict KEX, every
common cipher and MAC, ed25519/ecdsa/rsa-sha2 and ML-DSA keys, encrypted OpenSSH keys, user
certificates, ssh-agent signing, keyboard-interactive, PTY, SFTP, all four forwarding kinds, X11
and agent forwarding, ProxyJump, rekeying and keep-alives work.

What we add, measured as necessary:

- **Our own `known_hosts` matcher** with OpenSSH's semantics (wildcards, negation,
  `[host]:port`, hashed names, `@cert-authority`, `@revoked`, several files), on top of
  `ssh-key`'s parser, tested against `ssh-keygen -F`. russh's own matcher is exact-match only and
  **trusts a key that OpenSSH has `@revoked`**. Estimated 500 to 700 lines.
- **Host-certificate validation** (CA, principals, validity, critical options): russh checks only
  the certificate's type. 150 to 250 lines.
- **A client handler that refuses every channel the server opens unasked**: russh's default
  accepted all six kinds from a hostile server; ours refused them live.
- **A timeout around connect, key exchange and authentication**: russh has none (a frozen server
  was still waited for after 20 s). Keep-alives end a frozen session (measured 5.8 s at 2 s × 2);
  they are on by default, every 30 s, ending the session after 90 s without an answer (3 × 30 s; counted by
  ourselves, as russh's own count ends one interval later), where
  OpenSSH's default is off and NAT routers and firewalls then drop idle sessions silently.
- **X11**: untrusted, its made-up cookie checked by the worker and the display opened by the main process
  with the real one; full access is a power of its own. FIDO keys through an agent, and from a key file or
  the vault by `crates/fido`, which asks for the PIN only where the SSH key or the security key wants it and never
  touches the credential that opens the vault.
- **Servers with nothing but `ssh-rsa` (SHA-1) host keys** are refused. A connection may accept them: a
  power, RSA of 2,048 bits or more, with a warning in the header for the whole session. Never DSA, and
  nothing of ours is signed with SHA-1.
- Fuzz targets for russh's packet and key parsing (upstream has none), offered upstream with the
  `known_hosts` matcher and default-deny channels.

Built in `crates/hostkeys` (main process, no network code, no russh) and `crates/ssh-config`
(main process or the import helper), 2026-12-22, checked against OpenSSH 10.6's source and its
tools: `@revoked` wins over everything (for a certificate, both the key and its authority);
`@cert-authority` lines apply only to certificates, and a certificate that fails is judged as its
plain key; a different key type for a known host counts as changed; certificate checks in
OpenSSH's order, empty principals refused, CA signatures by SHA-1 RSA or DSA never accepted.
Asya Connect writes its own file in OpenSSH's format with names in clear (`HashKnownHosts no`, the
upstream and Fedora default: the source file already names the host), atomically, mode 0600,
never touching the user's `~/.ssh/known_hosts`, which is read; an unreadable file of ours fails
closed. Our own file is neither read nor written where somebody else could change it, or on a disk
that keeps no rights, as a planted key would be trusted; the message says the
way out, and the interface shows the folder. The file itself is refused too when others can write to
it. A link to nothing anywhere on the way to it is an error, never "no keys saved". Every line of our own file is checked at every connection, whatever host it names: its marker, its
names and its key. While one is damaged, a host that no readable line names is not new: the
connection stops and the lines are shown. A damaged line that may have revoked the offered key, or
its certificate authority, stops a known host too, and typing the host's name does not pass over it.
The way out is the repair: after the user saw and confirmed the lines, they are moved to
`known_hosts.damaged-<seconds>` and the rest stays as it was. What they said is forgotten then, a
revocation too. Without the repair, typing the host's name saves the key for one host, unless a
revocation is in doubt. A revocation under the bare host name
stops a connection to any port, whatever is saved with the port (OpenSSH looks there only when nothing
is). Forget and Replace take only the host meant out of a line that names several. Every change says
whether the disk confirmed it. On Windows the system's files are in
`%ProgramData%\ssh`. Any user may make that folder first, also as a link to a server of theirs, so
nothing in it is asked for by its path: `%ProgramData%` is opened, then each name in the one before,
never through a link or a junction and only on a local disk, and who can change a folder or the file
is asked of the handle it is read through. A file others could have written, or one behind a link, is
reported as unread. This holds whatever the path is called: one that does not begin with `%ProgramData%`
is followed name by name, each link only by reading where it points, and each folder is compared with
the real one by its identity. So `C:\Users\All Users`, a short 8.3 name, a junction or the disk's own
name lead to the same checks. A path past the names of the disks (`\\?\GLOBALROOT\…`) is refused, and
one of which it cannot be found out where it leads is an error. Our own file is not used from a Windows share, where the server decides who can
change it. Writers hold a lock across read, change and rename (a first-come, first-served turn
among the threads of the process, then a blocking lock on a gate file and a lock file beside
it, so a process that just released cannot overtake a waiter; one 10 s deadline for both,
without polling), each with its own exclusive temporary file, and leftover temporary files of
ours are removed under the lock; trusting a host re-reads under the lock
and refuses if its key changed meanwhile. `StrictHostKeyChecking` is read but never obeyed: the
check cannot be switched off. `RevokedHostKeys` is honoured: key revocation lists (OpenSSH's
`PROTOCOL.krl`: certificate serials, ranges and bitmaps, key ids, explicit keys, SHA-1 and SHA-256
hashes) and plain key lists are read with bounds and fuzzed, and a revocation file that is set
but missing or damaged stops every connection, as in OpenSSH. What counts as damaged is OpenSSH
10.6p1's own rule: a text in a KRL may end with one NUL, which is not part of it, and with a NUL
anywhere before that the list is refused (`sshbuf_get_cstring`; the key id and the names of a
host certificate are read the same way); in a key list only spaces and tabs are skipped at the
start of a line, so a line that starts with a carriage return, a vertical tab or a form feed
makes the list unusable (`sshkey_in_file`). RSA keys of 1,024 to 16,384 bits
are read as in OpenSSH; below 2,048 bits no signature is believed, an authority's neither. Bounds: known-hosts lines 64 KiB, files 64 MiB, key blobs 32 KiB,
256 principals, revocation lists 16 MiB; ssh_config files regular and at most 1 MiB, all files of one
configuration at most 4 MiB together (counted before parsing), `Include` at most 16 deep and
256 files, an `Include` path at most 4,096 bytes with components of at most 255, one pattern at
most 65,536 directory entries looked at and 1,024 paths held at once, one pass at most 16 MiB
of configuration, at most 10,000 host names listed, host names at most 1,024 bytes, at most 64
hosts resolved per lookup (16 hops, 8 levels), pattern matching at most 2^24 steps per lookup
and 2^32 for all lookups of one configuration, walking at most 2^31 (lines plus one per 16
bytes) for all of them; past any of them a typed error, and a configuration that ran out of
either total fails every later lookup at once. Quoted values in errors are cut at 256
characters.

**`ssh_config` gets our own reader** (decided 2026-12-22), following OpenSSH 10.6's
`readconf.c`: its tokeniser (`argv_split`), `Host` and every `Match` criterion with the active
block restored after `Include`, the final pass, user and system include rules and `glob(3)`
semantics (`**` is not recursive), typed values for the options Asya Connect uses and every other
OpenSSH keyword recognised for the "not used" report. Each file is read exactly once, through
the same descriptor its type, size and owner were checked on (OpenSSH's owner and mode rule for
`~/.ssh/config` and its includes), so no file can be swapped between our check and the parse.
`ssh2-config`, used first, re-opened include files itself after our checks (a FIFO or
`/dev/zero` behind a tokenising difference hung or exhausted memory), lost the order of
`ProxyJump` and `ProxyCommand`, approximated `Match user` and brought an MPL-2.0 dependency; an
upstream callback would have fixed only the first. The reader lives in `crates/ssh-config`
(lexer, keyword table, `match.c` patterns, our own `glob(3)`, the passes) and reads files
through a small provider trait: the real one opens without blocking and reads from the checked
descriptor, an in-memory one serves tests, fuzzing and imported bundles. It is lenient only
where OpenSSH's answer depends on how it was built: a keyword 10.6 does not know is reported,
not refused (Fedora adds `GSSAPIKexAlgorithms`), algorithm names are checked as lists,
forwarding specifications by their arguments. `Match exec`, `localnetwork` and `version` are
never run or looked up: a block they would decide does not apply, and the criterion is
reported. Where such a block, or one that follows from it, would set how the server is reached
(`ProxyJump`, `ProxyCommand`), its revoked keys or whether names are made canonical, the host says so
(`ResolvedHost::undecided`), and no import makes a connection of it. Jump hops are resolved as `ssh` runs them: the first through its own
configuration, each later one as `ssh -J <earlier hops> <hop>`, so its own `ProxyJump` and
`ProxyCommand` do not apply; their host and user are checked, so a chain `ssh` would refuse on
connecting is refused here at once. `ssh -G` is the oracle:
comparison tests on fixed files and a property test on generated ones. `~/.ssh/config` and then
`/etc/ssh/ssh_config` are resolved, as `ssh` does. The local user and home folder (the default
user, `%u`, `%d`, `Match localuser`, `~` in options, where `~/.ssh/config` is) come from the
password database entry of the process's user id (`getpwuid_r`), as `ssh.c` takes them, never
from `$USER`, `$LOGNAME` or `$HOME`; only `~` in an `Include` follows an absolute `$HOME`, because
OpenSSH's own `glob(3)` expands it so (2026-12-22). An import or a shared source is read from its own
text and the files that came with it only: nothing on this computer is opened for it (an
`Include` it cannot satisfy is reported), `${VAR}` sees no environment whatever the caller
passes, its errors quote none of its text, and every `%`, `${}` or `~` expansion is reported;
the user's own `~/.ssh/config` and `/etc/ssh` are the only files read from disk, under
OpenSSH's owner and mode rule checked before their content is parsed. `HostKeyAlgorithms` and
`CASignatureAlgorithms` that can widen the defaults are powers too (a connection has no
algorithm lists of its own to edit: the defaults are secure and follow upstream, 2026-12-22);
options that apply but
that Asya Connect does not carry (`SendEnv`, `SetEnv`, `RemoteCommand`, forwardings) are listed.
A `ProxyCommand` runs only after the user approved that exact command on this
computer, whether it comes from `~/.ssh/config`, an import or a shared source (`Match exec` is never run); the approval is
local state keyed by the source, the connection and a digest of the command, and any change asks
again (10.3). `HostKeyAlias`, the known-hosts and revocation file options (fields of the
connection since 2027-01-02) and every expansion are powers too: an alias makes another host's saved key vouch for this server, so the host-key
screens show the alias next to the real host.

**On Windows** (2027-01-02, from the source of OpenSSH for Windows): the system's file is
`%ProgramData%\ssh\ssh_config`. In an `Include` both `/` and `\` divide and nothing can be quoted;
drive letters, `~\` and `__PROGRAMDATA__` are known, network paths are refused, and a pattern tells
capital and small letters apart, as there. The user's name is in small letters, `domain\user` for an
account of a domain. `%i` is 1, as `getuid` always answers in that `ssh`: a number of our own would
name another file than `ssh` does. Instead of owner and mode, the access list decides who could have
written a file, and that of its folder too, which is stricter than `ssh`. The system's file is opened
as the system's known hosts are: a link on the way to it is an error and is not followed. Patterns are
matched by bytes, and only `!` negates a `[…]`. Windows itself is known by its SID, not by its name. An imported file is read by
one set of rules on every system. `IdentityAgent` and `SSH_AUTH_SOCK` are checked on every system: a
pipe only as `\\.\pipe\` and parts that are neither empty nor `.` or `..`, any other path neither on
the network nor a device; what is refused is dropped and reported. Otherwise Windows would sign in to
somebody's server with the user's account. OpenSSH's own reading turns two backslashes into one, so a
pipe is written `//./pipe/x` or with every backslash doubled.

russh had 49 GitHub advisories on 2027-01-02 (40 when it was measured, 36 of them in 2026), found by audits: exact version pins,
`cargo-deny` in CI and prompt updates are part of using it, and the worker's confinement is what
contains the next one.

### 4.2 RDP: IronRDP (measured 2026-12-22, `research/m0/protocols/`)

**IronRDP** 0.19 with `ironrdp-client` as the engine inside the RDP worker, pinned exactly.
Live against xrdp 0.10.7 and FreeRDP's shadow server: TLS, CredSSP with NTLM (a wrong password
is refused before a session opens), EGFX with H.264 (AVC420) and RemoteFX progressive, legacy
bitmaps, keyboard and mouse, resize through Display Control; first frame in 0.4 to 0.8 s on
loopback. Read in the source, not yet run: Kerberos, RD Gateway (`ironrdp-mstsgu`: WebSocket,
HTTP and RPC-over-HTTP transports), multi-monitor, clipboard, audio, drive, printer and USB
redirection, auto-reconnect, server redirection, AVC444. Upstream has about 60 fuzz targets and
no advisories.

Rules for using it, from the measurements:

- Always `CertificateValidation::Strict` with our pinning callback (**the default accepts any
  certificate**), and always a connection timeout (the default is 900 s).
- A `tracing` filter in the worker keeps `ironrdp_connector::credssp` at `info`: at `debug` it
  logs the whole NTLM exchange, enough to crack the password offline. Fixed upstream as well.
- Liveness is ours until upstream has it: IronRDP never advertises heartbeat support, so a frozen
  server left the session open (99 s measured). We advertise it upstream and keep a no-data
  watchdog. 150 to 250 lines.
- The password is a plain `String` in IronRDP; we send a zeroising change upstream and, until
  then, hand it over as late and drop it as early as the API allows.
- Ours to write: smart-card redirection on Linux through PC/SC (1,500 to 2,000 lines), drive
  redirection confined to the chosen folder, the certificate pin store.
- **H.264** (decided 2026-12-22): OpenH264 built from source carries no patent licence, and
  IronRDP's loader accepts only Cisco's own binaries. Order of decoders: the system's hardware
  decoder through VA-API behind IronRDP's `H264Decoder` trait, where the distribution's drivers
  offer H.264 (some, Fedora's Mesa among them, leave it out for patent reasons); otherwise Cisco's OpenH264 binary,
  downloaded on first use only after the user agrees (as Firefox does); otherwise RemoteFX
  progressive, which needs no patent licence and which Windows and xrdp both offer. The decoder
  runs in the confined worker.
- The Windows Server evaluation VM is needed before M5 is done: Kerberos, AVC444, auto-reconnect,
  RD Gateway, licensing and Windows logon errors cannot be tested with xrdp or FreeRDP.

### 4.3 VNC: our own RFB client

RFC 6143 with the encodings Raw, CopyRect, Tight, ZRLE, the pseudo-encodings for cursor and
desktop size, and the security types VeNCrypt (TLS with certificate checks, X.509 and plain over
TLS) and RA2. Plain VNC without TLS is marked in the session header as unencrypted (protocols
skill). Written in M6 by us: the protocol is small, and no maintained Rust client covers it.

### 4.4 Terminal core: `alacritty_terminal` (measured 2026-12-22, `research/m0/terminal/`)

Five cores were measured: `alacritty_terminal`, wezterm's `wezterm-term` (`termwiz` is only its
parser library), `rio-vt`, `vt100` and `avt`, with esctest2 (640 tests each, xterm
expectations), vttest menus 1, 2 and 8, throughput, hostile inputs, property tests and fuzzing.

**`alacritty_terminal`** 0.26, pinned, using only `Term` and its `vte` parser inside the session
worker (not its pty or event-loop modules). Copying and saving text use our own extraction
(`crates/terminal/src/extract.rs`), because of two mistakes of 0.26.0 with wide characters:

- It answers what an interactive terminal must (device attributes, cursor reports, mode reports,
  kitty keyboard, colour queries through us) and has no screen read-back, no title report and no
  image decoding: less for a hostile server to use.
- Its character widths agree with glibc's `wcwidth`, which programs on the server use, on 19 of
  20 samples (wezterm-term 15, rio-vt 14): fewer broken lines in vim and tmux.
- 33 crates, all permissive, no C or C++, no threads; 101 to 118 CPU instructions per byte
  (3.4 to 5.6 times cheaper than wezterm-term).
- Per-line damage with column bounds, scrollback control, selection, regex search, reflow,
  OSC 8 links, bracketed paste, mouse modes, kitty keyboard, alternate screen, synchronised
  output, true colour.

The price: wezterm-term emulates xterm better (esctest 339 against 278 passes), mostly in
left/right margins (DECSLRM), which alacritty_terminal lacks; it also lacks soft reset (DECSTR),
blink, and cursor save in mode 1049. wezterm-term was not chosen because it is not published on
crates.io, pulls 218 crates including image codecs and starts a thread per terminal. We send the
missing pieces upstream as needed.

Rules, from the measurements:

- The grid is never narrower than 2 columns (a 1-column grid panicked or allocated without bound);
  fixed upstream as well.
- OSC strings and titles are capped by us (an endless OSC string grew to 1 GiB) and combining
  marks per cell are capped (10 million on one cell took 44 s); both sent upstream.
- OSC 52 clipboard writes off by default, never reads; colour and size queries answered from our
  own theme and window; the sandbox limits the worker's memory (2.2).

Built in `crates/terminal` (2026-12-22), in the worker, behind a filter that sees every byte
before `vte` does:

- **Replies never echo what the server wrote**: device attributes, status and cursor reports,
  mode reports (the number only), colour queries from our palette and size reports from our cell
  size are answered; title reports, DECRQSS and DECRQCRA are not. Replies are capped at 64 KiB.
- **Kitty keyboard is off**: alacritty_terminal keeps the mode stack but encodes no keys, so
  announcing it would be a lie.
- **OSC 52 is refused**, read and write; the window shows a notice at most once a second. OSC 8
  links only for `http`, `https` and `mailto`, at most 2083 bytes, no control, space or direction
  characters; `mailto` only as a plain address, without `?` parameters (mail programs take
  `attach=` and other headers from them; decided 2026-12-22).
  OSC strings over 4096 bytes are dropped whole (a byte-level shadow of `vte`'s state machine,
  checked against `vte` by differential property tests); titles plain, at most 1024 bytes; at
  most 16 combining marks per cell.
- **Scrollback is bounded by cells as well as by lines**: 24,000,000 cells (549 MiB), which is
  100,000 lines up to 240 columns, 50,000 at 480, 25,000 at 960 and 11,718 at 2,048.
  `alacritty_terminal` 0.26.0 bounds lines only, and its reflow leaves buffers longer than their
  lines. So a change of width goes in steps of a quarter at most when it gets narrower, and every line
  gets a buffer of its own length after each. The rows change first, at the old width, so that what a
  lower screen pushes up is kept. Each change of width and each pass over the buffers is a step of its
  own. What is more than 1,000,000 cells of work is left to `Terminal::feed`, which does one step
  between two answers to the window and goes to the newest size only; no output is parsed and no frame
  made until it is finished **[measure: `crates/terminal/examples/step_costs.rs`]**. A terminal takes 1,975 MiB at most, for a moment while
  its width changes **[measure: `crates/terminal/tests/memory.rs`]**.
- **Work per step is bounded**: `ESC # 8`, erases, scrolls and `CSI n b` (REP) touch many cells
  for few bytes, in insert mode (`CSI 4 h`) every printed character shifts the rest of its
  line, and a line feed at the bottom of a scroll region moves the region's lines, so the filter
  counts their cells (a repeated character 16, a line more in insert mode; a byte of text 1, a
  line more in insert mode; a line feed a line, and 8 for each line it moves) and ends a step
  after one screen's worth (at least 64 Ki cells), also inside a sequence, where line feeds run
  too; `Terminal::feed` parses until a deadline and returns what it took, and the
  worker answers the window between steps. The filter follows insert mode as `vte` and `Term`
  do (`CSI … 4 … h`/`l` without intermediates, reset by RIS) and takes the emulator's own mode
  before every step. It follows the scroll region (`CSI t ; b r`, reset by RIS, `CSI ? 3 h`/`l`
  and a resize) without the emulator, which does not tell it. The lines a line feed moves are
  the region's when it starts below the top row, and the ones below it when it starts at the
  top, so none on a whole screen.
  Counted the same way, after a reading of every operation of `Term` 0.26.0: a wrap (a line feed
  for one character after `ESC 8`), reverse index, a tab (without tab stops it runs through the
  line), `CSI ? 3 h`/`l` and `CSI ? 1049 h` (a screen cleared for each), and `CSI 22 t` (a full
  title stack moves 96 KiB for each title pushed: 2,048 cells). `CSI n Z` with no tab stop left
  of the cursor went through the line up to 65,535 times, 134 million columns for 8 bytes; the
  guard ends it when the cursor no longer moves, which changes nothing it does. One operation
  cannot be split: RIS and `CSI 3 J` free the scrollback in one piece, in a step of their own.
  The weights of a moved line and a title are derived, not yet measured alone: 97 ms for a step
  of 4,096 line feeds at 2048 by 1024 when each counted as 1, and the bytes a push moves.
  A repeat larger than what is left of a step is **split, never shortened** (decided
  2026-12-22, after a review showed that cutting it by the screen's geometry was wrong for a
  wide character on an odd number of columns and for combining marks on small screens): the
  sequence reaches the parser made unknown (an intermediate `$`), then `CSI k b` for what fits,
  and the rest in the next steps before any further input; the worker feeds again while
  `Terminal::output_pending` says so. `vte` 0.15.0 changes the repeated character only when it
  prints one, so the parts add up to exactly the repeat for every width and mode, scrollback
  and view included; a differential property test against an unfiltered `Term` checks the
  screen, the scrollback, the cursor and the modes.
  Measured in release with `crates/terminal/examples/step_costs.rs` (2026-12-22, AMD Ryzen AI
  9 HX 370, 12 cores and 24 threads, while other builds kept the load average between 135 and
  176), 4 KiB of each fed one step at a time at 2048 by 1024, mean and longest step: REP
  2.4 and 37 ms, REP of a wide character 3.4 and 23 ms, REP in insert mode 8.3 and 88 ms, text
  in insert mode 7.5 and 11 ms, DECALN 7.4 and 42 ms (one DECALN is a step there); at 80 by 24
  and 200 by 50 every mean stays under 0.4 ms. Under that load the longest steps are mostly
  the scheduler's preemptions (up to 53 ms even at 200 by 50, where the means are 0.1 to
  0.4 ms); the earlier 36 ms for DECALN was measured on a quieter machine, and a review saw
  70 ms under load. Before the work was split into steps one call took 0.9 s of REP and 11.7 s
  of DECALN; before REP counted insert mode and wide characters, one step of REP in insert mode
  took 9.3 s and one of wide REP 200 ms at the largest size. The cost of a repeated character
  comes from the same example (fastest of seven runs: a DECALN cell 2.6 to 3.5 ns, a narrow
  repeated character 8.6 to 12.8 ns, a wide one 17.6 to 25 ns, and about 71 ns while a flood
  grows the scrollback to its limit).
  A server can still keep its own worker busy (4 KiB of REP in insert mode at the largest size
  is minutes of work), never the window.
- **Synchronised updates** (mode 2026) hold frames back at most 150 ms between two frames: the
  time counts from the first hold since the window was last brought up to date, so an update
  that ends and another that begins (in one read or across reads) do not renew it (a review
  found that renewing let a server hold frames back for good, 2026-12-22). `vte`'s own 2 MiB
  buffer is never used, since it parses the whole update in one go.
- **Frames** are rows re-encoded and diffed against the rows last sent (exact by construction,
  alacritty's own damage is not used), in chunks of at most 48 KiB, at most two frames in flight;
  a new title goes only with a frame, so at most one title per frame.
  Their types live in `crates/terminal-wire`, which has no emulator: the main process's
  `TerminalSession` accepts only sizes the window asked for (each frame names the resize it
  follows), at most one screen of cells per frame, one-column characters in text spans and
  width-checked clusters, cursor and overlays inside the grid; copied text, hyperlink and search
  answers only after the window's own question (one copy at a time, at most 16 MiB), the link and
  title checked again, the bell and clipboard notices at most once a second; no frame beyond
  two after the last one the window reported shown, no second title before a frame. A message
  it refuses ends the session.
- **Search** runs on a budget (100 ms, 10,000 counted matches, 2048 highlighted); copies over
  16 MiB are refused and sent in 32 KiB chunks.
- **Paste** follows xterm's `allowPasteControls=false`, bracketed by the mode when it starts.
  It is always shown for review above 5 KiB, when it holds control characters (removed), a
  direction control or another invisible character (Default_Ignorable_Code_Point, U+2028, U+2029
  and U+FFF9 to U+FFFB; ZWJ, ZWNJ and the variation selectors only where no script needs them: at the
  start, after ASCII or in a run, 2027-01-02), or when it was copied with hidden cells (concealed or in
  the background colour, 10.5); no setting turns these off, since pastejacking works through
  them. A line break that would run at once (bracketed paste off) also asks by default; that
  one question each user can switch off, for one connection or for all, kept in local state so
  no source can switch it off (2026-12-22, DESIGN "The editor's Terminal page"). The types keep the
  two apart: the setting is an argument of `PasteReview::confirmation`, which applies it to the
  line-break question alone; a paste with any of the other reasons is a `Review`, which names
  all of them and also says when lines would run at once. The window sends
  the mode it reviewed with; the worker refuses a paste whose mode changed since, and refuses keys,
  text and mouse input while a paste is open.
- `vte` and alacritty log session content through the `log` crate, so the worker never connects
  `log` to anything.
- **A `vte` 0.15.0 bug, worked around** (found by our differential test): a character split
  between two reads loses the byte after it when an incomplete sequence follows, so an ESC can be
  lost and a query printed as text. Until a fixed `vte` is released, the filter holds back a
  trailing incomplete UTF-8 sequence (at most 3 bytes) until the next read; with it the stream
  parses exactly like an unsplit one; a review confirmed the hold-back is correct. The owner
  approved it as the lasting answer and decided not to report the bug upstream (2026-12-22):
  `vte` stays pinned to 0.15.0, and a new version is taken only after the differential test
  shows whether the hold-back is still needed.
- **An `alacritty_terminal` 0.26.0 bug, guarded** (found by fuzzing): a block selection that
  starts right of the last column makes `selection_to_string` index past the grid and panic.
  `Terminal::selection_range` drops such ranges before anything reads the grid with them. Not
  reported upstream (the owner, 2026-12-22).
- **Another `alacritty_terminal` 0.26.0 bug, guarded** (found by our frames property test,
  2026-12-22): while the view is scrolled into the scrollback, `Grid::scroll_up` raises the
  view's offset by every line a scroll moves, also when the region does not start at the top
  and nothing went into the scrollback (`CSI M`, `CSI S`, a line feed at the bottom of a lower
  region). The offset passes the scrollback and drawing the view reads outside the grid: a
  wrong line, or a panic once the offset is far enough past, which any server could cause
  while the user reads the scrollback. `Terminal::feed` brings the offset back inside the
  scrollback after every step. Not reported upstream, as decided for the bug above.

### 4.5 HashiCorp Vault and OpenBao: `crates/hashivault` (2026-12-22)

The vault-client helper's library: HTTP/1.1 over the socket the broker opened, TLS inside the
helper, Vault's JSON parsed there and nowhere else. It opens no connection and resolves no name:
`Client::connect` takes a connected stream (any `AsyncRead + AsyncWrite`; the tests use their
own sockets and in-memory pipes), connected to what `VaultAddress::connect_target` names.
`localhost` is never handed to the system resolver, which may fall through to DNS and its
search domains when `/etc/hosts` lacks it: it is `127.0.0.1` then `::1` (RFC 6761 section 6.3,
as browsers do), so a plain `http://localhost` address cannot send the token to whoever answers
a lookup. Live-tested against HashiCorp Vault 2.2.3 and OpenBao 2.7.4. A server that shows an authority's
certificate as its own (`openssl req -x509`) is accepted only when the CA file holds exactly that
certificate, for the names and dates in it; otherwise the error says what the server needs.

- **Requests**: KV version 2 (a secret or one version of it, its metadata, listings for the
  credential picker; deleted and destroyed versions are their own errors), the SSH secrets
  engine (`sign/<role>` and the CA's `public_key`), sign-in by token (checked by
  `lookup-self`), `userpass` and `ldap`, OIDC in the browser, and `lookup-self`, `renew-self`
  and `revoke-self`. Every request carries `X-Vault-Request: true`; a namespace goes in
  `X-Vault-Namespace`; mounts are any path (`team/kv`); the token only in `X-Vault-Token`,
  marked sensitive. Mounts, secret paths, roles and user names may come from a shared source,
  so every segment is checked (not empty, `.` or `..`, no control, line-separator or
  direction-changing character) and percent-encoded: none can add a `/`, `?` or `#` of its
  own. A host whose last label is a number (`127.1`, `0x7f.0x1`, `2130706433`) is refused, as
  the broker refuses it, rather than read as an address in a shorthand.
- **HTTP: hyper 1's connection API** (`hyper::client::conn::http1`), because it runs one
  HTTP/1.1 connection over a stream it is given, which is exactly the broker's model, and is
  the most widely used HTTP implementation in Rust (MIT, actively maintained). `ureq` 3 can be
  handed a stream only through its `unversioned` transport API, which is outside its semver
  promise; `reqwest` brings a connection pool and its own resolver, which the helper must not
  have.
- **TLS: rustls 0.23 with its default aws-lc-rs provider**, TLS 1.3 and 1.2 with rustls's safe
  defaults, preferring the post-quantum hybrid key exchange `X25519MLKEM768`, so a recording of
  today's Vault traffic cannot be read later. rustls 0.23.48 deprecated its `ring` provider for
  lacking post-quantum key exchange. AWS-LC's code is under Apache-2.0, ISC, MIT and
  BSD-3-Clause since its OpenSSL-derived files moved to Apache-2.0 (the `LICENSE` of
  aws-lc-sys 0.48, read 2026-12-22), all compatible with GPL-3.0; `deny.toml` gains ISC for it
  and for `rustls-webpki`. ALPN offers `http/1.1` only.
- **Older tokens** are removed at a start only if the one taken up is still the one the store gives, read
  again right before; they are revoked before they are deleted, so a cancelled start leaves none that
  works.
- **Only an authority** (`cA: TRUE`) vouches for others; rustls does not check this of a trusted
  certificate, so we do. A server's own certificate is left out of the system's store; in a CA file it
  counts only for the server that shows exactly it, and the names in it.
- **Whom to trust**: the system's CA store, or only the CAs of a file the user chose, as
  `VAULT_CACERT` does. The system store is the bundle the distribution's tools write (on Fedora
  `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` from `update-ca-trust`, so a company CA
  installed on the system works), the first found of a fixed list of five paths covering the
  Fedora, Debian, Arch, openSUSE and Alpine families. It is read by our own few lines, not by
  `rustls-native-certs`, which takes `SSL_CERT_FILE` and `SSL_CERT_DIR` from the environment:
  whoever sets a process's environment would choose whom it trusts. (The helper also starts
  with an empty environment, 2.2; a test runs a child process with both variables naming a CA
  and checks the system store refuses that CA.) Not `webpki-roots`, which would ignore the
  company CAs the system trusts; not `rustls-platform-verifier`, which on Linux reads the same
  store through more code and the same variables. There is no way to accept any certificate.
  The helper reads the system store before it confines itself; a chosen CA file is opened by
  the main process and its bytes handed over. Only a missing file moves on to the next path:
  one that exists but cannot be read fails, never falling back to another bundle.
  On Windows and macOS the main process reads whom the system trusts, as a locked process cannot, and
  sends it as a CA file, anew for every request (2027-01-02). Windows: the user's `ROOT` store, what is
  valid now and may identify a server, without what Microsoft withdrew (the notes beside a root:
  distrusted from a day on, or for servers) and without `Disallowed`. A root trusted only for what it
  signed up to a day is left out whole, as our TLS library knows no such day. macOS: the trust settings
  of the user, the computer and the system, in this order. Only a setting for TLS servers or for
  everything, without any limit (host, program, use of the key, forgiven error), makes an authority;
  one that denies, or that cannot be understood, wins over all others of its domain. On every system
  the helper leaves out an authority whose own certificate is not valid today, in the system's bundle,
  in a chosen CA file and in what the main process sends: `rustls-webpki` does not look at those dates. If a store cannot be read there is no request. Windows fetches
  rarely used authorities only when one of its own programs meets them; such a server is refused until
  its CA file is chosen.
- **Inside Flatpak** (checked 2026-12-22 on `org.freedesktop.Platform` 25.08): `/etc` in the
  sandbox is the runtime's, so the first path found is the runtime's own bundle
  (`/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`, Mozilla's authorities, fixed when the
  runtime was built), and a company CA installed on the host is not trusted; until packaging
  answers this, such a user chooses the CA file. The host's trust reaches a sandbox two ways:
  `flatpak run` starts the host's `p11-kit server` for the `p11-kit-trust` module and the
  runtime loads it through `p11-kit-client.so` (`P11_KIT_SERVER_ADDRESS`), which only PKCS#11
  readers (GnuTLS, NSS) see; and the `host-etc` filesystem permission mounts the host's `/etc`
  read-only at `/run/host/etc` (Flatpak refuses `/etc` paths in a narrower `--filesystem`).
  Packaging must take one of them for the Flatpak (ROADMAP M7): read the host's bundle from
  `/run/host/etc` under `host-etc`, at the cost of the whole host `/etc` being readable to the
  app, or read the trust anchors from the p11-kit server through PKCS#11, which needs a PKCS#11
  client in the main process or the helper. Native packages (`.rpm`, `.deb`) read the host's
  bundle as they are. `http://` is accepted only to `localhost`, `127.0.0.0/8` or `::1` (a
  development server), so a token never crosses a network unencrypted. TLS client
  certificates (the `cert` auth method) are not supported yet.
- **Bounds**: 1 MiB per answer (a larger `Content-Length` is refused before the body is
  read), 64 KiB of headers, JSON nested at most 32 deep (checked before parsing), 15 s for the
  handshake and 30 s for a request with its whole answer. Redirects are followed at most three
  times, only 307 and 308 (method and body kept, which is what a standby node sends), only
  to the same scheme, host and port, and only under the address's API root (`<prefix>/v1/`),
  with no `.` or `..` segment, encoded or not, and none of `;`, `\`, an encoded `/` or `\`, or a
  double-encoded `%` (`%252e`), which some servers and proxies read as path syntax (none is in
  a path this client builds; a secret whose name holds `%` and a hex digit, `;` or `\` is
  therefore not reached through a redirect): the socket reaches one server, a redirect
  elsewhere is an error naming that server, never followed, and a redirect cannot turn a
  request with the token into one for another application behind the same reverse proxy.
- **Errors** are typed and never hold a secret or a body. `serde_json`'s own messages can
  quote the value they did not expect, so a response that does not parse says only what was
  being read. Vault's own `errors` messages are kept, at most four of 256 characters, with
  control, line-separator and direction-changing characters, and those that draw nothing (the rule of
  `asya-connect-model` for names), written as escapes. Every other
  text from the server that is returned to be shown is escaped the same way: KV field names
  and custom metadata, a certificate's key id, extensions and critical options (in each, two
  names that escape alike are refused, never merged, so one cannot hide the other); listed names and principals that hold such a
  character are refused, since they are also used as names.
- **Secrets in memory**: tokens, passwords, secret fields, authorisation codes and nonces are
  in wiped types that print `[redacted]`; request bodies holding them are written once into
  wiped memory of their final size; answers are read into a buffer that wipes every allocation
  it leaves behind; a KV field's JSON is copied once from that buffer into wiped memory; the
  request path, whose query holds the OIDC code and client nonce at the completion, is built in
  wiped memory of its final size. What cannot be wiped is listed in 10.5; the helper ends after
  its request, which is what contains it.
- **Signed SSH certificates** are decoded with `asya-connect-hostkeys`'s bounds and its CA-signature
  check over the exact bytes received (SHA-1 RSA and DSA signatures never accepted). What is
  compared, all of it before the certificate is used:
  - the type: a user certificate, and its type word names the encoded type;
  - the key: exactly the public key that was sent (the private key never leaves the main
    process);
  - the principals: exactly the set asked for; when none were asked for (the role's
    `default_user`), at least one, since none means "anyone" to OpenSSH, and each a plain user
    name (no space, comma, control or direction-changing character);
  - the validity: `valid_after` no more than 60 s in the future, `valid_before` in the future
    and no later than now plus the time to live plus 60 s. A time to live is always sent: the
    caller's, or Asya Connect's default of 10 minutes, never the role's `ttl`, which may be days
    (Vault refuses a time to live above the role's `max_ttl`, so the default is kept short);
  - the extensions: either exactly the set asked for, names and values (`Extensions::Exactly`,
    which needs them in the role's `allowed_extensions`), or, taking the role's
    `default_extensions` (`Extensions::RoleDefault`, which works with any role), no permission
    (`permit-*`, `no-touch-required`) beyond the ones the caller accepts, by default
    `permit-pty` and `permit-port-forwarding`;
  - the serial: the answer's `serial_number`, plain hexadecimal (no sign, no `0x`, separators
    only between digits), equals the certificate's;
  - the CA: the pinned CA key, when the caller has one.

  Critical options (`force-command`, `source-address`, `verify-required`) are not refused, since
  the SSH server enforces them, but are returned, escaped, for the interface to show before the
  certificate is used.
- **OIDC**, checked against Vault's `vault-plugin-auth-jwt` and OpenBao's
  `builtin/credential/jwt` sources (2026-12-22): Vault is the OIDC client, so it generates the
  `state`, the OIDC `nonce` and the PKCE verifier (`oidc.WithPKCE` for the code flow) and checks
  the ID token itself. Asya Connect sends a random 256-bit client nonce with `auth_url`, which Vault
  requires back at the callback, so an intercepted code is useless to anyone else; checks that
  the authorisation URL is `https` (or `http` to this computer), carries exactly one `state` and
  one `redirect_uri`, and that the redirect URI is ours; and answers the browser on
  connections that the main process accepts on the loopback address and hands over, by default
  `http://localhost:8250/oidc/callback` as Vault's documentation and CLI use. For `localhost`
  they are `127.0.0.1` and `::1` both, since browsers often try `::1` first: a program holding
  `::1` would otherwise receive the callback. The broker leaves `::1` out only when the
  computer has no IPv6 loopback (`EADDRNOTAVAIL`), never when another program holds it. Only a
  request at that path, with that `Host` (against DNS rebinding) and that `state` is taken;
  others get an error page and are ignored, never counted towards ending the sign-in, so a web
  page that floods the port cannot cancel it (at most 16 connections live at once, each for at most 10 s,
  which the main process measures and enforces itself; a further one waits in the system's queue; at
  most 256 in one sign-in; after the last one the browser has 11 s more, then the sign-in ends and says
  that something floods the port). Query and `form_post` answers are both read; the page shown is fixed text
  with `Content-Security-Policy: default-src 'none'`, and it is written to the browser before
  the sign-in goes on. The wait is at most 10 minutes, the time Vault keeps a sign-in's state.
  The sign-in completes on a new connection, since the browser may take minutes. OpenBao's `direct` and `device` callback modes are not used; Vault's login MFA is
  reported as not supported yet.
- **Token life**: a sign-in returns the token and its lease to the caller, which keeps the
  token in the system's credential store (the platform crate); the lease says when to renew (after two
  thirds of its time to live, as Vault's `LifetimeWatcher`), and a renewal reports when Vault
  gave less than asked (the token nears its maximum and a new sign-in will be needed).
- **Tests**: unit and property tests for every parser; in-process fake servers for what is
  sent, redirects, limits, timeouts, truncated and hostile answers, TLS (unknown CA, a CA
  impersonating the trusted one by name, wrong name, wrong IP, expired, a CA named by
  `SSL_CERT_FILE`) and a whole OIDC sign-in on `127.0.0.1` and `::1` with forged, stray,
  flooding and rebinding requests; the `hashivault_answers` fuzz target, which also fails on
  any unescaped server text; live tests (`tools/hashivault-live.py`) against Vault and OpenBao
  in dev mode, a Vault with TLS, Dex as the OIDC provider and glauth as the LDAP directory, in
  one podman pod published on 127.0.0.1 only, images pinned by digest, the containers' output
  (with the dev servers' root tokens) in log files in a private folder rather than the
  journal: KV with versions and a custom mount, userpass with its policy, renewal and
  revocation, root tokens, SSH signing with the role's defaults and exact extensions, checked
  also by `ssh-keygen -L`, OpenBao namespaces, LDAP, OIDC through Dex for both servers, TLS by
  name and by IP with a chosen CA, and refused by the system store and for a wrong name.
  OpenBao 2.7 ships no LDAP auth method of its own, so LDAP is tested against Vault only;
  Vault's namespaces are an Enterprise feature, so namespaces are tested against OpenBao only.
- **Not here**: KV version 1, response wrapping, Vault's login MFA, the `cert` auth method,
  OpenBao's `direct` and `device` OIDC modes.

**The vault-client helper** (2026-12-22; `crates/worker`, `crates/ipc`, `crates/broker`,
`crates/core`, `crates/platform`). Every request to a Vault or OpenBao server runs in a
`vault-client` role of `asya-connect-worker` started for that one request, so the main process
parses nothing the server sent:

- **The role** (`crates/worker/src/worker/vault_client.rs`): the handshake, then the system's CA
  store read from its fixed paths (the only files it ever reads; a failure is reported only to a
  request that needs that store), then confinement: seccomp with no `socket`, `connect`, `bind`
  or `listen`, Landlock with no folder at all, so
  every `open` answers `EACCES`, the namespace walls (it needs no file and no network of its own:
  every socket comes from the broker), non-dumpable, no core dumps; reduced isolation only when
  the user allowed it for sessions. Then `Ready` with the facts, one request, its answer, exit. A
  channel that closes ends it at once, whatever it was doing, and a panic is reported as `Fatal`.
- **The messages** (`asya_connect_ipc::vault`, protocol version 3 since 2027-01-02, each bounded and
  checked while it is decoded): main → helper `Request` (address, namespace, trust, the two timeouts,
  the operation and its names) with its handles in a fixed order (`VaultRequest::receive_secrets`):
  the token or password in one-shot memory, the chosen CA file in another, and an empty room for the
  answer, all three made by the main process; then `Stream` with the connection to the server, a
  second one during an OIDC sign-in, and each connection of the browser to the redirect URI, which the main process accepts
  itself (at most 16 alive at once, 256 in all). Helper → main: `Ready`, `Fatal`, `OpenUrl`,
  `NeedStream`, `Took` for every connection it has, `StreamDone` for every connection of the browser it has closed, `Failed` (the library's error kinds, server
  messages escaped and cut) and `Done` with the length of the answer it wrote into the room, at most
  8 MiB: KV fields as wiped text, a listing, metadata, a certificate's wire bytes and fields, a CA key,
  a sign-in's token and lease, a token's lease, a renewal. Handles travel only to the helper, and their
  number is part of a message's type: another number is refused. A secret is read once into wiped
  memory and zero-filled behind the reader; one that was never sent, or was accepted and never read,
  is zero-filled when it is dropped. The token, a password and a secret's fields never travel in a
  message.
- **The broker** connects to exactly `VaultAddress::connect_target`: an IP literal, or for
  `localhost` both loopback addresses, raced without the resolver (`Broker::open_addresses`), so
  an `http://localhost` token never goes to DNS; any other name through the system's resolver (it
  is always `https`). For OIDC it opens the redirect URI's listeners (`listen_loopback`:
  `127.0.0.1`, and `::1` with `IPV6_V6ONLY` for `localhost`, left out only when the computer has
  no IPv6 loopback); a port another program holds stops the sign-in before any helper starts.
- **The main process** (`asya_connect_core::VaultClient`): the sign-in's port,
  then the helper, started with no environment and its channel; its report is read into an
  `Isolation` and the system is asked whether it is so (on Linux a seccomp filter of its own,
  `no_new_privs`, no tracer, limited memory), as for a session worker. Only then is the connection to
  the server made and the request sent. The credential's memory is overwritten at the helper's next
  step, and its copies of the descriptors are closed once they were sent.
  During an OIDC sign-in, and only then, the helper may ask once to open a page: the URL must
  pass `check_auth_url` for **this** sign-in's redirect URI and be a `WebLink` (`https`, or
  `http` to this computer), then it goes to the desktop's services (`UrlOpener` for
  `DesktopServices`); and once, after that, for the second connection, made exactly as the first.
  The answer is read from its room into wiped memory, decoded with bounds, checked to answer
  this operation, and every text in it made plain; names that become the same after that are
  refused. A signed certificate is decoded and checked again here (`UserCertificate::from_wire`
  and `check`: signature, key, principals, validity, extensions, the expected CA), and its
  fields must equal the helper's. Anything else from the helper (garbage, a second `Ready`, an
  answer to another operation, an answer longer than its room, a page or connection out of
  turn) is a protocol break: the helper is killed. Every request has a deadline (its two server
  timeouts, the OIDC wait, and 10 s); a helper still there then is killed, one that answered is
  given 2 s to exit, and dropping the request kills and collects it.
- **The account** (`asya_connect_core::VaultAccount`): the token lives only in the system's credential
  store (`SystemTokenStore`, section 6), one item per
  server address and namespace; it is read from there at each use and dropped, wiped, right
  after. While the account exists and is signed in, a timer renews the token at two thirds of
  its time to live, asking for the first lease again; Vault giving less is reported as capped,
  and a failed renewal is tried again until the token expires (after half the time left, at least
  1 s and at most 30 s). Two renewals are at least 5 s apart (`RENEWAL_FLOOR`), so a server that
  gives a few seconds at a time does not have a helper started for it ever faster; a token that
  would expire before then is left to. A renewal that gives no time (`lease_duration` 0) means
  that the token has expired: only a lookup or a sign-in says 0 for a token that never expires,
  and a lookup that says 0 together with an `expire_time` is a token in its last second.
  A store that kept the new token but could not remove the older one counts as signed in, and the
  account says so (`OldTokenRemains`), with whether the older one may still be valid: not when it is
  from an earlier sign-in, which is revoked (best effort), but always after a token the user gave. The
  next start tries to remove it again, without a prompt. A sign-in cancelled after its answer arrived
  revokes the new token; one cancelled while the token is being stored is settled by reading the store
  back. A token that the helper had received and the main process had not is lost, and expires by
  itself.
  - **Who refused** (2027-01-02). Only a 403 whose body is Vault's `{"errors": [...]}` with at least
    one message is Vault's refusal. A 401, or a 403 with any other body, is a proxy's, a firewall's
    or a captive portal's (`NotVault`): it counts as no answer, so the timer tries again, a start
    leaves the token kept, and a sign-out says that the token was not revoked.
  - **A 403 is no proof that a token is dead.** Vault 1.17 and later add `invalid token` to
    `permission denied` for a token that is revoked, expired or unknown (`TokenInvalid`): that is
    proof. OpenBao (2.0 to 2.6) and older Vaults say only `permission denied`, and every server
    says the same of a live token whose policies do not allow the request, or that is used from
    outside its `token_bound_cidrs`. The latter is checked before any request is handled,
    `lookup-self` included, and such a token works again from its own network. So after
    `permission denied` to a renewal or a revocation the token is looked up. Vault knows it: the
    renewal reports "renewal not permitted" with the time it has left, and is not tried again; the
    sign-out reports that it was not revoked. Refused there too: **the timer keeps the token**,
    reports it once (`TokenRefused`, so that the interface can offer a new sign-in), and asks
    again, after half the time left and at most every 5 minutes, until the lease ends.
  - **When a lease ends**, the token in the keyring is looked up once more. One that is alive
    (another Asya Connect renewed or replaced it) is taken up; one that Vault refuses is deleted, and only that one;
    without an answer it stays kept. The account is then signed out.
  - **Nothing in the background asks the user.** The timer reads and deletes the token without
    letting the keyring prompt (`Prompting::Never`); a locked keyring is a failed renewal, tried
    again like the others.
  - **Order.** Sign-ins, sign-outs and taking up a kept token run one after the other, and each
    ends the timer, and waits for its end, before it touches the keyring, so an old renewal can
    neither renew nor forget a new token. If the change fails or is cancelled, the timer goes on
    with what the account still holds.
  - **At start** a kept token is looked up, and when that is refused without a reason, renewed
    (`default`, which allows both, may be missing from a role while another policy allows the
    renewal). Either one working takes it up. The outcomes the interface gets: nothing kept,
    signed in, expired (proven dead, forgotten), refused (both refused: it stays kept for another
    start on another network, and the account is not signed in), and unreadable (the item is not a
    token: left for a sign-in to replace or a sign-out to delete).
  - **Whose token it is** is kept with it: one from a sign-in is ours, one the user pasted is
    theirs (an item without the mark counts as theirs). Ours is revoked, best effort and in the
    background, when it could not be kept, and when a later sign-in has replaced it. Theirs is
    revoked only by a sign-out; and storing a pasted token revokes nothing, as it may be a child
    of the one it replaces and would be revoked with it.
  - **A store without an answer** (a time-out, a sign-in cancelled while it stores) leaves the new
    token unsettled. The item is read back and compared with it in constant time, at once and then
    by the timer (up to 10 times, 30 s apart), while the token held before is still renewed. Found:
    the account is signed in with it. Not found three times in a row: it is revoked; not at the
    first time, as a slow keyring may still store it. A sign-in that succeeds meanwhile revokes the
    unsettled token and what that would have replaced, and a sign-out revokes it with the others. A
    prompt of the keyring that nobody waits for any more is withdrawn. A sign-in unlocks only the
    keyring it writes to, never a former one.
  - **Sign-out** revokes every token kept for the server, then deletes from the keyring exactly
    those, each read again right before, and what cannot be read as a token, also when the server
    did not revoke them. A token that was locked when it was to be read is neither revoked nor
    deleted, and is reported. The account counts as signed out only once the outcome is
    known: all done; not revoked (it stays valid at the server until it expires); refused both the
    revocation and the lookup, so that the server no longer accepts it and the revocation could not
    be confirmed; revoked, but still in the keyring; an item that could not be read as a
    token, removed without being revoked, and whether other tokens were revoked; a token
    left in another keyring that stayed locked; or neither revoked nor deleted, which reports both
    reasons and leaves the account signed in.
  - **An unencrypted server** (`http://`, 10.5) is told to the interface by
    `VaultServer::is_encrypted`, so that the sign-in screen can warn before it asks for a
    credential.
- **Tests**: unit and property tests of every message (round trips, the descriptor layout,
  arbitrary bytes, every bound) and the `ipc_vault_client` fuzz target; the role through
  `VaultClient` against a fake Vault on the loopback address (`crates/worker/tests/vault_client.rs`:
  KV, metadata, listing, SSH signing and the CA key, userpass, lookup, renew, revoke, OIDC on
  `127.0.0.1` and `localhost` from start to end, TLS by name and by IP with a chosen CA and
  refused by the system store, by another CA and for another name, typed server errors, a
  closed port, a port already taken, the account's renewal, capping, failed renewals, revocation
  elsewhere, resume and sign-out, a token that may not renew or revoke itself, a renewal without
  time left, the floor between renewals, a locked keyring, a new sign-in while the old renewal is
  at work, a firewall's 403, a 401 and Vault's own 403 for the timer, the start and the sign-out,
  a token refused everything that works again or does not, replaced and unkept tokens revoked and
  pasted ones not, a store that times out or is cancelled with and without having stored, an item
  that is no token, several tokens, and every way a sign-out can fail); the test worker for
  helpers that claim confinement they do
  not have, make a forbidden system call (killed by `SIGSYS`), try to open or create files
  (every one `EACCES`), send garbage, a second `Ready`, an answer to another operation, an
  unsealed, oversized or undecodable answer, hostile text, duplicate names, a certificate whose
  fields lie or that fails a check, a page that is not the sign-in's, a page or a connection out
  of turn, or never answer; the platform crate's Secret Service client against a fake service on
  a private bus (section 6); and the live tests through the real helper (`crates/worker/tests/vault_live.rs`,
  the same servers as above): KV, userpass with renewal and revocation, the account's sign-in
  and sign-out, SSH signing, OpenBao namespaces, LDAP, OIDC through Dex and TLS with a chosen CA.

## 5. Interface: Qt Quick through cxx-qt (measured 2026-12-22, `research/m0/toolkit/`)

Qt Quick (Qt 6, through `cxx-qt`) against Slint, with the same program and the five tests of
`research/m0/toolkit/SPEC.md`. The owner's rule was that Slint is chosen only if it passes all
five. **Qt Quick stays**, and it would have stayed on an idle machine too:

- **Screen reader (test 3) decides it.** Slint, through AccessKit's Linux adapter, exposes no
  tree item role, no level and no expanded or collapsed state, and its surface is not focusable
  while unfocused; that needs changes in Slint and AccessKit, not in our program. Qt passed 16
  of 17 automatic checks: it reports tree rows as table cells (Qt has no tree item role on
  Linux), with their level added through our own accessibility factory.
- **Remote screen (test 1).** Qt uploads only the damaged rectangles
  (`QRhiResourceUpdateBatch::uploadTexture` with one subresource description per rectangle,
  straight from the `memfd`; 51 GPU read-backs equal to the shared memory), on the render
  thread, at 0.5 to 1.4 ms per frame; the main thread spends 14 to 23 ms per second. Runs taken
  while the machine was 53 to 64 % busy passed every threshold (59.8 fps, p99 22.0 ms, 0.36 %
  dropped); runs at 96 to 98 % busy did not, and there a window showing only a spinner missed
  the target too. Slint redraws the whole window every frame on its Skia OpenGL path.
- **Big tree (test 4).** Qt: 202 to 206 MiB with 10,000 nodes expanded, expand-all 95 ms,
  collapse-all 80 ms, first frame 0.8 s; scrolling p99 above 20 ms under load.
- **Keyboard grab (test 2)** works on KWin with both (the compositor confirms the inhibitor).
  Qt 6.12 has no client support for the inhibit protocol, so the window's `wl_surface` comes from
  a private Qt header.
- **Text input (test 5)**: Qt is set to the standard `text-input-v3` on every desktop
  (`QT_WAYLAND_TEXT_INPUT_PROTOCOL`), not KDE's own v2; verified bound and fed the caret.

The price of Qt, and how it is kept small:

- Private Qt API lives in
`app/cpp/qtprivate.cpp` and, on Linux only, `app/cpp/qtprivate_wayland.cpp`, pinned to Qt 6.12. Today it
  holds two `QtWaylandClient::QWaylandWindow` calls, `setXdgActivationToken(const QString &)`
  and `shellSurface() const`, and the type information of `QPlatformWindow` and
  `QWaylandWindow` for a checked `dynamic_cast`, to hand the launcher's xdg-activation token to the window without
  writing the environment while threads run, and `QWaylandShellSurface::externWindowHandle()`, virtual
  and so without a symbol of its own, which names our window for the portals' dialogs. It also derives two accessibility classes from
  Qt Quick's private `QAccessibleQuickItem` (`qaccessiblequickitem_p.h`), installed through
  the public `QAccessible::installFactory`: `AccessibleTreeRow` adds each connection-tree row's
  level (AT-SPI "level"), and `AccessibleTreeList` gives the tree's rows in the order shown,
  without the delegates kept for reuse (2026-12-22). Deriving pulls in the private headers of
  QtQuick and QtQml (and those of QtCore and QtGui they include), and references the class's
  whole vtable; `tests/private_api.rs` allows that class's members as a whole and nothing else
  of it. The keyboard grab's `wl_surface` joins the file when it is built. `build.rs` refuses
  another Qt minor version and compiles that file alone (no other file sees private headers),
  the file has an `#error` outside 6.12, `tests/private_api.rs` reads the program with
  `readelf` and requires our private symbols to be exactly the listed ones (or members of the
  derived class) at `Qt_6.12_PRIVATE_API`, and a start-up check compares the running Qt. Qt's own `qmlcachegen` output uses `QQmlPrivate` at the
  same tag, so the program is tied to its Qt minor version in any case: packages build against
  the Qt they ship with. Each of these is proposed to Qt as public API.
- Qt loads KDE's platform theme and 27 KDE Frameworks libraries unless desktop-settings
  awareness is off; Asya Connect turns it off and reads light/dark from the Settings portal, keeping
  "no dependency on any desktop" true (318 → 277 shared objects).
- C++ in the main process: the shim and the Qt libraries draw only what we produce.

Decided whatever the toolkit, and kept: all logic and state in Rust (`crates/`); the interface
only draws and reports input. Core events reach the interface thread through a queue; interface
actions become commands sent to the core and never block. Our own controls draw everything
(DESIGN tokens, a `Theme` singleton); fonts are bundled; client-side decorations on every
desktop.

The frame-timing numbers of tests 1 and 4 were taken on a machine 50 to 98 % busy; the decision
does not depend on them.

## 6. Desktop integration

**Application ID `io.github.dogusp.AsyaConnect`** (2026-12-22): reverse-DNS for the public GitHub
repository, as Flatpak and the Desktop Entry Specification ask. The same string is the D-Bus
name, the Wayland `app_id` and X11 `WM_CLASS`, the `.desktop` file name and, later, the Flatpak
ID; the D-Bus object path is `/io/github/dogusp/AsyaConnect`.

On Linux through freedesktop standards and portals only, so it works the same in KDE, GNOME and the
rest, and inside Flatpak.

On Windows and macOS each need has the system's own service behind the same interface
(`crates/platform`, one file per system; 2027-01-02).

| Need | Windows | macOS |
| --- | --- | --- |
| Credential store | Credential Manager, this computer only; at most 5,083 bytes, in two entries joined by a hash | the default keychain (file-based); every secret in a new entry with the next higher number that only this program may read, then the older ones are removed; every numbered entry is shown, so an older token can be revoked |
| File chooser, links | `asya-connect-dialogs`, a program of its own, as both load shell extensions | `NSOpenPanel`, `NSSavePanel`, `NSWorkspace` |
| Notifications | toasts, text set through the DOM and never as XML; a click is the toast's event | Notification Center; a click comes to its delegate |
| Light or dark, contrast | the toolkit's hints | the toolkit's hints |
| One instance | the first pipe of a name made of user and session; a later start checks the pipe's owner and the server's user and program before it sends anything; a pipe that is never reached does not keep Asya Connect from starting | a locked file and a socket in our own folder; whoever has the lock counts as Asya Connect, and no second one starts beside it |
| Session lock | `WM_WTSSESSION_CHANGE`: locked, disconnected here or from afar, signed out; asked for at the start too and once more when the window was made anew, and tried again when Windows refuses | switching users, and the undocumented notice of the screen lock |
| ssh-agent | `IdentityAgent`, or else `SSH_AUTH_SOCK`, OpenSSH's pipe, Pageant; only pipes of this computer; the owner must be the user, SYSTEM or Administrators, otherwise the next is tried | `SSH_AUTH_SOCK`; the other end must be the user or root, on Linux too |

The dialogs helper is started for one request and ends after it. It is not confined, holds no secret,
and its answer is checked like a server's. It is started by its resolved path, and its file is
checked before its first instruction. Its program has a type of its own in the code
(`UnconfinedProgram`), so that it is never mixed up with a worker's. Our window is switched on again whenever the helper has ended,
and when its dialog has not answered for ten seconds; the user can give a dialog up at any time. Work in the background never shows a prompt, and a deletion removes only what the
caller chose after reading it. On Windows and macOS all calls of the process to the store come one
after the other, also one whose caller has stopped waiting; a call that waited in vain says that the
store is busy, and did nothing. Locking the vault with the session is a
convenience: the vault's own time limit holds where no notice comes.

**Portal calls are made by a portal helper, not by the main process** (2026-12-22).
xdg-desktop-portal tells host, Flatpak and Snap programs apart by opening `/proc/<pid>/root` of
the caller, which a non-dumpable process refuses to the portal, so every portal call from the main
process fails with `AccessDenied` (shown by the review of `app/`, and measured on KDE Plasma 6.8
with xdg-desktop-portal 1.22.2; a connection that called while still dumpable keeps working, but
only until the portal restarts, which is no design to build on). The main process stays
non-dumpable (2.1); a long-lived helper, the `portal` role of `asya-connect-worker`, started from
the pinned program at start-up, holds the session-bus connection for the portals: the Settings
portal (light or dark and its changes), the file chooser (it returns the chosen **paths**, which
the main process opens itself by the rules written on `PortalPath`: off the interface thread,
`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `fstat` for the type, bounded reads, saves through a
temporary file and a rename), notifications (text the main process composed, never server
output, with `<`, `>` and `&` replaced by look-alikes because a backend may read markup), and
opening links in the browser (OIDC sign-in; `https`, or `http` to this computer only). It
connects to the bus, then confines itself: seccomp (no `socket`, `connect`, `open`, `execve`);
Landlock where the kernel has it, allowing **no file access, and from ABI 4 no network access**
(the bus socket is already open; below ABI 4 Landlock has no network rights and seccomp's ban on
`socket` covers that; on a kernel without Landlock, seccomp and the process hygiene alone, which
is the reduced isolation allowed for it); only its channel and the bus socket kept, no core
dumps, no file writes. Its answers are plain
bounded values that the main process checks like any other process's message; it takes a
`Response` only from the connection that answered the call that opened it; if it dies it is
restarted (pauses doubling up to a minute), and until then Asya Connect keeps its last light or dark
state; without a session bus, or with a bus address it cannot pass on, Asya Connect says so once and
goes on without portals.

**A click on a notification does not come back through the helper** (2027-01-02). The notification's
default action is `app.show-notification` with its key, and the desktop calls it on Asya Connect's own
bus name (`org.freedesktop.Application.ActivateAction`), with the token that lets the window come to
the front. GNOME, KDE Plasma and the GTK portal do so inside and outside a Flatpak. Any program of
the user can make that call, so it only shows what the notification was about and never connects.
A key is a fixed word and a random part made for that notification, never a name, an address or a
user, as the desktop may keep it. An unknown key only shows the window, and clicks that wait are
folded into the latest.

What it is exposed to, said plainly (from the security review, 2026-12-22): its inputs are the
main process, the portal, **and any program of the user on the session bus**, which can call
its connection and send it unicast signals; its bus connection is a capability of the whole user
(it could ask systemd to start a unit or read the Secret Service); and being dumpable it can be
traced by its ancestors (`ptrace_scope` 1) or by every program of the user (`ptrace_scope` 0,
which some distributions ship). Its walls are therefore defence in depth, not the boundary.
Accepting reduced isolation for it (no namespaces, whatever the user chose for sessions) is
right because everyone who can reach or trace it is already an unconfined program of the same
user, who could do all of that directly; Flatpak applications without full session-bus access
reach the bus only through `xdg-dbus-proxy`, which does not let them talk to it (one granted
`--socket=session-bus` is, for this purpose, an unconfined program of the user).

The rule that follows: **no secret ever passes through the portal helper**, in either direction.
Its messages carry no descriptors, with one typed, documented exception planned for the Secret
portal inside Flatpak: `org.freedesktop.portal.Secret.RetrieveSecret` writes the application's
key into a descriptor the caller passes, so the main process creates a pipe, sends its write end
through the helper in that one message type (the helper passes it to the portal and closes its
copy without reading or writing it), and reads the key from the read end itself: the key goes
from the portal straight into the main process. Built when the Secret portal path is (ROADMAP).

What the pipe does and does not do: it keeps the key out of an **honest** helper's memory. It
does not protect against a helper that has been exploited or is traced: such a helper can call
`RetrieveSecret` itself and pass the key on (confidentiality), or hand the portal a descriptor
of its own and write a key of its choosing into the main process's pipe (integrity: on first use
the vault's automatic unlock would be enrolled under a key the attacker knows). The rules, the
safest that keep automatic unlock possible inside Flatpak:

- every `RetrieveSecret` goes through a portal helper **started for that call alone** and ended
  after it, never the long-lived one, which bus peers can reach: a helper taken over earlier
  cannot answer it;
- the portal key never creates or replaces anything by itself: the vault always has its master
  password, and automatic unlock is a separate key slot that wraps the vault key under a key
  derived from the portal's secret;
- that slot is enrolled, or replaced, only right after an unlock with the master password, at
  the user's request (Settings → Security), never on first start and never silently;
- at unlock, a portal key is accepted only if it opens the existing slot (the slot's AEAD
  authenticates it); one that does not is refused, the user is told and asked for the master
  password, and the slot is left as it is;
- what remains is said plainly (10.5): a helper controlled by another program at the moment of
  enrolment or unlock can learn or choose the automatic-unlock key, as any program of the user
  can read the key kept in the Secret Service on the host; automatic unlock is opt-in for that
  reason.
D-Bus calls that are not portals (the single-instance name, the Secret Service on the host,
logind) stay in the main process: the bus authenticates them by `SO_PEERCRED`, which needs no
`/proc` access.

The Secret Service client (`asya_connect_platform::secret_service`, 2026-12-22) is the smallest one
the specification (Secret Service API 0.2) allows, on the session bus connection the crate already
has: an encrypted session (below), items
found by attributes only (`xdg:schema` first, as libsecret does; attributes hold names, never
secrets), writes to the `default` collection replacing an item with the same attributes,
unlocking and the service's prompts waited for at most 5 minutes, secrets read back bounded to
64 KiB and handed in and out only as wiped memory. Inside a Flatpak it needs
`--talk-name=org.freedesktop.secrets`, which packaging will grant (the packaging decision is
still open).

- **The session** is `dh-ietf1024-sha256-aes128-cbc-pkcs7` (2027-01-02; `plain` before): a key of
  its own for each session, agreed by Diffie-Hellman in the 1024-bit group of RFC 2409 section
  6.2, HKDF-SHA256, and each secret in AES-128-CBC under a random vector. `plain` is used only
  when the service answers `org.freedesktop.DBus.Error.NotSupported`, as libsecret does; any other
  failure is an error, never a reason to send a secret in the clear. An earlier version of this
  section said that whoever listens on the bus can read the keyring anyway. That is wrong: the
  keyring may be locked, or ask before it answers a program (KeePassXC), while a bus monitor sees
  every message without asking; and a recorded trace outlives the session and ends up in bug
  reports. What the session does not protect from is in 10.5.
- **The arithmetic** is RustCrypto's (`crypto-bigint`, constant time in the secret exponent;
  `hkdf`, `sha2`, `aes`, `cbc`); the algorithms are the specification's. The service's number must
  lie between 2 and the prime minus 2. `ksecretd` before KDE Frameworks 6.25 reads our number as
  signed and leaves leading zeros out of the shared one, and so derives another key for some
  sessions; our number therefore always has its highest bit clear, and a session whose shared
  number starts with a zero byte is closed and another opened (one in 256, at most four tries).
- **Prompts** are shown only for what the user asked for. Work in the background passes
  `Prompting::Never`: a locked item is then an error, `Unlock` is not called, and a prompt the
  service returns for a deletion is dismissed, not shown. A prompt whose caller was cancelled is
  withdrawn, so that a late answer stores and deletes nothing.
- **Several items with the same attributes** (2027-01-02) are possible after the user chose another
  default keyring, as a write replaces only within one. A read takes the default keyring's; a write
  then deletes the others that are not locked, without asking; `load_all` and a deletion reach all
  of them, and one that is locked, too large or answered wrongly keeps neither the rest from being
  read nor from being deleted. A deletion reads each item right before and deletes only what the
  caller chose, never one it has not seen.
- **Tests**: another implementation's vectors (`oo7`), and a fake service on a private bus, with a
  bus monitor that looks for the token in every message and finds it only in a `plain` session,
  copies in a second keyring, locked and not, and a cancelled prompt;
  `crates/core/tests/secret_service_live.rs` runs against a real keyring (GNOME Keyring,
  `ksecretd`, KeePassXC).

Start-up is bounded on both sides: the helper waits at most 5 s for the bus, 5 s for the
portal's registry and 5 s for the Settings portal (15 s together) and then reports what it has;
the main process waits 20 s for that report. Every timeout of the helper and its keeper is
checked when configured: longer than zero, at most an hour.

| Need | How | Crate |
| --- | --- | --- |
| Vault key for automatic unlock | Secret Service (D-Bus), or the Secret portal inside Flatpak | `oo7` |
| Vault or OpenBao token | Secret Service (D-Bus), one item per server and namespace, schema `io.github.dogusp.AsyaConnect.VaultToken` | `asya_connect_platform::secret_service` (`zbus`) |
| Notifications while not in front | Notification portal, through the portal helper | `zbus` in the portal helper |
| Choosing files to import, download targets, shared folders | File chooser portal (returns paths; the main process opens them by the rules on `PortalPath`) | `zbus` in the portal helper |
| Light or dark | Settings portal `color-scheme`, through the portal helper, with a manual override | `zbus` in the portal helper |
| Screen lock | logind (`Lock`, `LockedHint`, `PrepareForSleep`) and `org.freedesktop.ScreenSaver`. Three answers: heard; only if the desktop reports it; not heard. The settings say the last two, for sleep and for the lock apart. No sleep inhibitor is taken, so on Linux the vault may lock only as the computer wakes up | `zbus` |
| `ssh://`, `rdp://`, `vnc://` links | `.desktop` file with `MimeType=x-scheme-handler/…`; open the connect dialog, never connect by themselves | — |
| One instance | a D-Bus name; a second start passes its arguments to the first | `zbus` |
| ssh-agent | `SSH_AUTH_SOCK` | `ssh-agent-lib` or our own client (M3) |

### 6.1 Packages (2027-01-02, `packaging/`, not built yet)

Packages are built from one set of source archives (`packaging/package.py sources`); the Linux builds have
no network. The Flatpak's permissions, each with its reason, stand in its manifest, and its trial refuses
any other. It has neither the home folder nor `--device=all`: folders come through the portal, and who uses
a security key gives the device right with `flatpak override`. A source that came through the portal is
polled every 10 s. The `.deb` and the AppImage carry Qt as replaceable shared libraries (LGPL 3); every
release offers the sources of Qt, ICU and the AppImage's start program. Nothing has a paid signature: the
user allows Asya Connect once on Windows and macOS. No package updates itself or asks the network. Removing a
package never removes the vault, the connections or the settings. Oldest systems: Fedora 45 (`.rpm`),
Debian 12 and Ubuntu 22.04 (`.deb`), glibc 2.34 (AppImage), Windows 10 1809, macOS 14.4 (the oldest Qt 6.12
takes).

Everything a build fetches is pinned (2027-01-02): archives by SHA-256, containers by digest, the Flatpak's
runtime and SDK by commit, Rust by its exact version. Not pinned: the distributions' packages added to the
containers, Visual Studio, Xcode, and the runtime Flatpak installs for the user. Each job that builds a
release's package attests it; the `.dmg`'s attestation says `self-hosted`, as it is built on the owner's Mac.
Only a release uses that Mac. On Windows Asya Connect is installed only in the user's own profile. The
AppImage needs FUSE.
**Never** `--appimage-extract-and-run`: another local user can prepare what it runs.

## 7. Errors and logs

- Libraries return typed errors (`thiserror`); the interface turns each into the sentence the
  DESIGN asks for, with the technical chain behind Show log. No panics in library code; a panic
  in a worker ends that session only.
- Logs use `tracing`, with a redaction layer: secret types cannot be formatted (their `Debug` and
  `Display` print `[redacted]`), and fields that carry server text are escaped. Every session has
  its own log, shown by Show log; files rotate and are never shared by the app.

## 8. Code layout

```
crates/
  core/         application state, commands and events, session manager, the own vault's life (no toolkit)
  model/        connections, folders, sources: types and validation
  sources/      source folders: file format, atomic writes, watching, conflicts
  settings/     settings.toml: preferences, the sources, where credential names lead
  vault/        the vault format and crypto
  fido/         FIDO2 security keys: CTAP2 over USB, Windows' WebAuthn service
  credentials/  resolution of credential names: own vault, HashiCorp Vault, ask; key files, the user's agent, signing
  ipc/          main ⇄ worker messages, fds, shared buffers
  sandbox/      Landlock, seccomp, namespaces, fd hygiene
  broker/       sockets, files and folders opened for workers
  ssh/          SSH sessions on russh (runs in the worker)
  ssh-wire/     the messages of an SSH session, between the main process and its worker
  sftp/         our SFTP version 3 client (worker)
  rdp/          RDP sessions on IronRDP (worker)
  vnc/          our RFB client (worker)
  terminal/     terminal core wrapper, damage, selection, search (worker)
  terminal-wire/ the terminal's commands and frames, and the main process's checks of them
  import/       other managers' formats (helper)
  hashivault/   HashiCorp Vault / OpenBao client (helper)
  platform/     Secret Service, portals, single instance, screen lock, X display
  worker/       the asya-connect-worker executable (sessions and the helpers); its library is
                only the launch contract the main process needs
app/            the Asya Connect executable: interface and bridge
tools/          test-server containers, scripts
fuzz/           cargo-fuzz targets
```

**One async runtime: tokio** (2026-12-22). russh and IronRDP's async client are built on it, and
`zbus` and `ashpd` run on it through their tokio features, so the core, the workers and the
platform code share one runtime instead of bridging two.

Each crate has its own tests; the dependency direction is one-way (`app` → `core` → the rest;
nothing in `crates/` depends on the interface toolkit).

## 9. Dependencies and supply chain

- Every dependency is chosen for maturity, maintenance, licence and security history, and written
  in this document when it is added. `cargo-deny` checks licences (GPL-3.0-or-later compatible
  only), advisories (RustSec), duplicate versions and sources (crates.io only); `cargo-audit` is
  not run separately (it reads the same database), so accepted advisories live in one list. `Cargo.lock` is committed; features are minimal.
- In use (each crate lists its own features in its `Cargo.toml`):

  | Crate | Version | Licence | Used by | Why |
  | --- | --- | --- | --- | --- |
  | `tokio` | 1.55 | MIT | platform, ipc, broker, core, worker, hashivault (later all) | the one async runtime (section 8) |
  | `zbus` | 6.12 | MIT | platform | the D-Bus name and `org.freedesktop.Application`; the Secret Service client; pure Rust, no libdbus |
  | `ashpd` | 0.14 | MIT | platform | portal proxies (Settings now; notifications, file chooser later) |
  | `thiserror` | 2 | MIT/Apache-2.0 | all libraries | typed errors |
  | `tracing` | 0.1 | MIT | broker (later all) | structured logs with the redaction layer of section 7 |
  | `tracing-subscriber` | 0.3 | MIT | app | the log output on stderr (the redaction layer of section 7 goes on it) |
  | `cxx`, `cxx-qt`, `cxx-qt-lib`, `cxx-qt-build` | 1.0, 0.10 | MIT/Apache-2.0 | app | Qt Quick from Rust (section 5), one cxx-qt version for all three |
  | `cc` | 1 | MIT/Apache-2.0 | app (build) | builds our C++ files per system and the Qt Quick Test entry point |
  | `futures-util` | 0.3 | MIT/Apache-2.0 | platform, broker | stream combinators on D-Bus signal streams |
  | `tempfile` | 3 | MIT/Apache-2.0 | tests only | private folders for test buses |
  | `rustix` | 1.1 | Apache-2.0 WITH LLVM-exception / Apache-2.0 / MIT | ipc, sandbox, fs, sources, ssh-config, app | the syscall layer: safe wrappers, no libc needed |
  | `postcard` | 1.2 | MIT/Apache-2.0 | ipc | compact serde encoding, no allocation when decoding from a slice |
  | `serde` | 1 | MIT/Apache-2.0 | ipc, hashivault, import | message types; Vault's answers; the bounded visitor of the JSON import (no derive there) |
  | `proptest` | 1.12 | MIT/Apache-2.0 | tests only | property tests |
  | `libfuzzer-sys` | 0.4 | MIT/Apache-2.0/NCSA | `fuzz/` only | cargo-fuzz targets |
  | `landlock` | 0.4.8 | MIT/Apache-2.0 | sandbox | Landlock rulesets, by the Landlock maintainers |
  | `seccompiler` | 0.5 | Apache-2.0/BSD-3-Clause | sandbox | Firecracker's seccomp-bpf compiler; only libc underneath |
  | `libc` | 0.2 | MIT/Apache-2.0 | sandbox, broker, worker, ssh-config, ipc, fs, vault (macOS), app | the calls `rustix` lacks (`clone3`, `close_range`, signal masks, `execve`, `getaddrinfo`, `getpwuid_r`, `_exit` in the worker's panic hook), each justified in a comment |
  | `windows-sys` | 0.61 | MIT/Apache-2.0 | fs, ipc, sandbox, vault, sources, ssh-config, app (Windows) | Microsoft's own declarations, no code; 0.61 because `mio` and `socket2` have it |
  | `toml_edit` | 0.25 | MIT/Apache-2.0 | sources | connection files: keeps unknown keys, comments and formatting on rewrite; nesting limited (no `unbounded` feature) |
  | `uuid` | 1.29 | MIT/Apache-2.0 | model, sources | ids (UUIDv7 for new items, temporary and deleted file names) |
  | `blake2` | 0.11 | MIT/Apache-2.0 | model, sources, vault | BLAKE2b-256: revisions of connection files for conflict checks (a hash a writer cannot forge), the digest of a connection's powers, the vault's checksum |
  | `alacritty_terminal` | =0.26.0 | Apache-2.0 | terminal (worker only) | the terminal core (4.4), pinned |
  | `vte` | =0.15.0 | MIT/Apache-2.0 | terminal (worker only) | `alacritty_terminal`'s parser, pinned and named because our byte filter copies its state machine (4.4) |
  | `unicode-width`, `cursor-icon` | 0.2, 1.2 | MIT/Apache-2.0 | terminal, terminal-wire | already under `alacritty_terminal`; named for the width checks of cells and spans (the same version on both sides) and one handler method |
  | `argon2` | 0.6 | MIT/Apache-2.0 | vault | Argon2id (RustCrypto), memory wiped (`zeroize`) |
  | `chacha20poly1305` | 0.11 | MIT/Apache-2.0 | vault | XChaCha20-Poly1305 (RustCrypto, audited by NCC Group) |
  | `ciborium` | 0.2 | Apache-2.0 | vault (tests only) | builds non-canonical and hostile CBOR for the decoder's tests |
  | `getrandom` | 0.4 | MIT/Apache-2.0 | vault, hashivault, platform | salts, nonces and keys from the kernel; the OIDC client nonce; the key of a Secret Service session |
  | `secrecy`, `zeroize` | 0.10, 1.9 | MIT/Apache-2.0 | vault, hashivault, import; `zeroize` also in ipc, worker, platform (later all) | secret types that print `[redacted]` and wipe on drop |
  | `serde_json` | 1 | MIT/Apache-2.0 | hashivault, import; vault, worker (tests only) | Vault's JSON answers (in the vault-client helper only; `raw_value` copies a KV field once into wiped memory); Remote Desktop Manager's JSON export (in the import helper only; its strings borrowed from the file or wiped; RUSTSEC-2026-0650, a stack overflow on deep nesting, fixed in 1.0.157, which the workspace requires); the vault's test vectors |
  | `ssh-key` | =0.7.1 | Apache-2.0/MIT | hostkeys, hashivault, credentials; with SSH also ssh; worker, state and fido (tests only) | SSH keys and certificates (RustCrypto), the exact version russh uses. `encryption` and `ppk` (key files) in credentials alone; `sha1` in hostkeys (and through russh), for the signature of an `ssh-rsa` host key in a connection that accepts one |
  | `russh` | =0.67.1 | Apache-2.0 | ssh (worker only) | SSH (4.1); no default features: no compression, CBC, 3DES or DSA (docs/SSH.md) |
  | `pkcs1`, `pkcs8`, `sec1` | 0.8, 0.11, 0.8 | Apache-2.0/MIT | credentials | key files as cloud providers hand them out (RustCrypto; already under russh and `ssh-key`). Come with SSH |
  | `hmac`, `sha1` | 0.13, 0.11 | MIT/Apache-2.0 | hostkeys, ssh-config, import | hashed known-hosts names (HMAC-SHA1) and ssh's `%C`, both fixed by OpenSSH; mRemoteNG's PBKDF2-HMAC-SHA1 |
  | `base64ct` | 1 | MIT/Apache-2.0 | hostkeys, hashivault, import | constant-time Base64 of keys and fingerprints, and of the encrypted passwords other managers keep |
  | `signature` | 3 | MIT/Apache-2.0 | hostkeys, credentials; state (tests only) | the verification traits `ssh-key` uses |
  | `bcrypt-pbkdf`, `ed25519-dalek` | 0.11, 3 | Apache-2.0/MIT, BSD-3-Clause | credentials | never called: turns on their wiping, which `ssh-key` leaves off |
  | `hyper`, `http`, `http-body-util`, `bytes` | 1.13, 1.6, 0.1, 1.12 | MIT (`http`, `bytes`: MIT/Apache-2.0) | hashivault; worker (tests only) | HTTP/1.1 over the broker's socket through hyper's connection API; the OIDC callback's one request (4.5); the vault-client tests' fake Vault |
  | `hyper-util` | 0.1 | MIT | hashivault; worker (tests only) | only `TokioIo` and `TokioTimer`, the adapters between tokio and hyper |
  | `rustls`, `tokio-rustls` | 0.23, 0.26 | Apache-2.0/ISC/MIT, MIT/Apache-2.0 | hashivault; worker (tests only) | TLS 1.3 and 1.2, verified, never optional (4.5) |
  | `aws-lc-rs` (through `rustls`) | 1.20 | ISC AND (Apache-2.0 OR ISC); AWS-LC: Apache-2.0, ISC, MIT, BSD-3-Clause | hashivault | rustls's default provider, with post-quantum hybrid key exchange (4.5) |
  | `rustls-pki-types` | 1.16 | MIT/Apache-2.0 | hashivault; worker (tests only) | certificates, server names, and PEM decoding of the system's CA bundle and of a chosen CA file (`rustls-native-certs` was not taken: it lets `SSL_CERT_FILE` choose the trusted CAs, 4.5) |
  | `der` | 0.8 | MIT/Apache-2.0 | hashivault | the dates of an authority's certificate; already in the tree |
  | `schannel` | 0.1 | MIT | core, Windows only | the certificate stores: whom the system trusts |
  | `security-framework-sys` | 2.17 | MIT/Apache-2.0 | core, macOS only | counts a certificate's trust settings, which the safe crate does not tell |
  | `objc2-core-foundation`, `objc2-core-services` | 0.3 | MIT/Apache-2.0/Zlib | sources, macOS only | declarations of Apple's headers for File System Events, from the project of `objc2` |
  | `objc2-io-kit` | 0.3 | Zlib/Apache-2.0/MIT | fido, macOS only | declarations of Apple's headers for the HID manager, from the project of `objc2` |
  | `rcgen` | 0.14 | MIT/Apache-2.0 | hashivault, worker (tests only) | test CAs and certificates (unknown, impostor, wrong name, expired) |
  | `quick-xml` | 0.43 | MIT | import | mRemoteNG and Remote Desktop Manager XML (3.3): a pull reader by the `tafia/quick-xml` project (since 2016, released 2026), no default features (no serde, no encoding detection: the import decodes UTF-8 and UTF-16 itself); a document type declaration is refused and only XML's five entities are read. Its RustSec advisories (RUSTSEC-2026-0194, quadratic duplicate-attribute check; RUSTSEC-2026-0195, `NsReader` namespace allocation) are fixed from 0.41; the import also caps attributes per element and does not use `NsReader` |
  | `unicode-normalization` | 0.1.26 | (MIT OR Apache-2.0) AND Unicode-3.0 | import | NFC and NFD of the name rule (DESIGN "Names"), at Unicode 18.0, by the `unicode-rs` project; no RustSec advisories. Its `tinyvec` (Zlib/Apache-2.0/MIT) comes with it. The case folding is our own table from `CaseFolding.txt` at the same version (checked by a test) |
  | `aes-gcm`, `pbkdf2` | 0.11, 0.13 | MIT/Apache-2.0 | import | open mRemoteNG's passwords: AES-256-GCM with a 128-bit nonce and PBKDF2-HMAC-SHA1, as mRemoteNG's BouncyCastle provider writes them (RustCrypto; `aes-gcm` is already in the tree through `ssh-key`, its RUSTSEC-2023-0096 fixed from 0.10.3) |
  | `cbc`, `des` | 0.2, 0.9 | MIT/Apache-2.0 | import (`cbc`: platform and fido too) | open Remmina's passwords, 3DES-CBC as `remmina_crypt.c` writes them (RustCrypto; `des` is already in the tree through `ssh-key`). `des` only reads what Remmina wrote and never protects anything of ours; `cbc` also carries the Secret Service session, whose specification asks for it |
  | `aes`, `crypto-bigint`, `hkdf`, `sha2` | 0.9, 0.7, 0.13, 0.11 | MIT/Apache-2.0 | platform; all but `crypto-bigint` in fido too | the Secret Service's encrypted session (section 6); RustCrypto, all but `hkdf` already in the tree |
  | `hpke` | 0.15 | MIT/Apache-2.0 | vault | seals the vault key to a security key's key pair (RFC 9180); brings `x25519-dalek` 3 |
  | `p256` | 0.14 | MIT/Apache-2.0 | fido | CTAP's key agreement; RustCrypto, already in the tree |
  | `subtle` | 2.6 | BSD-3-Clause | hashivault | compares two Vault tokens in constant time; already in the tree |
  | `rusqlite` with `libsqlite3-sys` (`bundled`) | 0.44, 0.41 (SQLite 3.55.0) | MIT; SQLite itself public domain | state | local state (3.4). The standard SQLite binding for Rust (first release 2014-11, latest 2026-12-10, both crates from the rusqlite project), safe API over the C library, no default features (no statement cache, no extension-loading API, no WebAssembly) and `limits` for `sqlite3_limit`. Extension loading is compiled into the bundled SQLite, off at runtime and switched off explicitly on every connection. The SQLite amalgamation is bundled and statically linked so every distribution runs one known version with `STRICT` tables, the defensive flag and `SQLITE_OPEN_NOFOLLOW`. RustSec has four advisories, all fixed long before these versions (rusqlite RUSTSEC-2020-0014 and 2021-0128; libsqlite3-sys RUSTSEC-2022-0090 and 2026-0459, SQLite CVEs); SQLite's own CVEs are filed against `libsqlite3-sys`, so `cargo-deny`'s daily advisory run flags a bundled SQLite that needs updating, and it is updated by raising `rusqlite` and `libsqlite3-sys` together. The file is our own, so a hostile database needs the user's own write access |

  System libraries the app links: Qt 6.12 (Core, Gui, Qml, Quick, Quick Shapes, Quick Templates;
  Quick Test for tests only), `libxcb` for X11 startup notification; the private Qt Wayland client
  symbol for window activation is pinned to the Qt version in one C++ file (section 5).

  zbus 6.8.0 (2026-12-19) changed an API we do not use in a minor release; it is pinned by
  `Cargo.lock` and updated deliberately.
- Rust stable, edition 2024; the minimum supported Rust version is the current stable at each
  release.
- No network access at run time except to the servers the user connects to and the HashiCorp
  Vault the user configured. No telemetry, and no update check by itself. Two
  requests are made only when the user presses their button (2027-01-02): "Check for a new version" asks GitHub,
  and Cisco's H.264 decoder is downloaded after the user agreed; both in a confined helper.

## 10. Threat model

### 10.1 What is protected

| Asset | Why it matters |
| --- | --- |
| Credentials: passwords, private keys, passphrases, Vault tokens | access to every machine the user manages |
| The vault file and its key | holds the credentials |
| Host-key and certificate trust | a forged one hands the session to an attacker |
| The user's files and other sessions | reachable from a compromised session if it is not confined |
| Session content: what is typed and shown | may contain secrets |
| Shared sources | other people connect with what they say |

### 10.2 Who may attack

| Adversary | Can |
| --- | --- |
| **A malicious or compromised server** | send anything over SSH, RDP or VNC: escape sequences, crafted images and codecs, huge or malformed messages, file names, clipboard data; try to exploit a parser bug |
| **A network attacker** | intercept, change and redirect traffic between Asya Connect and a server or HashiCorp Vault |
| **A writer of a shared source** (a colleague, or whoever took over their machine) | put any content into connection files: misleading names, hostile host names, `ProxyCommand`-like fields, huge files |
| **A crafted import file** | the same, in other managers' formats |
| **A malicious link** (`ssh://…` on a web page) | ask Asya Connect to connect somewhere |
| **Another program of the same user on the session bus** (2026-12-22) | call the portal helper's bus connection and send it unicast signals, such as a forged `NameOwnerChanged` or a forged portal `Response` |
| **Another local user** | read files with weak permissions, watch process lists |
| **Thieves of a disk or a backup** | read the vault file offline |

### 10.3 Threats and answers

| Threat | Answer |
| --- | --- |
| A parser bug in a protocol, codec or terminal is exploited by a server | memory-safe Rust parsers, fuzzed; the code runs in a confined worker with no files, no network of its own, no other sessions and no credentials but its own (2.2) |
| A compromised worker attacks the main process | the main process treats worker messages as hostile: bounded decoder, fuzzed; sealed shared memory; no shared address space |
| A compromised worker steals credentials | it never holds private keys (signing in the main process); a password reaches only the worker of that session, at the moment of use; with jump hosts each worker has only its own hop's |
| A server or network attacker impersonates a host | host keys and certificates checked against our stores, no way to switch the check off; a changed key cannot be accepted in one click (DESIGN principle 6) |
| Terminal output acts outside the screen | dangerous sequences off or filtered (untrusted-remote skill): no clipboard write by default, no reports that echo input, links only on click |
| A shared source or import carries a command | nothing in a source or import runs by itself; a command such as `ProxyCommand` runs only after the user approved that exact command on this computer |
| An imported file gives its connections powers or names one of the user's credentials (2027-01-02, from the review of the imports) | the two rows below hold for every imported connection, also one in the user's own source: the user chose the file, not each setting in it. The import marks both on each connection (`ImportedConnection::approvals`, 3.3), and the core must (1) record no approval when it writes an import: that alone says it was not typed by the user, so a crash at any moment never leaves it trusted; (2) use none of its powers before the user allowed them for that digest; (3) give none of the credentials its file names, sign-in or gateway, nor a HashiCorp Vault role, to its service, host and port before the user allowed it; (4) take "import" itself as neither answer, though the import screen may ask both at once, listing each. A credential the user kept from the file for that connection (`assign_credential`) is the user's own choice and is recorded as allowed for it |
| A connection file turns on settings that act on the user's computer, in any source (2026-12-22, from the review of `crates/sources`; every source since 2027-01-02) | agent forwarding, X11 forwarding, tunnels (remote tunnels reach into the user's network, local and SOCKS listeners on anything but loopback face it), a key file path, the host-key alias and the known-hosts and revocation files, a jump host (the digest covers each hop as it was resolved: its source, id, host, port, user and host-key settings), RDP folder, printer, smart card and microphone sharing, the VNC clipboard and certificate authority file, and commands are **powers**: a connection uses them only after the user approved them locally, whatever source it is in, since a route crosses sources and a file in the user's own source may come from an import or another program. What the user typed in Asya Connect's own editor is approved by saving it there; whatever arrives in another way has no approval and is asked about. Approvals are keyed by (source, connection id, digest of exactly those settings, as they come out with the folder's defaults) and asked again whenever the digest changes; until then the connection's tunnels start by hand. Opening a connection needs the approval of every jump host on its way too: `Effective::approvals` (`crates/model/src/powers.rs`) gives all of them and is the only way the core asks. A key file is read only if it is a regular file of bounded size, never blocking. The digest also covers the protocol, host, port and user the powers are used with, so moving an approved connection to another server asks again. `ProxyCommand` runs without a shell, or refuses shell metacharacters in what it expands (as OpenSSH 9.6 does after CVE-2023-51385). Local state (approvals, pinned identities, recent connections) is keyed by (source, id), never by the id alone; when two files claim one id, the file at the path that held it keeps it and the other is shown as a conflict, never loaded silently (A withdrawn approval leaves a mark that approves nothing, no powers included, until the user approves again or takes the Withdraw back. When a connection's file only vanishes, its approval and that mark stay; they go when the user deletes it here or removes the source. Of a proxy command only a digest is kept, as it may hold a password.) |
| A shared source or an imported file names a credential to exfiltrate it to an attacker's host | credentials are bound to connections by the user: the first time a connection, in any source, uses a credential name that the user did not choose for it in the editor with a service, host and port it has not been used with before, Asya Connect asks. The key is (credential name, service, host, port), the service being the protocol or the Remote Desktop Gateway (2026-12-22, from the review of `crates/state`): keyed by name and host alone, a credential allowed for `host:22` would be sent to whatever answers on `host:2222`, a server another user of that computer may run. A certificate role of HashiCorp Vault is asked about in the same way (2027-01-02), keyed by (server, namespace, mount, role, service, host, port); server, namespace and mount come from the user's settings, never from a file. Where a credential may be sent is kept in local state only; an entry of the vault does not say it (2027-01-02): an old copy of the vault would bring withdrawn servers back, a synced one would allow them on another computer unasked, and losing local state only makes us ask again (A permission is kept with the place the name led to, never with the secret: in the own vault the entry's id and kind, in HashiCorp Vault address, namespace, mount, path, field, user field and kind. When the name leads elsewhere, the user is asked again. While the vault is locked, saving in the editor allows no credential.) |
| Settings that came from elsewhere name another HashiCorp Vault server (2027-01-02) | before the first sign-in to a server (address, namespace and certificate setting together) the user is asked once, with the address shown; kept in local state, listed and withdrawable |
| A connection file names a key, a list of host keys or a certificate authority on a server of its writer's (`\\server\share\id`), and Windows signs in to that server with the user's account to open it (2027-01-02) | such paths, and those of devices (`\\?\`, `\\.\`), are refused when a source or an import is read, on every system, as the same file goes to Windows next (`crates/model/src/path.rs`). Whoever opens a path gets it only from `to_open(home)`, which refuses `C:\…` on Linux and macOS, `/…` on Windows, and on Windows a part that names a device or ends in a dot or a space, in words that say so. A `..` part is refused on every system when the file is read. What is left is a drive letter the user has given to a network folder: that is the user's own choice of server |
| A link connects silently | links open the connect dialog filled in; they never connect by themselves |
| A program on the session bus forges a portal answer to the portal helper (2026-12-22) | a `Response` is taken only from the connection that answered the call (the bus sets every sender); answers are bounded and checked again in the main process; the helper holds no secret, so tracing or driving it gains nothing the same user's program does not already have (section 6) |
| Offline attack on the vault | Argon2id (256 MiB, 3 passes) and XChaCha20-Poly1305; the vault key is random, the password only wraps it |
| A found or stolen security key is used on the vault (2027-01-02) | its credentials need the key's PIN (`credProtect` 3, user verification always asked); the key locks itself after at most 8 wrong tries |
| A hostile USB device poses as a security key (2027-01-02) | its answers are bounded and fuzzed, every wait ends, nothing it sends is shown; it can learn the PIN typed for it, which opens nothing without the real key |
| A link or an argument from outside carries options for Qt | Qt is given the program's name and nothing else of the command line, as it takes its own options from there, also behind `--`, and `-platformpluginpath` loads code (2027-01-02); `app/src/cli.rs` refuses such links before |
| Secrets leak to disk or other processes | zeroising types, no core dumps, `PR_SET_DUMPABLE` 0, no secrets in argv, environment, logs or files; clipboard copies cleared after 30 s and marked sensitive |
| A network attacker between Asya Connect and HashiCorp Vault, or a hostile proxy or load balancer (2026-12-22) | TLS always verified (system CA store or the chosen CA; neither can be changed through the environment), plain `http://` only to this computer and `localhost` never resolved, redirects followed only to the same server under its API root, answers bounded and parsed only in the vault-client helper; a forged OIDC callback (another `state`, another `Host`, a page on the web posting to the loopback port) is refused, and a stolen code is useless without the client nonce (4.5) |
| A program records the session bus (a bus monitor, a trace attached to a bug report) while a Vault token is stored or read (2027-01-02) | the token crosses the bus encrypted under a key of that session; unencrypted only with a keyring that supports nothing else (section 6, 10.5) |
| A web page or local program flooding the OIDC callback port (2026-12-22) | requests that are not the callback are answered and ignored, never counted towards ending the sign-in; at most 16 connections alive at once, each at most 10 s by the main process's own clock, and the next one waits in the system's queue, so the browser's own return still gets through; after 256 connections the sign-in ends with a message; both loopback addresses are held for `localhost`, so no other program receives the callback (4.5) |
| Supply-chain compromise of a dependency | few dependencies, chosen deliberately; `cargo-deny` (RustSec advisories daily in CI, also unmaintained, unsound and yanked; `cargo-audit` reads the same database and is not run separately, so accepted advisories live in one list), committed lock file; workers confined so a compromised protocol crate is still contained |

### 10.4 Out of scope

- Malware running as the same user with the session unlocked: it can read the screen and the
  keyboard (on X11 trivially) and ask the Secret Service; Asya Connect raises the bar (no dumps, no
  ptrace) but cannot win against it.
- A compromised kernel, root, or a compromised desktop compositor.
- A compromised HashiCorp Vault server: it is trusted for the secrets it holds; Asya Connect still
  parses its answers only in a confined helper.
- Physical attacks on an unlocked, unattended computer.

### 10.5 Residual risks, said plainly

- Losing local state also loses what was withdrawn: a connection whose approval the user took back, and
  from which somebody then removed the jump host or the list of revoked keys, has no powers left and opens
  without a question. An older copy of the state file put back, from a backup for instance, brings back
  permissions that were withdrawn since. Asya Connect can't tell it from the newest one.
- Messages between the processes can hold what the user types, so they are encoded into memory of their
  exact size and wiped. Not wiped: the write buffers of Tokio's named pipes on Windows.
- A typed password or PIN leaves traces in Qt. QML hands over the field, never its text, so the script
  engine gets no copy. The text is read once into memory of exact size that is wiped, the field is emptied
  and its buffer overwritten if nobody else holds it. Not wiped: buffers Qt outgrew while typing, key
  events, and what the input method, the window system and accessibility received.
- A program of the user can stop a new worker's map writer, write its ID maps first, or hand the
  worker a user namespace of its own making (the writer is a fresh image holding nothing of the
  worker, but it must be dumpable to write its own maps). The namespace wall then fails and the
  report names the step, or, for a namespace that passes the checks, the worker runs in it with
  every wall standing: the review showed that the namespace's owner still cannot trace the
  worker, read its memory or descriptors, or enter its mount or network namespace, because the
  worker stays non-dumpable and its memory belongs to the original namespace.
- Text a server hides (concealed, or the same colour as its background) is copied with the rest:
  the classic attack of copying a harmless-looking command from a hostile terminal and pasting it
  into another session. Asya Connect marks such a copy and the paste review says so, but cannot know
  what the user meant to copy.
- SFTP version 3 opens and changes files by path and follows links. In a folder of the server where somebody
  else may write, they can put a link or a hard link to a file of the user's in the place of a partial upload;
  it is written to only if its owner, size and time are also the expected ones. Where the
  server lacks `lsetstat@openssh.com`, or fails with it, a link that is put there between the look and a change of
  rights or time is followed. Where a server refuses rights and time for an open file, they go by the path, and another
  file of the same length and owner that was put there gets them. A pipe put there stops the file service until its time limit.
- A path in a connection file can lead to another computer without looking like it: a drive letter
  the user gave to a network folder (`Z:\…`), a mounted share (`/Volumes/…`, `/mnt/…`), or a folder
  an automounter fills when it is opened. For the first two the server is one the user chose, and the
  writer of the file can only guess that it is there. An automounter with a map of all hosts
  (`/net/<host>/…`, where the user or the system turned it on) is different: there the path names the
  server, so the writer can have this computer mount a folder of theirs. That shows them its address
  and lets them answer with any content, or not at all, which can block the thread that opens it. It
  cannot be told from the path, as the mount point can have any name, so it is not refused. What
  bounds it: the path is a power, so nothing opens it or looks whether it exists before the user
  approved the connection, with the whole path shown; it is opened on a blocking thread, never on the
  interface's; and only a regular file of bounded size is read. What remains is that approving such a
  path trusts that server with the content of the file, also when it changes later: for a list of host
  keys or a certificate authority, that server decides which keys are trusted.
- Secrets on their way between processes can reach the swap. Linux: the first 1 MiB of each is locked
  (`mlock`), which covers every credential; what is beyond that, everything when `RLIMIT_MEMLOCK` is
  used up (8 MiB since Linux 5.16), and all memory at hibernation is written out. Windows: locked
  while mapped, as far as the limit allows; otherwise it can reach the page file. macOS encrypts its
  swap. An encrypted disk or swap is the cure.
- **Private keys and their passphrases leave traces in memory.** They are kept in memory that is wiped when it is
  dropped. Not wiped: copies of an Ed25519 seed or of a NIST curve's private number that stay on the stack when the
  libraries take and give keys by value; the key that PBKDF2 or scrypt derives from the passphrase of a PKCS#8 file, and
  scrypt's working memory; bcrypt's output for an OpenSSH file; and a number of a damaged RSA file that is followed by
  one out of bounds. They are overwritten when that memory is used again, and can reach the swap until then.
- **Windows' Credential Manager keeps nothing from the user's other programs**: each can read every
  generic credential without a question. It protects from other users and from whoever has only the
  disk.
- **The keychain asks after every update of Asya Connect**, as an ad-hoc signature is of one build. Who
  answers "Always Allow" trusts the program that asks at that moment.
- On Windows and macOS a stored secret is read and then deleted; another program can replace it in
  between.
- Any program of the user can take the name of Asya Connect's pipe on Windows. Nothing is sent to it,
  and Asya Connect starts with a warning. A program that puts its code into ours is not recognised.
- The dialogs helper runs other makers' shell extensions as the user, as every file dialog does. They
  see the chosen paths and the opened link.
- On macOS any program can send the notice of a locked screen, and a later macOS may stop sending it.
- **An open vault holds every one of its secrets, decrypted, and its key in memory until it is
  locked**, and these pages are not locked (`mlock`, `VirtualLock`) on any system, so they can reach
  the swap. Secrets sit in heap pages shared with other data, locks are by page and do not nest, the
  interface toolkit holds its own copy of a password it shows, and hibernation writes everything: a
  partial lock would promise more than it keeps. Locking the vault ends it: the vault's key and
  secrets are dropped and wiped. Argon2's working memory (256 MiB, over the default lock limit) is
  wiped as soon as the key is derived. An encrypted disk or swap is the cure.
- **Another program of the user can plant approvals**: local state is an ordinary file of the user's,
  so such a program can write an approval into it, and no key of ours could prevent that, as the
  program could read the key too. Only other users are kept out.
- **An emptied or deleted known hosts file is not noticed**: every host is then new again, and a
  changed key looks like a first one. A program of the user can do that, and so can a failing disk, a
  restore or a program that keeps folders in step. A marker elsewhere would be removed by the same
  program, or put back by the same restore.
- **A changed byte in our known hosts that gives another valid line is not noticed**: another valid
  host name, another valid key, or a comment. Every other damage is.
- **An older vault put back is noticed only while the vault is open, or when a newer backup was left
  beside it.** The backup's header proves nothing before it is unlocked, so it is used only to keep
  the file.
- **Two computers that went on from one version of a vault** make two side branches, and the
  generation cannot tell them apart from an older and a newer version: the one with fewer saves is
  overwritten as an old backup. A vault is meant to be used on one computer at a time (VAULT-FORMAT
  9.3).
- **On Windows, and on some network disks, no save is known to outlive a power cut** in the seconds
  after it. The version before it can come back whole: the old password opens the vault again, or a
  forgotten host key is trusted again. The interface says so after such a change.
- **Two programs that save one vault in the same moment**: the vault file is compared right before it
  is replaced, but no system replaces a file only if it has certain contents.
- **Who sealed a security key's slot** can't be told: whoever once opened a copy of the vault and can write
  the file can build a vault that the user's key opens without complaint. Only a touch at every change of the
  vault key would close this. A phone, or a Windows whose WebAuthn service is older than version 6, keeps the
  credential until the user deletes it there. `hpke` 0.15 leaves a copy of the derived private key unwiped.
- **Security keys.** A key's attestation is not checked, so a counterfeit is not noticed. The names,
  credential ids and salts of the keys are readable in the vault file. On Windows, Windows' service
  handles the PIN and the secret before we do.
- A link another program opens is on the command line of the start that hands it over, where the
  user's other programs can read it. Asya Connect writes only its kind to the log.
- On Linux a click on a notification does nothing after Asya Connect has quit, nor, outside a Flatpak
  with a portal older than 1.20, when it was not started from the desktop's menu.
- **Files of a session, Windows.** When a worker is done with a file, the main process looks whether it
  became a name for another place, or stands for a program, a socket, a pipe or a device, and takes that
  off. If the main process dies first, nobody looks
  again: such a file stays as it is until the user removes it. A session refuses to open it; other
  programs may follow it.
- A tag of any other kind is left, as the file's only content can hang on it. So a worker
  that was taken over can leave a file that it could write with a tag it made up. No session opens it,
  and it may be unreadable.
- **Files of a session, macOS.** What a session makes or may write gets the mark of a download
  (`com.apple.quarantine`), so that macOS asks before it is opened. The worker sets it, as the main
  process does not hear of the files. It protects from a harmful file that comes through an honest
  worker. A worker that was taken over can leave the mark out, take it off, or write one that says the
  user has approved the file. A disk that cannot keep the mark gets the file without it. Linux has no
  such mark.
- On Windows a session that is locked and unlocked again in the moment in which Qt makes the window
  anew is not noticed; the vault's own time limit holds.
- On macOS Asya Connect does not start when its lock or its socket cannot be made, for example when the
  home folder's path is too long for a socket (103 bytes in all).
- On macOS, what the user allowed other programs for a stored secret is gone when the secret is
  replaced. Another program can add an entry that is then read; it learns none of ours.
- A secret whose storing was not answered in time (Windows, macOS) may still be stored later; the user
  is told.
- With `kernel.yama.ptrace_scope` 0 (Yama off or set to classic ptrace), any program of the user
  can attach to an Asya Connect process between `execve` and its own `PR_SET_DUMPABLE` 0, the main
  process included; a worker that is already traced refuses to confine itself, but a
  `/proc/<pid>/mem` descriptor opened in that moment cannot be detected. This is Linux's gap, not
  ours; Settings → Security says so when the setting is 0.
- The portal helper stays dumpable and is reachable by every program of the user on the session
  bus (section 6). Such a program can see the paths the user chooses and the notifications Asya
  Connect shows, and could answer a file chooser in the portal's place if it also defeated the
  sender check; it gains nothing it could not get as the same user, and no secret ever passes
  through the helper.
- **The owner's Mac** (2027-01-02). What keeps others' code from it is GitHub's approval for all external
  contributors, a setting and no file of ours. A dependency's build script runs there during a release, as a
  user without rights to the owner's files, and can change the `.dmg` it is part of.
- **Attestations** say which job built a file, not that its compiler or dependencies were honest. During a
  release every build script in such a job could ask for one.
- **An AppImage's update** trusts the release page for both the file and its checksum.
- **Flatpak's names are given whole**: with `org.freedesktop.secrets` Asya Connect could read the whole open
  keyring, with ScreenSaver keep the screen from locking, with login1 ask for what the user may do. Once all
  that is kept in the keyring goes through the Secret portal, which gives only our own key, the first may go.
- **An X server's cookie** (2027-01-02): on Windows whoever listens at the X port gets the user's X cookie. A
  cookie goes to an X server on another computer in the clear, and only if the user's file has one for its
  address.
- **A pasted private key** is read from the clipboard, where it stays. A chosen or pasted key is held in
  memory until it is saved, the editor closes or the vault locks.
- **Ubuntu's rule against user namespaces** (2027-01-02): the `.deb` brings an AppArmor profile that lets our
  worker make one, as browsers' packages do. Any user of that computer can start the worker so that code of
  theirs gets a user namespace (with `LD_PRELOAD`, say), which Ubuntu's rule was to refuse them. Without the
  profile the session's lock would lose a wall there.
- **macOS, libraries of the main program** (2027-01-02): without a paid signature Qt's libraries load only with
  `disable-library-validation`. Another program of the same user that can change the installed app can so bring
  a library into the process that holds the vault. The worker does not have this exception.
- Inside Flatpak, automatic unlock takes its key from the Secret portal through a helper started
  for that one call (section 6). The pipe keeps the key out of an honest helper; a helper that
  another program of the user exploits or traces at that moment can read the key, or put a key
  of its choosing into the pipe at enrolment so that it knows the slot's key. A key that does
  not open the existing slot is refused, and enrolment needs the master password, so the
  attacker must act at that moment; the same trade as the host's Secret Service, where any
  program of the user can read the stored key, and the reason automatic unlock is opt-in.
- A worker holds a Unix stream pair (Tokio's signal driver, 2.2), so it can send descriptors to
  itself with `SCM_RIGHTS` and keep them in flight as long as it lives, or build reference
  cycles of in-flight sockets for the kernel's Unix garbage collector, the code behind
  CVE-2021-0920 and CVE-2024-26923. Seccomp cannot look inside a message to refuse this, and
  Chrome's renderer sandbox accepts the same exposure. What bounds it is the descriptor limit:
  the kernel compares what the user has in flight, over all programs, with the sender's own limit.
  It is 128 for RDP, VNC, the helpers and a jump host, so these workers stay below what the user's other
  programs may send. **An SSH session has 384** (2027-01-02), as its tunnels may have 256 connections. So
  workers that were taken over can bring the count to 384, and past it by one more message (253), so 637 at most, not 384 each. `inspect` compares a worker's open files with its kind of session.
  Programs usually have 1,024; one with a limit below the count could not send any until those sessions end.
  Measured in the build round (docs/SSH.md, S3).
- **SSH, signatures during a sign-in.** The main process checks that the accepted host key signed the
  session id, not that it is the session our worker is in. (1) A server that the user signs in to can use one
  signature for a connection of its own to another server that takes the same key and user; only
  `publickey-hostbound-v00`, which russh lacks, prevents it. (2) Somebody on the network or on a jump host who
  takes the worker over **before** the sign-in, by a fault in what reads the server's first packets, can pass
  on the real server's key, session id and signature; the main process then signs, or gives the password, for
  their connection to that same server. Only the small, fuzzed part that reads those packets stands before that.
- **A lost session's worker is kept** for its scrollback and gets the next connection. Who took it over and then only
  ends the connection is in it at the next sign-in too. After a wrong or changed host key, a bad signature or a
  broken protocol it gets no other connection.
- **An announced host key** makes the question about a new key milder. Who held a server for a while can announce a
  key of their own and come back later in between; the user is still asked, with the date.
- **`ssh-rsa` host keys**, where the user accepts them, are proven with SHA-1, which somebody with much
  computing power may forge.
- A password stays in russh's write buffer in the worker that used it, until the buffer is used again. The answers to
  a server's questions (keyboard-interactive) are ordinary text inside russh and are not wiped there.
- **Files that SSH brings.** On Linux and macOS a handle can't be taken back: a taken-over worker can change a
  file it downloaded for as long as the session lasts, also after it got its name. On Windows the main process waits until the handle is
  given back, so the file stays an ordinary one; its content can still be changed through a mapping made before. And a worker can fill the disk for about a second before its file is seen to be too large.
- **Deleting a folder on a server**: SFTP version 3 has only paths. Somebody else with the right to write there can put a
  link in a folder's place between our look and the deletion, and files of the signed-in user elsewhere are then deleted.
- **A tunnel on this computer's loopback** is open to every user who is signed in on it, as with `ssh -L`.
- **Jump hosts shared by tabs**: tabs behind the same one use one connection, so one of them can slow the others down.
- **X11**: untrusted programs of one server can see each other. With full access, which is a power of its own, the
  server's programs read every key typed into any X11 window. On Windows whatever program listens on `127.0.0.1:6000`
  gets the display's cookie, if the user has one. The same holds on macOS for `DISPLAY=localhost:N`; such a
  listener gets at most a cookie for exactly that display.
- **A `ProxyCommand`** has all the rights of the user.
- Landlock has no right for reading file metadata: a worker can learn whether a path exists,
  its size, times and owner through `stat` (anywhere without namespaces; within an allowed
  folder's parents with them), though never its contents.
- The main process copies pixels out of memory the worker writes at the same time: under Rust's
  memory model that is a racy read, done through raw pointers and never through a reference, as
  Wayland compositors read client buffers. The worst a worker gets is a torn frame of its own
  session.
- Under strict overcommit (`vm.overcommit_memory=2`) a page fault on shared memory that cannot
  be charged still raises `SIGBUS`; preallocated, non-sparse buffers make this a question of the
  machine running out of memory, not of anything a worker can do.

- The interface toolkit and the GPU driver run in the main process; they render text and images
  we produce, not server data, but they are large C++ code bases.
- RDP's H.264 decoding (when it comes) runs in the worker, in C if it uses the system decoder; the
  sandbox is what protects against it.
- The vault-client helper cannot wipe every copy of what it handles; these hold a secret until
  the helper ends after its request (4.5): hyper's read and write buffers and rustls's record
  buffers in both directions; `serde_json`'s scratch buffer for escaped strings; the
  `X-Vault-Token` header value, a copy of the token made for each request sent, redirected
  ones included; the request target as `http::Uri` keeps it, whose query at the OIDC
  completion holds the authorisation code and the client nonce.
- A process that floods the OIDC callback port with slow connections can hold all 16 for 10 s
  at a time and so delay the browser's return; it cannot take over the
  sign-in. One that opens 256 connections uses the sign-in up: it ends with a message, and the user
  starts it again.
- The OIDC callback listener is on the loopback address, which every program of this computer
  can reach. A callback without this sign-in's `state` is refused, but the authorisation URL
  that carries it is handed to the browser, whose command line the user's other programs can
  read: such a program could sign in to the provider with its own account through that URL and
  race the browser to the listener, signing the user in as someone else. That is malware
  running as the user (10.4); the session header shows whom the token belongs to.
- **A Vault or OpenBao server at `http://localhost`, `127.0.0.0/8` or `::1` is neither encrypted nor
  authenticated.** A port on the loopback address belongs to whoever opened it first, any user of
  this computer included: while the real server is down, such a program is sent the password or the
  token. For `localhost` both addresses are tried, so a program that holds only `[::1]` is reached
  when nothing answers on `127.0.0.1`. Root, and programs that may capture on the loopback
  interface, read the traffic. It is meant for a development server; the core says which servers are
  unencrypted (`VaultServer::is_encrypted`) so that the sign-in screen can warn, and `https` works on
  these addresses too.
- **The keyring's encrypted session proves nothing about the service** (section 6). The exchange is
  not signed: a program that owns `org.freedesktop.secrets` before the real keyring does is handed
  the token, and the bus lets any program of the user take a free name. The 1024-bit group is the
  only one the specification has and is within reach of a state's means, so a recorded trace is not
  safe for ever. What bounds it is the token's lease, which the server sets: 32 days by default
  (768 h), renewable up to its maximum, unless the role gives less. A keyring that supports
  only `plain` gets the token in the clear. In the main process zbus's message buffers (the token
  itself in a `plain` session, only its ciphertext otherwise), HKDF's inner state and copies on the
  stack are freed, not wiped.
- **A live token that is refused everything cannot be told from a dead one** on OpenBao and on
  Vault before 1.17: one used from a network it is not bound to (`token_bound_cidrs`), or one whose
  policies allow it neither `lookup-self` nor `renew-self`. It is kept until its lease ends, then
  deleted here as dead. A sign-out removes it, and says that its revocation could not be confirmed:
  if it was alive, it stays valid at the server until it expires.
- **Anyone who can answer in Vault's place can pretend to refuse.** A proxy that terminates TLS with
  a CA this computer trusts can send Vault's own error body, and the token is then treated as above.
- **Tokens Asya Connect leaves behind.** Revoking a replaced or unkept token is tried once: without
  an answer, or if Asya Connect ends first, it lives at the server until it expires. So does one
  whose storing the keyring had not confirmed when Asya Connect ended, and one that a pasted token
  replaced. A keyring that stores a token more than a minute after it was asked to may be left with
  one that is revoked by then; it is treated as any dead token. A dead token
  stays in the keyring, of no use, when it died while the keyring was locked, when the keyring asks
  before it deletes, when Asya Connect was not running, or when the server could not be reached at
  the end of its lease; the next start, sign-in or sign-out clears it away. A token in a second
  keyring (after the default one was changed) that is locked when a new one is stored stays there:
  it is not used while the default keyring has one, and a sign-out asks to unlock it.
- A secret handed to a vault-client helper that dies before reading it is not overwritten by us; the
  kernel frees the pages with the last descriptor and clears them before anyone gets them again.
- **On Windows a save is not confirmed.** There is no documented way to flush a folder, so a power cut
  in the next seconds can bring back the previous version of the vault or the known hosts, whole.
  After a password change that version opens with the old password.
- **The import helper cannot wipe `serde_json`'s scratch buffer** for strings with escapes (2027-01-02): a
  password from a Remote Desktop Manager export may stay in the helper's freed memory until the helper ends,
  which is right after the import was read.
- A user can allow reduced isolation on a kernel without Landlock; Asya Connect then says so on
  every session.

## 11. Decisions

| Date | Decision | Where |
| --- | --- | --- |
| 2026-12-16 | Rust, native; the direction (processes, protocols, order). "Linux only" until 2026-12-30 | CLAUDE.md |
| 2026-12-16 | Sources are folders of TOML files; credentials referenced by name | 3.1 |
| 2026-12-16 | HashiCorp Vault / OpenBao over HTTP only | 2.3, 2.5 |
| 2026-12-16 | The look | DESIGN.md |
| 2026-12-22 | Workers open no connections: the broker passes sockets; SSH keys stay in the main process | 2.2, 2.5 |
| 2026-12-22 | IPC: `SOCK_SEQPACKET`, `postcard`, sealed `memfd` framebuffers | 2.4 |
| 2026-12-22 | Vault: Argon2id + XChaCha20-Poly1305, wrapped random key, CBOR contents; a password change replaces the vault key | 3.2 |
| 2026-12-22 | Desktop integration through portals and Secret Service (`ashpd`, `oo7`, `zbus`) | 6 |
| 2026-12-22 | SSH on russh with our known-hosts matcher, certificate checks, channel refusal, timeouts | 4.1 |
| 2026-12-22 | Our own `ssh_config` reader following `readconf.c`, replacing `ssh2-config`; revocation lists honoured | 4.1 |
| 2026-12-22 | Host keys checked in the main process (`crates/hostkeys`), the one server-written structure it decodes; known hosts written in clear | 2.1, 4.1 |
| 2026-12-22 | Terminal core `alacritty_terminal` with our caps on grid width, OSC length and combining marks | 4.4 |
| 2026-12-22 | Terminal replies never echo server data; no OSC 52; Kitty keyboard off; the `vte` split-character bug worked around by a hold-back in our filter, approved by the owner, not reported upstream | 4.4 |
| 2026-12-22 | Interface: Qt Quick through cxx-qt (Slint failed the screen-reader test) | 5 |
| 2026-12-22 | Application ID `io.github.dogusp.AsyaConnect` | 6 |
| 2026-12-22 | One async runtime: tokio | 8 |
| 2026-12-22 | Broker: Happy Eyeballs v2 through the system resolver; 10 s / 15 s timeouts; keep-alive and user timeout | 2.2 |
| 2026-12-22 | Workers: namespaces by `unshare` inside the worker (never before `execve`), folders bound into an empty root, Landlock, then seccomp with argument filters | 2.2 |
| 2026-12-22 | One `asya-connect-worker` executable for sessions and helpers, found next to `asya-connect` or in `libexec`, never through `PATH`; current-thread runtime; exits on channel close | 2.2 |
| 2026-12-22 | Name resolution in a confined resolver helper, never in the main process | 2.3 |
| 2026-12-22 | Portal calls from a portal helper; the main process stays non-dumpable | 6 |
| 2026-12-22 | No secret ever passes through the portal helper; the Secret portal's key reaches the main process through a pipe whose write end is the one descriptor a helper message may carry | 6 |
| 2026-12-22 | Settings of a shared connection that act on the user's computer need local approval | 10.3 |
| 2026-12-22 | Paste review: over 5 KiB, controls, invisible or direction characters and hidden cells always reviewed; only the line-break question can be switched off, per user | 4.4 |
| 2026-12-22 | Connection fields only for what changes the server's behaviour; appearance and habits per user in local state | 3.1 |
| 2026-12-22 | Connect timeout one Settings value (15 s, 5 to 120 s); SSH keep-alive 30 s × 3 by default; no per-connection algorithm lists | 2.2, 4.1 |
| 2026-12-22 | Names once per folder, NFC with full case folding; sources known by a local id; moves between sources never held for an offline one; a missing jump host stops, never resolved elsewhere | 3.1 |
| 2026-12-22 | RDP on `ironrdp-client`; H.264 by VA-API, then Cisco's binary with consent, then RemoteFX | 4.2 |
| 2026-12-22 | HashiCorp Vault / OpenBao client (`crates/hashivault`): hyper 1's HTTP/1.1 connection API over the broker's socket; rustls with aws-lc-rs (post-quantum key exchange; AWS-LC's licence checked GPL-compatible), the system's CA bundle read from fixed paths (never from `SSL_CERT_FILE`) or a chosen CA file, no way to accept any certificate, `http://` only to this computer and `localhost` never resolved; bounded answers, redirects only to the same server under its API root | 4.5, 9 |
| 2026-12-22 | Vault requests in a `vault-client` helper started per request (no files, no sockets of its own, sealed one-shot `memfd`s for credentials and answers); the main process checks a signed certificate again; the token only in the Secret Service | 4.5 |
| 2026-12-22 | The Vault token in the Secret Service through our own small client on `zbus` (`plain` session), not `oo7`: no second crypto stack and no file keyring in the main process | 6 |
| 2026-12-22 | Vault OIDC sign-in as Vault's CLI does it (loopback callback, `localhost:8250` by default, held on both `127.0.0.1` and `::1`), with a client nonce, the `state`, `redirect_uri` and `Host` checked by Asya Connect, stray requests ignored; Vault itself does PKCE and the ID-token nonce | 4.5 |
| 2026-12-22 | Signed SSH certificates from Vault checked before use: key, principals, validity, time to live (always sent, 10 minutes by default), extensions (exactly as asked, or no permission beyond those accepted), serial, pinned CA; critical options shown | 4.5 |
| 2026-12-22 | Local state in one SQLite file (`crates/state`, `rusqlite` with bundled SQLite): keyed by (source local id, connection id); write-ahead log with `synchronous = NORMAL`, `FULL` for writes that take a permission away or make a check stricter, rollback journal on network file systems; newer schemas refused unchanged, a schema other than its version's not ours; damaged files moved aside (only while no other handle holds the lock file) and approvals asked again, files that never held data removed, unreadable files refused; sources list in the settings, pins in `pins.toml` | 3.4, 9 |
| 2026-12-22 | Credentials allowed by the user are keyed by (credential name, service, host, port), not by name and host: another port of the same host may be another person's server | 3.4, 10.3 |
| 2026-12-22 | Imports in `crates/import`, on bytes only: credentials found come apart as wiping secrets offered for the vault and referenced by name, never written to a source; files bounded, XML without DTDs or entities; names unique per folder by Unicode's canonical caseless match; a jump host never dropped; `ProxyCommand` imported switched off | 3.3, 9 |
| 2026-12-30 | Linux, Windows and macOS in the first release; the port before the protocols; sessions confined on all three, failing closed | 1.1 |
| 2027-01-02 | The first release is v1.0.0 with everything; Flatpak, AppImage, `.rpm`, `.deb`, `.exe`, `.dmg` on GitHub only | CLAUDE.md |
| 2027-01-02 | macOS worker: `sandbox_init` with our own `deny default` profile, taken by the worker | 1.1 |
| 2027-01-02 | The Secret Service session is encrypted, `plain` only when the keyring supports nothing else (replaces the `plain` session of 2026-12-22); still our own client, on RustCrypto | 6 |
| 2027-01-02 | A Vault token is forgotten only on proof or at the end of its lease; a token from a sign-in is revoked when it is replaced or could not be kept | 4.5, 10.5 |
| 2027-01-02 | Powers need approval in every source, for the connection and every jump host on its way; what the user types in the editor is approved by saving it | 3.1, 10.3 |
| 2027-01-02 | Folders carry defaults (user, sign-in, jump host); the nearest folder that says something decides, "none" can be said too, and an unreadable folder stops what depends on it | 3.1 |
| 2027-01-02 | Handles travel only from the main process to a worker, on every system; all shared memory is made by the main process, and a handed-over connection is kept until the worker's `Took` (protocol 3) | 2.4, `docs/PORT.md` 4 |
| 2027-01-02 | A FIDO2 security key opens the vault alone, with its PIN; slots in format 1, sealed with HPKE; own CTAP2 client on Linux and macOS, `webauthn.dll` on Windows; in the main process | 2.1, 3.2, `docs/VAULT-FORMAT.md` 3.4 |
| 2027-01-02 | The own vault lives in `OwnVault` alone; locking ends everything under way; a failed change of a way in is taken back whole | 3.2 |
| 2027-01-02 | SSH (docs/SSH.md D1 to D18): russh =0.67.1 and our own SFTP client; the main process decides every step and builds what it signs; one worker for each jump host, shared by tabs; a proxy command without a shell; each local file opened by the main process; a lost session keeps its worker unless the server behaved like an attacker | 2.2, 2.4, 2.5, 4.1, 10.5 |
| 2027-01-02 | Announced host keys are remembered, and trusted only by the user; `ssh-rsa` host keys and full X11 access are powers of their own, off | 3.4, 4.1, `docs/source-format.md` |
| 2027-01-02 | A server's own certificate vouches for nobody else | 4.5, `docs/PORT.md` 6.8 |
| 2027-01-02 | Exports have a format of their own; new passwords have at least 8 characters, strength is advice; a security key may replace a forgotten password, the keyring may not; the vault works without a credential store | 3.2, `docs/VAULT-FORMAT.md` 14 |
| 2027-01-02 | Turning on the keyring asks for the vault's password, except for a vault being made; before one version is saved over another the user is told when the two open with different passwords or keys; answers for an export count only for the reading they were given for, and what an import replaced can be put back once | 3.2, `docs/VAULT-FORMAT.md` 8.2, 9.4, 14 |
