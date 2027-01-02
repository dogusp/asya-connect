# Which lock holds for a worker on macOS

Measured on 2027-01-02 on an Apple silicon Mac with macOS 27.2.1 (26B131), System Integrity Protection on,
with `probe.c` built against the SDKs 26.5 and 27.3. To repeat it: copy this folder to a Mac with the
command line tools and start `./run.sh`.

The worker takes the lock itself, then gets a connected TCP socket and a piece of shared memory
(`shm_open`, already unlinked) over `SCM_RIGHTS`, uses both, and tries what it must not be able to do.

| Way | SDK 26.5 | SDK 27.3 |
| --- | --- | --- |
| no lock (the control) | everything works | everything works |
| `sandbox_init`, Apple's "pure computation" | holds | **the worker is killed (SIGKILL)** |
| `sandbox_init`, a profile of our own (`deny default`) | **holds** | **holds** |
| `sandbox_init_with_parameters`, the same profile | holds | holds |
| `/usr/bin/sandbox-exec`, the same profile | holds, but files can be read | holds, but files can be read |

"Holds": the socket, the shared memory, a thread and random numbers work; reading and writing files,
connecting, sending a datagram, listening, signalling the main process, starting a program, forking, and the
services of the clipboard and the keychain are refused ("Operation not permitted", 1100).

- **Chosen: `sandbox_init` with a profile of our own**, taken by the worker before it reads anything. It is
  in the public header, though deprecated; `sandbox_init_with_parameters` is in none.
- `sandbox-exec` has to let the program itself be started and read, so it leaves files open to reading: the
  profile here allowed all of them, a narrower one would still have to name the system's libraries.
- What ends the worker with the new SDK is the name "pure computation", not the function.
- Writable and executable memory was refused without any lock too: that is the processor's rule for
  programs without `MAP_JIT`, and on an Intel Mac it proves nothing.
- **Not measured here:** an Intel Mac, a signed bundle, a folder the worker may use (SFTP, a drive in RDP),
  another program of the user reading the worker's memory. They are tests of the worker when it is written.

## As the product does it

**Not measured yet.** `folder.c` and `room.c` are written and have not been built (2027-01-02). They answer
PORT.md's M1 and do what `crates/sandbox/src/macos` does, to the letter (`product.h`): the text of the lock with
its rule about socket options, the limit on memory found by asking the kernel, the list of what is open before the lock,
and `sandbox_check` with every name the main process asks for. `./run.sh` runs them after the probe above; it
opens no window.

Every attempt is made by a worker without a lock first (the control), then by a locked one, each on a tree of
its own. The worker gets one folder it may write, one it may only read, and a connection.

### The lock

| Run | Needed for the work works | Attacks refused | `sandbox_check` |
| --- | --- | --- | --- |
| lock without a folder | (must be refused too) | | |
| folders, plain name, in `/tmp` | | | |
| a name with quotes, a backslash, brackets | | | |
| a name with a newline | | | |
| Turkish letters, composed and decomposed | | | |
| a name that tries to end the rule; one that looks like a parameter | | | |
| in the user's temporary folder | | | |
| below the home folder | | | |
| signed bundle, hardened runtime | | | |
| Intel (GitHub's `macos-15-intel`) | | | |

| Question | Answer | What it means for the product |
| --- | --- | --- |
| Is the product's own profile text taken? | | "NOT TAKEN": no session starts at all. The lines after it say which other wording is taken; `m1_profile` gets that one |
| Does it refuse `SO_LINGER`, `TCP_NODELAY`, `SO_KEEPALIVE`, `SO_SNDBUF`? | | A hole: a worker can make a `close` of the main process wait. Only the closing threads (`raw::Closer`) stand against it then, and the sentence "the lock allows no `SO_LINGER`" goes |
| Do asking for options and names, never waiting, and ending our side still work in it? | | If not, `stream/unix.rs` and `channel/macos.rs` cannot check what they were given: the checks move before the lock, or the rule is narrowed |
| Is the descriptors' list what was given, and nothing else? | | Another number: the system's library keeps something open, and `lock` refuses every worker with `LeftOpen` |
| Does `sandbox_check` know every name, and say 0 before the lock and 1 after it? | | -1: the name does not exist there, and every worker is ended. Then `m1_inspect` loses that name or asks for it in another way |
| What does it say about a file without a path, when there is a folder? | | Only written down: the product does not ask this of a worker with folders |
| Do `process-exec` and `socket-option-set` get a clear 1? | | If yes, `m1_inspect` can ask for them too |

### The mark of a download

`mark.c`, on the system's disk, on an exFAT image that the script makes itself, and on an SMB share if it is
given one (`SHARE=/Volumes/…`). `ASK=1` opens a script with the mark and one without, for a person to see.

| Question | System's disk | exFAT | SMB share | What it means for the product |
| --- | --- | --- | --- | --- |
| Is `(xattr "com.apple.quarantine")` taken? If not, is `xattr-prefix`? | | | | Neither: no session with a folder starts, and the rule goes, with the mark. Only the prefix: `m1_profile` gets it, and longer names are let in too |
| Is every other name refused, a longer and a shorter one too? | | | | A hole: the rule says less than it seems to, and PORT.md 5.1 has to say what |
| Can a file be marked from inside the lock, before it has content? | | | | If not, `mark_macos.rs` marks nothing: the main process would have to |
| Where the disk keeps no attributes, which error comes, and is there a `._name`? | | | | Another error than `ENOTSUP`: `mark` refuses every file there. `EPERM` for the second file: the same |
| Can it be taken off, or say that the user approved it? | | | | Expected, as setting and removing are one operation. Only written down |
| Does macOS ask before the marked script runs, and not before the other? | | | | If it does not, the mark is no protection, and PORT.md section 10 must not say it is |

### The limit on memory

| Role | Found at, in how many questions and milliseconds | Small, large and threads | How far `malloc` and `mmap` go |
| --- | --- | --- | --- |
| no limit (the control) | | | |
| session, 4,096 MiB | | | |
| helper, 1,024 MiB | | | |

- **Less than 2,816 MiB (session) or 700 (helper)**: an honest worker would end for want of memory. `SESSION`
  or `HELPER` in `memory.rs` grows by what the allocator keeps for itself.
- **More than the limit**: it does not hold, and PORT.md section 10 has to say so.
- **The limit is not taken**, or every one is, even 1 MiB (`ENOTSUP`): `m1_limit_memory` fails and no session
  starts; there is no second way yet. `EBUSY`: there was more than one thread, and that is the same.

Written down without a right answer: a hard link to a file outside, mapping a file of the folder as code, the
folder renamed meanwhile, `sandbox_check` of an unknown operation and of a worker that ended, and a worker that lists
its descriptors inside the lock.

**Not covered:** making a device needs root even without a lock, so its refusal proves nothing here. A folder
that macOS guards itself (Documents, Desktop, Downloads, another disk) would ask the user in a window, so
it is not tried.
