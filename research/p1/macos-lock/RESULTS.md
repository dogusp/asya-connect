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

## With a folder, and asked from outside

**Not measured yet.** `folder.c` is written and has not been built (2027-01-02). It answers PORT.md's M1: the
profile of a session with folders, and `sandbox_check` as the main process will call it. `./run.sh` runs it
after the probe above.

Every attempt is made by a worker without a lock first (the control), then by a locked one, each on a tree of
its own. The worker gets one folder it may write and one it may only read, as descriptors and as parameters.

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

Written down without a right answer: a hard link to a file outside, mapping a file of the folder as code, the
folder renamed meanwhile, `sandbox_check` of an unknown operation, of `file-read-data` without a path, and of
a worker that ended.

**Not covered:** making a device needs root even without a lock, so its refusal proves nothing here. A folder
that macOS guards itself (Documents, Desktop, Downloads, another disk) would ask the user in a window, so
it is not tried.
