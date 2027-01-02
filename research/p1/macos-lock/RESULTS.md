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
