# A worker's life on macOS: started, locked in, watched, ended

**Not measured yet.** The program is written and has not been built (2027-01-02). It answers PORT.md's M2
(sections 5.2 to 5.4). To run it: copy this folder to a Mac with Rust and the command line tools and start
`./run.sh`; it takes about a minute, opens no window and makes no file outside this folder.

| Part | Question | Answer |
| --- | --- | --- |
| 1 | Does the worker's work go on inside the lock: a tokio runtime with the connection handed over, its timers, its blocking threads and the channel; `kevent` on the main process; `getrandom`; `aws-lc-rs`? | |
| 1 | What changes when `warm_up` is left out? | |
| 1 | `setrlimit`, `PT_DENY_ATTACH`, a session of its own | |
| 2 | Does `POSIX_SPAWN_CLOEXEC_DEFAULT` keep a forgotten descriptor out of the worker? | |
| 3 | 300 workers, each watched with `AsyncFd` over a `kqueue`: descriptors, processes, memory left behind; times | |
| 3 | Is one `waitpid(WNOHANG)` enough after the event, and after `ESRCH`? | |
| 4 | The main process is killed while the worker computes: how long does the worker stay, watching from before the lock and from inside it? | |
| 5 | Do the handlers turn every crash into an exit status, a stack that ran over too? | |

- Each part that attacks or relies on something has its control: the same life without the lock, a worker that
  nobody watches, a start without the flag. Crashes have none: it would leave a report in the user's folder.
- **300 workers, not 1,000**: anything lost per worker shows as a difference of hundreds where none is
  allowed, and the race between "has ended" and "can be collected" gets 300 chances.
- What the kernel's source says about that race (`bsd/kern/kern_exit.c`, xnu-12377.1.9): a process stops being
  found by its number first (`ESRCH`), then `NOTE_EXIT` is sent, and only after that it becomes something
  `waitpid` can collect. So `waitpid(WNOHANG)` may have nothing yet in both cases.
