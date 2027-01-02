# A worker's life on macOS: started, locked in, watched, ended

**Not measured yet.** The program is written and has not been built (2027-01-02). It answers PORT.md's M2
(sections 5.2 to 5.4) and does what `crates/sandbox/src/macos` does, in the same order. To run it: copy this folder
to a Mac with Rust and the command line tools and start `./run.sh`; it is made to take about a minute, opens no
window and makes no file outside this folder.

| Part | Question | Answer | If it is different |
| --- | --- | --- | --- |
| 1 | Does the worker's work go on inside the lock: a tokio runtime with the connection handed over, its timers, its blocking threads and the channel; `getrandom`; `aws-lc-rs`? | | The profile in `m1_profile` has to allow what is missing, or `warm_up` has to ask for it before |
| 1 | What changes when `warm_up` is left out? | | Nothing: `warm_up` may be smaller. Errors or a much slower AES: it stays, and the line says for what |
| 1 | The limit on memory, a second stack for the handlers, `setrlimit`, `PT_DENY_ATTACH`, a session of its own | | Each is a step of `hygiene()` or `lock()` that ends the worker when it fails |
| 1 | Is only what was given open, with the queue that waits for the main process? | | `lock()` refuses every worker (`LeftOpen`): what Rust's library or the system keeps open has to be known first |
| 1 | `kevent` on the main process, registered before the lock and inside it | | Before: `watch_parent` does not work, and a worker in a long computation outlives the main process |
| 2 | Does `POSIX_SPAWN_CLOEXEC_DEFAULT` keep a forgotten descriptor out, and is `/` the worker's folder? | | Each descriptor has to be closed by name |
| 3 | 300 workers, each watched with `AsyncFd` over a `kqueue`: descriptors, processes, memory left behind; times | | Something is lost with every session |
| 3 | How often is there nothing to collect yet, right after the event or after `ESRCH`? How long until there is? | | Never: asking again is harmless. Longer than a second: the bound in `core` has to grow |
| 3 | The queue that is ready at once (`EVFILT_USER`), `ESRCH` and `ECHILD` of a worker that was collected | | `m2_ended_already`, `m2_watch` or `collect` needs another way |
| 4 | The main process is killed while the worker computes: how long does the worker stay, watching from before the lock and from inside it? | | PORT.md section 10 has to say that workers stay |
| 5 | Do the handlers turn every crash into an exit status, a stack that ran over too? | | macOS writes registers and stacks of a worker into the user's `Library/Logs` |

- Each part that attacks or relies on something has its control: the same life without the lock, a worker that
  nobody watches, a start without the flag. Crashes have none: it would leave a report in the user's folder. If a
  crash is not caught after all, one report is left there, and the other crashes are not tried.
- **300 workers, not 1,000**: anything lost per worker shows as a difference of hundreds where none is
  allowed, and the race between "has ended" and "can be collected" gets 300 chances.
- What the kernel's source says about that race (`bsd/kern/kern_exit.c`, xnu-12377.1.9): a process stops being
  found by its number first (`ESRCH`), then `NOTE_EXIT` is sent, and only after that it becomes something
  `waitpid` can collect. So the product asks again after both.
