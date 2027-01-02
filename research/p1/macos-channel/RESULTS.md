# Framed messages with descriptors over a stream socket pair on macOS

**Not measured yet.** The program is written and has not been built (2027-01-02). It answers PORT.md's M3
(sections 4.1 and 4.2) and does what `crates/ipc/src/channel/macos.rs`, `raw/unix.rs`, `memory/macos.rs` and
`stream/unix.rs` do. To run it: copy this folder to a Mac with Rust and the command line tools and start
`./run.sh`; it is made to take a minute or two and opens no window.

| Part | Question | Answer | If it is different |
| --- | --- | --- | --- |
| 1 | Does a descriptor survive when the sender closes its own right after sending: shared memory, a pipe, a file? | | The main process has to keep those too until the worker says it has them |
| 1 | And a connection? (Written down: the product keeps it until `Took`) | | If all of them survive, the rule costs nothing and stays: the kernel's source says otherwise |
| 2 | 200,000 frames with 0 to 4 descriptors to another process: is one lost, mixed up or left open? | | Nothing can be handed over this way |
| 2 | Speed of small frames, of small ones with a descriptor, of the largest | | Written down |
| 3 | Is 254 the most that goes into one message, and what becomes of those a receiver has no room for? | | More than 254: `MAX_DESCRIPTORS` has to grow, or descriptors stay open unknown |
| 3 | Does the reader refuse too many, in one message, in several, inside the bytes, without leaving one open? | | A worker could use up the other side's descriptors |
| 3 | What happens when the receiver has no free number left? | | Left open: an error there has to end the process |
| 4 | Is the sender told when nobody reads, and does it never wait? The other side's end; `SO_NOSIGPIPE` | | A worker could stop the main process |
| 5 | Does the look (`MSG_PEEK`, 8 bytes of room) say that descriptors wait: 1 and 254 of them, with and without a byte? Does one ever come in through it? | | **The main process would take in what a hostile worker sends.** `descriptors_wait` goes, and it reads with room for 254 and closes them |
| 5 | Can descriptors slip in between the look and the read? Are those that were never taken closed with the channel? | | The first: as above. The second: a worker could fill the system's table |
| 6 | Does the last close of a spoiled connection wait (the control), and not when `SO_LINGER` and waiting were put back? | | `raw::Closer` does not help, and closing has to be given up until the worker has ended |
| 6 | And when the worker sets `SO_LINGER` again in that moment, or both? | | The first waits too: only the closing thread stands against it. The second is expected to wait, which is why that thread exists |
| 6 | Ending our side of a channel that holds a spoiled connection: at once? | | `Socket::drop` would stop the main process |
| 7 | A framebuffer of 256 MiB on its way while memory is used; can the receiver change its size? | | It can: the main process could be ended by a worker (`SIGBUS`) |

- **200,000 frames, not a million**: 400,000 descriptors travel with them and each is looked at. One lost or
  left open in ten thousand would show 40 times.
- **What part 1 expects of a connection**, from the kernel's source (`unp_gc` in `bsd/kern/uipc_usrreq.c`,
  xnu-12377.1.9): after any local socket of any process was closed, the kernel looks for descriptors that only messages
  still hold, and shuts the receiving side of every socket among them (`sorflush`). It does not see that the message
  lies in a channel somebody can still read. Part 1 makes this happen every time instead of waiting for it.
- Part 6 sets `SO_LINGER` to 2 seconds. The most that macOS takes is 327; that is not waited for.
- Part 7 uses at most 768 MiB: it is somebody's computer, so this is not a computer without memory.
