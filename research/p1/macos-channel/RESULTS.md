# Framed messages with descriptors over a stream socket pair on macOS

**Not measured yet.** The program is written and has not been built (2027-01-02). It answers PORT.md's M3
(sections 4.1 and 4.2). To run it: copy this folder to a Mac with Rust and the command line tools and start
`./run.sh`; it takes about a minute and opens no window.

| Part | Question | Answer |
| --- | --- | --- |
| 1 | Does a descriptor survive when the sender closes its own right after sending: shared memory, a TCP connection, a local socket, a pipe, a file? | |
| 2 | 200,000 frames with 0 to 4 descriptors to another process: is one lost, mixed up or left open? | |
| 2 | Speed of small frames, of small ones with a descriptor, of the largest | |
| 3 | How many descriptors go into one message, and what becomes of those a receiver has no room for? | |
| 3 | Does our reader refuse too many, in one message, in several, inside the bytes, without leaving one open? | |
| 3 | What happens when the receiver has no free number left? | |
| 4 | Is the sender told when nobody reads, and does it never wait? The other side's end; `SO_NOSIGPIPE` | |
| 5 | A framebuffer of 256 MiB on its way while memory is used; can the receiver change its size? | |

- **200,000 frames, not a million**: 400,000 descriptors travel with them and each is looked at. One lost or
  left open in ten thousand would show 40 times.
- **What part 1 expects**, from the kernel's source (`unp_gc` in `bsd/kern/uipc_usrreq.c`, xnu-12377.1.9): after
  any local socket of any process was closed, the kernel looks for descriptors that only messages still hold,
  and shuts the receiving side of every socket among them (`sorflush`). It does not see that the message lies
  in a channel somebody can still read. So a **connection** whose sender closed its own would arrive at its
  end, while memory, pipes and files would stay whole. Part 1 makes this happen every time instead of waiting for it.
- Part 5 uses at most 768 MiB: it is somebody's computer, so this is not a computer without memory.
