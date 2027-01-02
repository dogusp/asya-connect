# S3: how much one session may have open

**Not measured yet, and not built yet** (written 2027-01-02). docs/SSH.md sections 7.3, 10.1 and 13. Linux.

```bash
./run.sh              # 301 channels (256 tunnel connections, 32 X11, 8 agent, 4 terminals, SFTP), 384 descriptors
./run.sh in-flight    # descriptors that were sent and never taken
```

The first opens all channels to a server on 127.0.0.1 that sends without end, into local programs that read
nothing, and waits 20 s until every window and every queue is full. Each channel has a socket here, so 83 descriptors
are left for the connection, the loop, the channel to the main process and the files.

| | wanted | measured |
| --- | --- | --- |
| all channels open with 384 descriptors | yes | |
| memory when all are full, less the memory when signed in | 240 MiB at most | |
| the session still answers | under 1 s | |
| descriptors under way from one worker | – | |
| another worker can send one meanwhile | yes | |
| the main process can | yes | |

**What the answer decides.**

- More than 240 MiB, or not all open: 128 connections for a session and 64 for a tunnel, and 7.3's sum is written
  anew (`crates/sandbox/src/memory.rs`).
- The session doesn't answer: the design of 7.3 (one task for each channel) is wrong somewhere; that comes first.
- One worker keeps another from sending: the main process must take what a worker sends before it looks at it, and a
  worker that fills its channel is ended (`crates/ipc`); the number goes into ARCHITECTURE 10.5.

The second runs as user 1000 of podman's namespace, as the system counts for each user and the desktop's programs
send descriptors too. The first run writes `Cargo.lock`: it is committed with the results.
