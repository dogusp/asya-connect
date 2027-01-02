# S1: what jump hosts cost

**Not measured yet, and not built yet** (written 2027-01-02). docs/SSH.md sections 6.1 and 13.

Each connection on the way is a process of its own, as in the product, and the main process copies between two
of them in blocks of 64 KiB. The program fetches 512 MiB through 0, 1, 2 and 7 jump hosts, once each, and says how
fast that was and the most memory each process had (Linux only).

```bash
./run.sh          # Linux, macOS; about a minute
./run.sh 2048     # more bytes, if the numbers look like the beginning of a download and not its middle
```

It opens one port on 127.0.0.1 and nothing else. All computers on the way are one server on this computer, which has
to encrypt too: real hops share no processor, but have a way between them. What counts is how the speed falls with
each hop. Windows, where a relay stands between worker and socket, is measured with the product itself.

| Jump hosts | MiB/s | the last process | each hop |
| --- | --- | --- | --- |
| 0 | | | – |
| 1 | | | |
| 2 | | | |
| 7 | | | |

**What the answer decides.**

- 50 MiB/s or more through 2 jump hosts: `Way` stays as it is. Below that, with the main process at its limit (`top`):
  larger blocks in `broker::Way` first, then a thread for the copying.
- A hop over 64 MiB: why is looked for before anything else, as seven of them run beside the session.
- Through 7 less than a tenth of 0: fewer are allowed (`hops.rs`).

The first run writes `Cargo.lock`: it is committed with the results.
