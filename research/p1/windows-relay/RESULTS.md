# W3: what does the relay cost?

**Not measured yet, and not built yet** (written 2027-01-02). A server in a process of its own, the relay of
PORT.md 3.1 in the main process, and a locked worker with two one-way pipes through tokio; the same directly on
the socket and with a worker without a lock, to compare.

```bash
./run.sh            # 10 GiB each way
./run.sh --gib=1    # less
```

The exit code is 0 if every byte arrived, both half closes worked and every way carried at least 500 Mbit/s.

| | Directly | Worker without a lock | Worker with the lock |
| --- | --- | --- | --- |
| down, Mbit/s | | | |
| up, Mbit/s | | | |
| both at once, Mbit/s each way | | | |
| processor time of the main process and the worker, down | | | |
| one byte there and back, p50 and p99 | | | |
| the server closes its half first | | | |
| the worker closes its half first | | | |

A runner is a shared virtual machine: its speeds are only good for comparing the columns.
