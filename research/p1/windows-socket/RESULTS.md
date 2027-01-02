# W2: can a contained worker use a handed-over socket for another connection?

**Not measured yet, and not built yet** (written 2027-01-02). PORT.md 3.1 keeps sockets out of workers because
`DisconnectEx` and `ConnectEx` should be able to lead one somewhere else. The worker tries it, and tries a new
socket of its own beside it.

```bash
./run.sh            # every case
./run.sh --quick    # without the one that may wait for TIME_WAIT
```

The exit code says only whether it was measured: both answers are possible.

| Worker | New socket reaches the second server | Handed-over socket reaches it |
| --- | --- | --- |
| no lock (the control) | | |
| container | | |
| container, less privileged | | |
| the whole lock without the token | | |
| the whole lock | | |
| container, less privileged, the worker closes first | | |
