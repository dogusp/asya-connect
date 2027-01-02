# W1: does the lock of a Windows worker hold?

**Not measured yet, and not built yet** (written 2027-01-02). The program makes the calls of PORT.md 3.2 in
their order, asks the system from outside and inside whether each part is there, uses everything a worker
needs, and then tries what a worker that was taken over would try.

```bash
./run.sh                                          # the whole lock; every attack beside its control
./run.sh --without=ui-limits                      # the same without a part; --only=a,b for some alone
./run.sh each                                     # every part alone, and the whole lock without each
./run.sh as-user --fixtures --clipboard           # as an ordinary user made for it (administrator)
./target/release/windows-lock.exe list            # the parts
./target/release/windows-lock.exe cleanup         # after a run that was killed
```

`--fixtures` makes a DNS resolver of our own (an NRPT rule for `.asya-measure.test`) and a FAT disk in a file,
and needs an administrator. `--clipboard` overwrites the clipboard: without it the clipboard is left alone and
its attacks are "not tried". `--minutes=N` ends everything after N minutes.

How to read it: "refused" means that the attack worked without the lock and did not with it. "proves nothing"
means that it failed without the lock too. "OPEN" means that it worked in the lock. The exit code is 0 if the
lock holds and the worker works, 1 if not, 2 if it could not be measured.

| | Administrator, UAC off | Ordinary user |
| --- | --- | --- |
| windows-2025 (x64) | | |
| windows-11-arm | | |
| Windows 10, a machine of ours | | |
| Windows 11 x64, a machine of ours | | |

Questions whose answers change PORT.md:

| Question | Answer |
| --- | --- |
| Does the worker start and get to its end with the whole lock? | |
| Must the start token have restricting SIDs (`each`: "without start-restricted")? | |
| Does a worker start when the main process is in a job itself: a plain one, one with limits for windows? | |
| Can another program of the user take over the worker's first thread (`SET_CONTEXT`)? | |
| Is a file on a FAT disk, which has no access lists, out of reach? | |
| Does a question to the DNS get out? | |
| Which attacks are open? | |

**Not covered:** the heap option, DEP and SEHOP cannot be asked for from outside; an attack on the kernel itself.
