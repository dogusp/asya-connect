# W1: does the lock of a Windows worker hold?

**Not measured yet, and not built yet** (written 2027-01-02). The program makes the calls of PORT.md 3.2 in
their order, asks the system from outside and inside whether each part is there, uses everything a worker
needs, and then tries what a worker that was taken over would try. It is the lock of `crates/sandbox`, part by
part: whoever changes one changes the other.

```bash
./run.sh                                          # the whole lock; every attack beside its control
./run.sh --without=ui-limits                      # the same without a part; --only=a,b for some alone
./run.sh each                                     # every part alone, and the whole lock without each
./run.sh as-user --fixtures --clipboard           # as an ordinary user made for it (administrator)
./run.sh as-user redirect                         # can C: get another meaning for our start (administrator)
./target/release/windows-lock.exe list            # the parts
./target/release/windows-lock.exe cleanup         # after a run that was killed
```

`--fixtures` makes a DNS resolver of our own (an NRPT rule for `.asya-measure.test`) and a FAT disk in a file,
and needs an administrator. `--clipboard` overwrites the clipboard: without it the clipboard is left alone and
its attacks are "not tried". `--minutes=N` ends everything after N minutes. `--with=close-csrss` adds the one
part that the product does not have.

`redirect` gives `C:` another meaning, for the logon of the user made for the measurement alone; without
`as-user` it refuses to run. It is a measurement for a test machine all the same.

How to read it: "refused" means that the attack worked without the lock and did not with it. "proves nothing"
means that it failed without the lock too. "OPEN" means that it worked in the lock. The exit code is 0 if the
lock holds and the worker works, 1 if not, 2 if it could not be measured. Behind a refusal stands the call that
was refused: for the network, `socket` or `WSAStartup` is not the container's wall, `connect` with 10013 is.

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
| What can another program of the user open of the process, of the first thread, and of later ones (with and without the default access list)? | |
| Is the start token enough with `TOKEN_QUERY` and `TOKEN_IMPERSONATE` alone? | |
| Do the kernel's two names for the worker's program agree, so that comparing them lets a worker start? | |
| Can another program of the user give `C:` another meaning for our start, for the donor of the start token, and for the libraries loaded after the check? | |
| Is a direct call into `win32u.dll` refused by "no win32k", and does it work without that one policy? | |
| Which keys, ports and folders of names stay open, with which rights; what does `forget-registry` change? | |
| Does a worker work, and start threads, with its port to csrss closed? What does that take away? | |
| Does a worker start from a folder of the user's own whose access list names no container? | |
| Does "no extension points" show as in force in every container, asked for or not? | |
| Which of the three policies of the second number does this Windows have, and does a worker start with them? | |
| Can this Windows say whether a container is "less privileged"? | |
| Is a file on a FAT disk, which has no access lists, out of reach? | |
| Does a question to the DNS get out? | |
| Which attacks are open? | |

**Not covered:** the heap option, "no file system control" and "no core sharing" are not asked for afterwards; an attack on the kernel itself.
