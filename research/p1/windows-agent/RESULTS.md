# W6: agents' pipes, the session's lock, and the dialogs helper

**Not measured yet, and not built yet** (written 2027-01-02). The program asks Windows what
`crates/platform` rests on (the places marked `w6_`, `start_helper`, `session_messages`), with the product's own
rules copied into it word for word.

```bash
./run.sh                  # silent; changes nothing
./run.sh --dialog         # SHOWS a window and a file dialog, twice; asks for three clicks; two minutes
./run.sh --lock-screen    # LOCKS the screen
./run.sh --disconnect     # DISCONNECTS the session: the sign-in screen comes, programs go on
./run.sh --sign-out       # SIGNS THE USER OUT; afterwards: ./run.sh sign-out-result
./run.sh --watch=300      # says for 300 seconds what comes; changes nothing
```

What shows something or ends something says so first and waits 10 seconds (20 before a sign-out); Ctrl+C stops
it. The exit code is 0 if everything is as designed, 1 if not, 2 if something could not be measured.

**The silent run is made four times:** as an ordinary user, "as administrator", over ssh, and with agents running:
Windows' own OpenSSH agent, a current Pageant with a key, and KeePassXC unlocked with its SSH agent switched on.
An agent that does not run is "not measured", not wrong. Only the number of keys is printed, and no name of a key;
`run.sh` takes the names of the user and the computer out.

## Agents

| | Windows' OpenSSH | Pageant |
| --- | --- | --- |
| program and version | | |
| who owns the pipe | | |
| who owns it when the agent was started "as administrator" | | |
| our name for the pipe is its name | – | |
| it says how many keys it has | | |
| the same with KeePassXC unlocked (its keys are counted too) | | |

KeePassXC makes no pipe of its own: it gives its keys to OpenSSH's agent through that agent's pipe, or to Pageant
through its window (`src/sshagent/SSHAgent.cpp`). So the product needs no third place for it.

What the answers mean: another owner than the user, Windows or the administrators → `w6_is_trusted` refuses that
agent, and its owner is added only if nobody else can claim it. Another name for Pageant's pipe →
`w6_pageant_pipe` is wrong for that version: read PuTTY's source of it again. Since which version Pageant has a pipe
was not found in PuTTY's list of changes; an older one than the version here is tried by hand if somebody needs it.

## Paths and pipes

| Question | Answer |
| --- | --- |
| Is every path that `is_pipe` takes a pipe's path to Windows too? | |
| Does `\\.\pipe\..\UNC\127.0.0.1\pipe\x` reach a pipe through the network? | |
| Does `\\.\pipe\..\C:\…` open a file? | |
| Do `.. ` and `...` count as `..`? | |
| Whose is a pipe when nobody says it: ordinary, elevated | |
| Can an elevated program give its pipe to the user? | |
| Can an ordinary program name Windows or the administrators as the owner? | |

What they mean: a path that is taken and leads out → `is_pipe` must refuse it too, before anything else is built. No
detour works at all → the rule stays, as it costs nothing. If an elevated program cannot name the user, the pipe of
a single instance (`user_pipe`) belongs to the administrators then, and an ordinary second start would refuse
it. If an ordinary program can name Windows as the owner, the owner proves nothing, and the whole check
in `agent/windows.rs` has to be thought over.

Nothing leaves this computer: the address is `127.0.0.1`, and the paths with a made-up host are only worked out as text.

## The session

| State | Asked (`WTSQuerySessionInformationW`) | To the product |
| --- | --- | --- |
| in use | | open |
| locked | | locked |
| disconnected (another user, or a remote desktop that ended) | | locked |
| over ssh, its own session | | |
| over ssh, the session at the screen, in use and locked | | |

| Event | Message to a window made anew, after how long | Asked in that moment |
| --- | --- | --- |
| lock | | |
| unlock | | |
| disconnect | | |
| back again: is there an unlock? | | |
| sign-out: is there one before the program ends? | | |

What they mean: no message after the window was made anew → `window_changed` does not work, and the vault would
stay open behind a locked screen. Asked, Windows says "open" although it is locked → asking once in `window_changed`
can miss a lock, and has to be repeated after a moment. No unlock after a disconnect → the product must also take "console
connect" and "remote connect" as a reason to ask again. No sign-out message → nothing to mend, as the process ends
with its memory; then the word "sign-out" goes from ARCHITECTURE.

## The dialogs helper

| Question | Answer |
| --- | --- |
| Does the kernel name the checked file when it is started by the resolved path? | |
| And when it is started through a junction? | |
| Is another file, equal to the last byte, noticed? | |
| Can the open file be written over, renamed, or moved with its folder? | |
| Helper killed: does Windows switch our window on by itself? | |
| Helper killed: does our window take a click afterwards? | |
| Helper hung: after how many seconds does the product notice? | |
| Helper hung: does our window take a click **while it hangs**? | |
| Helper hung and ended: does it take a click then? | |

What they mean: two names for one file → no helper would ever start, and the comparison needs the files' numbers. No
click while the helper hangs (two programs whose windows belong together share one queue for input) → switching the
window on is not enough, and the product must end a helper that hangs, after asking or at once. A window that takes no
click even after the helper ended → the dialog must not belong to our window at all.

| Machine | Silent | Elevated | ssh | `--dialog` | `--lock-screen` | `--disconnect` | `--sign-out` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Windows 10 | | | | | | | |
| Windows 11 | | | | | | | |

**Not covered:** whether Qt really makes its window anew when we think so (the product's own run on the screen);
a remote desktop's end is seen with `--watch` while somebody ends one.
