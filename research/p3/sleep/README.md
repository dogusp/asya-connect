# S8: what the clocks say of sleep

**Not measured yet, and not built yet** (written 2027-01-02). docs/SSH.md sections 7.5 and 13.

```bash
./run.sh      # 15 minutes; meanwhile put the computer to sleep by hand, for a minute each time
```

It looks every 5 s, as the product does, and says what it saw when the clocks moved apart or a look came late. In the
15 minutes: sleep from the menu and wake it after a minute; the same with the lid, where there is one; on a laptop also
the long sleep (Windows: hibernate; a Mac: an hour with the lid closed and `./run.sh 90`); last, set the time by hand
one hour on and back, which must not look like an hour of sleep to the user.

| | wall, steady after one minute of sleep | the product notices |
| --- | --- | --- |
| Linux, sleep | expected 60 and 0 to 5 | |
| Linux, hibernate | | |
| Windows, sleep | expected 60 and 60 | |
| Windows, modern standby | | |
| macOS, lid | expected 60 and 0 to 5; macOS wakes up in between by itself | |
| the time set by hand | | |

**What the answer decides.** Where a minute of sleep is not noticed, `crates/platform` gets the system's own message
(logind's `PrepareForSleep`, `WM_POWERBROADCAST`, `NSWorkspaceDidWakeNotification`). A clock set by hand costs one
keep-alive too many and nothing else; if it ends a session, 7.5 is wrong.
