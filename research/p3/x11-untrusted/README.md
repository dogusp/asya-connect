# S2: which X servers tell untrusted programs apart

**Not measured yet, and not built yet** (written 2027-01-02). docs/SSH.md sections 10.6 and 13.

```bash
./run.sh           # in a terminal on the desktop that is asked about
./run.sh finder    # macOS, with XQuartz installed: as the Finder starts a program
```

It uses the product's own code and opens connections, no window. Nothing is changed on the desktop. On Windows one of
the two X servers is started first, with its access control on. After an installation of XQuartz the user signs out
and in again once; that is how launchd gets to know `DISPLAY`.

| X server | `DISPLAY` | apart | 32 at once | `/tmp/.X11-unix/X0` |
| --- | --- | --- | --- | --- |
| Xorg (GNOME or KDE on X11) | | | | |
| Xwayland, GNOME | | | | |
| Xwayland, KDE Plasma | | | | |
| XQuartz, from a terminal | | | | |
| XQuartz, from the Finder | | | | |
| VcXsrv | | | | – |
| X410 | | | | – |

"Apart" also holds the proof by a second connection (10.6), which VcXsrv and X410 may fail though they have SECURITY.

**What the answer decides.** An X server with "no" in the third column gets "can't tell untrusted programs apart" and
only full access, as the code already does; the guide then names it. Fewer than 32 at once: that many connections for
a session and no more. If the Finder's program has no `DISPLAY`, macOS needs the address of launchd from
`launchctl getenv DISPLAY`, which goes into `display/macos.rs`. Without `/tmp/.X11-unix/X0` there are no untrusted
programs on a Mac until XQuartz was started once.

The first run writes `Cargo.lock`: it is committed with the results.
