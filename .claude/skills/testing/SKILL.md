---
name: testing
description: How Asya Connect is tested: unit, integration, property and fuzz tests, live tests against containerised test servers (SSH, RDP, VNC), and running the app, on Linux, Windows and macOS, all in the main session's one build round. Read before writing tests, before claiming anything works and before every commit.
---

# Testing

Nothing is "done" until it ran. Report real results, with output when something fails. Until the
build round is green, written code is "not built".

## Layers
| Layer | What | Command |
| --- | --- | --- |
| Unit | each crate's logic, no network, no UI toolkit | `cargo test --workspace` |
| Integration | crates together, protocol code against in-process fakes | `cargo test --workspace` |
| Property | invariants with random input (`proptest`) | part of `cargo test`; more cases with `PROPTEST_CASES=10000` |
| Fuzz | parsers of untrusted input (`cargo fuzz`) | `cargo +nightly fuzz run <target> -- -max_total_time=120` |
| Live | real servers in local containers (OpenSSH, xrdp, a VNC server, HashiCorp Vault, OpenBao…) | `ASYA_CONNECT_LIVE=1 cargo test --workspace -- --ignored --test-threads=1` |
| Security key | a real FIDO2 key, touched by the owner, on each system | `ASYA_CONNECT_KEY=1 cargo test -p asya-connect-fido --test live -- --ignored --nocapture` |
| App | the window, run and used, on this computer's screen | `ASYA_CONNECT_ON_SCREEN=1 cargo test -p asya-connect`; `cargo run` on GNOME and KDE Plasma |

**Write first, build once** (the owner, 2026-12-25; CLAUDE.md). Agents write the tests with the
code and never run them, nor anything else that compiles (`cargo fmt` is fine). The build starts
only when all the code of v1.0.0 is written and the owner says so; then the main session runs, once for everything and never two cargo
runs in one target folder at a time:

1. `cargo check --workspace --all-targets --keep-going --locked`, mending in bulk, round after
   round, until no error is left (a crate depending on a broken one shows its errors only in the
   next round);
2. `cargo clippy --workspace --all-targets --keep-going --locked -- -D warnings`, mended in bulk;
3. every test once with `--no-fail-fast` (`cargo test --workspace --locked --no-fail-fast`, the
   QML tests, the live tests when protocol code changed); after a mend only what failed and what
   the mend touched;
4. the app itself (below).

The round also holds every live test, the long runs, the GNOME, KDE and X11 runs, and the same tests on
Windows and macOS (below). When `.claude/hooks/` changed:
`python3 -I -m unittest discover -s .claude/hooks -p 'test_*.py'`. Say which tests ran, and when
the owner asks how far it is, give the round, the number of errors and what is left, from the log.

## Linux, Windows and macOS
The owner's rule (2027-01-02, as in Asya Mail and Asya Drive; CLAUDE.md "On all three systems"): a part is
done when its tests, and the tests on the screen, pass on all three. They are separate machines, so
their runs start together, never one after the other.

- **Linux:** this computer, on its own screen (below).
- **Windows:** a virtual machine of this project's own in `qemu:///session`, never another project's.
- **macOS:** the owner's Mac over ssh, in a folder of this project's own. The code is changed only in this
  repository and copied there to be built. Start the app with `open`, never its program directly: macOS
  keeps the keychain shut for a program started over ssh. Tell the owner before windows open.
- No ssh or scp call may ask for a password (`BatchMode=yes` and its key). Addresses, names and keys of
  the machines stay out of this public repository.
- A machine that cannot be reached is "not tested on …", never "done".
- **No stress tests:** a test runs once; one that falls now and then is understood from its log and the
  code, mended, and run once.

## Live tests
Live tests are not optional: a change to a protocol is done only after that protocol's live tests
ran green in the build round (SSH changes run the SSH live tests, not RDP's or VNC's).

- Marked `#[ignore]` and gated on `ASYA_CONNECT_LIVE=1`, so public CI and contributors without the
  containers skip them. That is the only skipping there is.
- The servers run in rootless containers (podman) started by a script in `tools/`, with throwaway
  keys and passwords generated at start; nothing about the owner's real machines is used or written
  down. The script and its images are part of the repository; CI runs them too where it can.
- Each server is also run hostile on purpose: a changed host key, a wrong certificate, a dropped
  connection, a server that floods escape sequences or never answers.
- No private key lies in the repository, not even a published test key: tests read those from the libraries' packages
  (`crates/credentials/src/key/vectors.rs`), and `python3 -I fuzz/key_seeds.py` puts them into the corpus of `key_file`.
- Every package's trial runs `asya-connect --check-isolation` (packaging/README.md).
- SFTP: `python3 -I tools/live/sftp/servers.py start`, then `ASYA_CONNECT_LIVE=1 cargo test -p
  asya-connect-sftp --test live -- --ignored --test-threads=1`, then `stop`. On Windows and macOS only that
  system's own `sftp-server` is tested.
- They clean up the containers they start and tolerate leftovers from a crashed run.

## Running the app
**Attacks that could not be proven** (2027-01-02). The prisoner of `crates/sandbox` names every attack
this computer could not try (no second disk, no visible desktop). The build round sets
`ASYA_CONNECT_UNPROVEN_FAILS=1`, which makes each a failure; then the computer is given what is missing.

**On the computer's own screen** (the owner's rule, 2026-12-25; CLAUDE.md). Every test that opens
the application, and every run made to look at it, happens on this computer's real screen where
the owner can watch: no Xvfb, no `kwin_wayland --virtual`, no headless browser, no
`QT_QPA_PLATFORM=offscreen`. The main session runs it in the build round, on the owner's Fedora
machine, on GNOME and KDE Plasma (Wayland first, X11 when the change touches windows or input).

- **The switch** is `ASYA_CONNECT_ON_SCREEN=1`, always set on this computer. With it, a test that
  starts a display of its own runs that display as a window on the owner's desktop: a nested
  `kwin_wayland --wayland-display=<the desktop's display>` (never `--virtual`), or a rootful
  Xwayland window (`Xwayland :9 -rootful`, Asya Connect with `QT_QPA_PLATFORM=xcb DISPLAY=:9`).
  Without it (CI, which has no screen) the window tests stay hidden.
- **Simulated input** (XTest, `xdotool`, `ydotool`, a virtual keyboard, AT-SPI actions) goes only
  into the test's own window or display, or `tools/a11y-session.sh`'s private bus; never into the
  owner's other windows (`:0`, `$WAYLAND_DISPLAY`, the session bus): the focus there is the
  owner's, and keys sent to it land in whatever window they are working in (2026-12-22, a test
  run sent Delete and Ctrl+Z to one of the owner's windows). If a test cannot guarantee that,
  tell the owner and ask before running it.
- **Made-up data only**: a private `HOME`, `XDG_*` folders and session bus, made-up connections,
  vaults and accounts; never the owner's real accounts, files, passwords or settings.
- **Many windows**: before such a run, tell the owner about how many windows it opens and how long
  it takes; if they disturb each other or the owner, run fewer at the same time; never skip a
  test for it.
- **Look at it**: open the changed screens, use them with mouse and keyboard, in light and dark,
  and tell the owner what was seen and where it ran (desktop, Wayland or X11). Screenshots go to
  a scratch folder, not the repository. Close everything that was opened when done.
- Tests without a window (unit tests, parsers, the database) stay as they are.

## Never
Never weaken an assertion or ignore a test to make it pass; fix the cause. Never test against the
owner's real servers or with real credentials.
