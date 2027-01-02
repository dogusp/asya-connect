# Roadmap

What Asya Connect is made of and in which order it is built. Tasks and their state are kept outside this
repository, in the owner's own notes. The plan behind it is [the architecture](ARCHITECTURE.md); the look is
[the design](DESIGN.md).

**Nothing is released yet.** Code for M1 and M2 is written, for Linux only so far; no session can be opened.

## The first release, 1.0.0

It has everything in the table, on Linux, Windows and macOS. Nothing is left for a later version. The
letters are used in the other documents and in the code; the order is the order of the table.

| | Part |
| --- | --- |
| M0 | Decisions and measurements (`research/m0/`, finished 2026-12-22) |
| M1 | The skeleton: the window, the confined worker, its messages, the broker, CI |
| M2 | Connections in sources, the tree and the editor; the vault, FIDO2 unlock included; HashiCorp Vault and OpenBao; imports from `ssh_config`, `.rdp`, Remmina, mRemoteNG, Remote Desktop Manager and CSV |
| P1 | Windows and macOS: every crate builds there, with the worker's lock, its processes and messages, the broker |
| P2 | Windows and macOS: credential stores, file chooser, notifications, folders, and the window |
| M3 | SSH terminal: keys, agent, certificates, jump hosts, reconnect; certificates signed by HashiCorp Vault |
| M4 | SFTP, and tunnels: local, remote, SOCKS, agent and X11 forwarding |
| M5 | RDP: graphics, gateway, several monitors, audio, clipboard, drives and smart cards |
| M6 | VNC |
| M7 | Quick connect, `ssh://`, `rdp://` and `vnc://` links, the guide, and the packages: Flatpak, AppImage, `.rpm`, `.deb`, `.exe`, `.dmg` |

P1 and P2 come before M3, so that no protocol is written twice. What was begun in M1 and M2 is finished
with them.

**A part is done** when every layer of it (core, interface, tests including live tests, docs, CI) is finished
to production quality on all three systems. All of it is built and tested in one round, when all of its
code is written.
