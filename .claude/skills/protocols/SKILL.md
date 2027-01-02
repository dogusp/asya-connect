---
name: protocols
description: The rules for every remote protocol in Asya Connect (SSH, RDP, VNC and later ones): specifications, host key and certificate checks, credentials at the moment of use, timeouts, reconnects, tests. Read before writing or changing anything that speaks a protocol.
---

# Protocols

SSH comes first, then RDP (IronRDP) and VNC (our own client), as CLAUDE.md and docs/ROADMAP.md say. Each
one gets its own section here when its plan is written, with its library, version and the spec sections it
follows; SSH has one below. These rules hold for all of them.

## Trust
- **SSH host keys** are checked against our known-hosts store (and, read-only, the user's
  `~/.ssh/known_hosts`): an unknown key asks with its SHA-256 fingerprint and key type; a changed
  key stops the connection with a warning that cannot be clicked through in one step. No option
  turns the check off. (The one softer question is for a key the server announced while its known key was
  verified, docs/SSH.md 4.4; it too saves nothing by itself.)
- **TLS and RDP certificates** are verified against the system's trust store; a self-signed or
  mismatched one asks once with its fingerprint and is pinned per connection, a changed pin stops.
- **VNC** without TLS is plain text on the wire: say so on the connection, prefer tunnelling it
  through SSH, and never send a stored password over it without the user having chosen to.

## Credentials
- Read from the vault at the moment of connecting, passed to the library, dropped and zeroised
  right after; never cached in a session object longer than the handshake needs.
- SSH keys: from the vault, from the user's `ssh-agent` (`SSH_AUTH_SOCK`) or from a key file the
  user picked; agent forwarding is off by default and per connection when on.
- Never on a command line or in a child's environment (the `credential-safety` skill).

## Sessions
- Every connect has a timeout; every session notices a dead peer (keep-alives) and ends in a typed
  error the interface explains, with reconnect offered, never a hang.
- Jump hosts and tunnels are explicit in the connection's settings and shown to the user.
- Data from the server is untrusted (the `untrusted-remote` skill).

## SSH
`docs/SSH.md` is the plan and the contract: read the section of your part first. In short:
- **Library**: `russh` =0.67.1, in `crates/ssh` (worker) alone, with the features and algorithm lists of 2.1; the
  main process does not link it. What russh lacks or does differently is the table in 2.1. SFTP version 3 is our
  own (`crates/sftp`, draft-ietf-secsh-filexfer-02). Specifications: RFC 4251 to 4254, 4256, 8308, 8332, and
  OpenSSH's PROTOCOL files.
- **The main process decides every step and the worker carries out one at a time.** It checks the host key and the
  binding of the session id before anything of a sign-in is sent, builds the bytes it signs itself (RFC 4252 section 7), and
  opens every local file, listener and display.
- **One worker for each jump host** (6.1). A `ProxyCommand` runs without a shell, after approval (6.2).
- **Never `Handle::data()`**: a channel's own writer, and a reading task for each channel (7.3).
- **SHA-1**: an `ssh-rsa` host key only where the connection accepts it (a power, 4.3); nothing of ours is signed with it. Never DSA.
- Words for every error: 11. Hostile servers, hostile workers, live servers and fuzz targets: 12.

## Tests
Each protocol has: unit tests, fuzz targets for what parses server data, and live tests against
its containerised server, including the hostile cases in the `testing` skill.
