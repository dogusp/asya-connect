# Source format, version 1

How Asya Connect keeps connections in a **source**: a folder of plain TOML files that people may
edit by hand, keep on a share, or generate with a script. This is the specification
`crates/sources` implements; ARCHITECTURE section 3.1 has the decisions behind it.

A source never holds a secret. A connection names the credential it signs in with
(`credential = "team-deploy"`); each user resolves that name in their own vault, HashiCorp Vault
/ OpenBao, or by being asked. Passwords, private keys, passphrases and tokens have no key in this
format.

## Layout

```
connections/                    the source's folder (the default source; any folder for others)
├── personal-vps.toml           a connection
├── home-lab/                   a folder
│   ├── folder.toml             its properties (optional)
│   └── nas.toml
└── production/
    ├── folder.toml
    ├── web/
    │   ├── web-01.toml
    │   └── web-02.toml
    └── win-jump.toml
```

- **A connection** is a file whose name ends in `.toml`, other than `folder.toml`.
- **A folder** is a directory. Its `folder.toml`, if there is one, gives it an id, a name, notes
  and defaults for its connections. A directory without one is still a folder: its name is the directory's name, and it has
  no id until Asya Connect saves its properties.
- **Which folder** a connection is in is the directory its file is in; there is no key for it.
- A `folder.toml` directly in the source's own folder is reserved and ignored.
- Everything else is ignored without a message: other files (`README.md`, an editor's backup),
  sockets, FIFOs and devices.

The **default source** is `connections` in Asya Connect's data folder:
`$XDG_DATA_HOME/asya-connect/connections` on Linux, that is `~/.local/share/asya-connect/connections`
when `XDG_DATA_HOME` is not set (an empty or relative one is ignored, as the XDG Base Directory
specification says); `%LOCALAPPDATA%\Asya Connect\connections` on Windows;
`~/Library/Application Support/Asya Connect/connections` on macOS. Asya Connect makes it at
first start, and makes sure, at every start, that it and the data folder are private
to the user (mode 0700; an access list on Windows): group and other permissions are taken off folders that have them, never
added, and no other folder is touched.

## Names

- **Every name** read from a source must be UTF-8, at most 255 bytes, and hold only characters a
  one-line text field takes (see Text): no control characters, no Unicode line and paragraph
  separators, no characters that change the direction of text, no invisible formatting
  characters. An entry whose name breaks this is not read and is reported, with every character
  that is not allowed shown as U+FFFD.
- **Paths** inside a source are at most 4,096 bytes (Linux `PATH_MAX`). What a folder holds
  beyond that is not read, and the folder is reported once.
- **Hidden names** (starting with `.`) are never read. Asya Connect uses them for its own work:
  - `.asya-connect-tmp.<uuid>.<name>`: a file or folder being written (see Writes);
  - `.asya-connect-deleted.<uuid>.<name>`: a deleted item kept for Undo (see Deleting);
  - `.asya-connect-restore.<uuid>.<name>`: a deleted item whose Undo was asked for but could not be
    done yet, kept until it can be brought back (see Deleting); never removed by Asya Connect.
  The `<uuid>` is a UUID version 7, which carries the time it was made.
- **File names Asya Connect makes** come from the item's name: lower-case ASCII letters, digits and
  `_` kept, everything else (spaces, punctuation, other scripts) turned into `-`, runs of `-` made
  one, at most 64 bytes, then `.toml` for a connection. `Home lab` becomes `home-lab`, `Web 01`
  becomes `web-01.toml`. A name with nothing left becomes `connection` or `folder`. If the file name is
  taken, `-2`, `-3`… is added (`web-01-2.toml`). A connection never gets `folder.toml`. Lower
  case, so two names never differ only in case on a case-insensitive share (SMB).
- **Names on other systems.** `.toml` is taken in any case. A file called `Folder.toml` in another
  case than `folder.toml` is reported, and where it is another file, what the folder says is not known
  until it is renamed. A name Windows cannot have (`a:b`, `con`, one ending in a dot or space) is
  loaded and reported on Linux and macOS, and only reported on Windows. Two names that differ only in
  case or in Unicode form are both loaded where the disk keeps them apart, and reported. Asya Connect
  never makes a name of either kind: a name counts as taken when another spelling of it is there.
- File names do not have to follow this: a file named by hand keeps its name until the
  connection is renamed in Asya Connect, which then renames the file to match.

## Connection files

```toml
# Comments are kept when Asya Connect rewrites the file.
format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d"
name = "web-01"
protocol = "ssh"
host = "web-01.example.org"
port = 22
user = "deploy"
jump = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0e"
notes = "Nginx front end"

[ssh]
sign_in = "credential"
credential = "team-deploy"
terminal_type = "xterm-256color"
start_folder = "/srv/www"
keep_alive = 30
keep_alive_count = 3
forward_agent = false
forward_x11 = false

[[ssh.tunnels]]
id = "0193b2c4-7d1e-7a3b-9c4d-000000000001"
kind = "local"
listen_host = "127.0.0.1"
listen_port = 5432
target_host = "db.example.org"
target_port = 5432
description = "The database, from here"
start = "with-session"
enabled = true
```

### Top level

| Key | Type | Required | Meaning |
| --- | --- | --- | --- |
| `format` | integer | yes | `1`. A file with a higher number is not read and never rewritten ("written by a newer Asya Connect"). |
| `id` | string | yes | The connection's stable id: a UUID, 36 characters, `8-4-4-4-12` hexadecimal digits with hyphens. Asya Connect makes version 7 ids; any version is read, but never the nil (`000…`) or max (`fff…`) UUID. Local state (recent connections, pinned certificates, approved powers) is kept by (source, id), never by the id alone, so a rename or a move keeps it and a copy of a source does not share it. |
| `name` | string | yes | The name in the tree: 1 to 128 characters, one line, no spaces at the ends. Used once per folder (see Names). |
| `protocol` | string | yes | `ssh`, `rdp` or `vnc`. |
| `host` | string | yes | A DNS name, an IPv4 address or an IPv6 address (see Hosts). |
| `port` | integer | no | 1 to 65535. Absent: 22, 3389 or 5900 by protocol. |
| `user` | string | no | The user to sign in as. Absent: what the folder says; `""`: no user name, whatever the folder says (see Folder defaults). 1 to 256 characters, one line (`@` and `\` allowed). No whitespace, none of `` ' ` " $ ; & < > \| ( ) { } ``, no `-` first and no `\` last: a user name is expanded into commands (`%r` in a `ProxyCommand`), and these are the characters OpenSSH 9.6 refuses there for that reason (CVE-2023-51385), plus `$` and whitespace. |
| `jump` | string | no | The id of the SSH connection to go through. Absent: what the folder says; `""`: none, a direct connection, whatever the folder says (see Folder defaults). It is looked up in this source or, if this source has none with that id, in another one (see Jump hosts). Its own `jump`, if any, comes before it; at most 8 hops, no cycles, every hop SSH (checked when connecting, since hops may be in other sources). For RDP and VNC the session runs in an SSH tunnel through it. |
| `notes` | string | no | 1 to 2,048 characters; new lines and tabs allowed, otherwise as Text says. CRLF line ends are read as LF. Notes that look like they hold a secret (a private key block, `password=…`, a password given to a command) load with a warning. |
| `ssh`, `rdp`, `vnc` | table | no | The protocol's settings; absent means all defaults. Only the table of `protocol` is read; Asya Connect removes the others when it rewrites the file. |

### `[ssh]`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `sign_in` | string | the folder's | `ask` (every time, nothing saved), `credential`, `vault-certificate` (a certificate signed by HashiCorp Vault / OpenBao), `agent` (the user's ssh-agent), `key-file`. Absent: what the folder says, and `ask` when no folder says it. |
| `credential` | string | | The credential's name, 1 to 128 characters, one line. Required with `sign_in = "credential"`. |
| `vault_role` | string | | The SSH role that signs: 1 to 128 of `A–Z a–z 0–9 . _ -`, not only dots. Required with `vault-certificate`. |
| `key_file` | string | | The private key's path (see Paths), 1 to 1,024 characters. Required with `key-file`. Only the path is kept; the key stays where it is. |
| `terminal_type` | string | `"xterm-256color"` | What the server is told the terminal is (`TERM`): 1 to 64 of `A–Z a–z 0–9 . _ + -`, starting with a letter or a digit. |
| `start_folder` | string | the home folder | The folder on the server the Files pane starts in: 1 to 1,024 characters, one line, in the server's own writing (`/srv/www`, or `projects` below the home folder). It is only ever given to the server. |
| `keep_alive` | integer | `30` | Ask a silent server every so many seconds whether it is there: 1 to 3,600, or `0` for never. |
| `keep_alive_count` | integer | `3` | Give up after so many questions without an answer: 1 to 100. |
| `forward_agent` | boolean | `false` | Forward the user's ssh-agent. |
| `forward_x11` | boolean | `false` | Forward X11 windows. The server's programs are untrusted: they see only what is typed into their own windows. |
| `x11_full_access` | boolean | `false` | Only with `forward_x11`: the server's programs get full access to the screen and the keyboard, as with `ssh -Y`, and can read what is typed in any window. A power of its own. |
| `proxy_command` | string | | A `ProxyCommand`, 1 to 1,024 characters, one line. It runs without a shell; `%h`, `%n`, `%p`, `%r`, `%k` and `%%` are replaced (see Powers). **It never runs because a file says so**: it is a power (see Powers). A command that looks like it holds a secret (`sshpass -p`, `-pw`, `--password`) loads with a warning. |
| `host_key_alias` | string | | `HostKeyAlias`: the name the server's key is looked up and saved under instead of the host's, 1 to 255 characters, without case. No whitespace and none of `` @ ? * # [ ] \| ' " \ , ! ``, which mean something else in a `known_hosts` line. |
| `user_known_hosts` | array of strings | OpenSSH's files | `UserKnownHostsFile`: the files of trusted keys read, each a path (see Paths), 1 to 1,024 characters. An empty array means none (`none` in an `ssh_config`), which is not the same as leaving the key out. |
| `global_known_hosts` | array of strings | OpenSSH's files | `GlobalKnownHostsFile`: the same. |
| `revoked_host_keys` | array of strings | none | `RevokedHostKeys`: files of revoked keys, paths as above. One that cannot be read stops the connection. |
| `accept_ssh_rsa` | boolean | `false` | Accept a server that has only an `ssh-rsa` host key, which is proven with SHA-1. RSA of 2,048 bits or more; never DSA. |
| `tunnels` | array of tables | none | At most 32, see below. |

The five host-key keys belong to this connection alone: a jump host is a connection with its own.
They are powers (see Powers). The three lists hold at most 32 files each, OpenSSH's own limit, and
at most 2,048 characters together. The files are only read; a key the user trusts is saved in Asya
Connect's own file, which is read as well whatever these say.

There are no keys for algorithm lists: Asya Connect's defaults are secure and follow OpenSSH's. The one
exception is `accept_ssh_rsa`, for devices that get no update.
What the terminal looks like and how it behaves for the user (font, colours, the paste question,
where downloads go) is each user's own and has no key either.

`credential`, `vault_role` and `key_file` are ignored unless `sign_in` names them; Asya Connect
removes them when it rewrites the file with another `sign_in`. `x11_full_access` is ignored and removed in the
same way without `forward_x11`.

### `[[ssh.tunnels]]`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `id` | string | required | The tunnel's id, a UUID as above. A rewrite keeps each tunnel's unknown keys with its id, however the list was reordered. |
| `kind` | string | required | `local` (a port here reaches a target as the server sees it), `remote` (a port on the server reaches a target here), `socks` (a SOCKS proxy here). |
| `listen_host` | string | `"127.0.0.1"` | Where it listens: here for `local` and `socks`, on the server for `remote`. Here it is an address (`0.0.0.0` for every IPv4 one, `::` for all) or `localhost`; another name is read, but the tunnel doesn't open, as it could come to mean any address. |
| `listen_port` | integer | required | 1 to 65535. Two `local`/`socks` tunnels, or two `remote` ones, cannot listen on the same port of the same address, compared by meaning: `localhost` is `127.0.0.1` and `::1`; `0.0.0.0` takes every IPv4 address (and any name); `::` takes every address; names are compared without case, but with their final dot (`proxy` and `proxy.` may resolve differently under search domains). |
| `target_host`, `target_port` | string, integer | required for `local` and `remote` | Where it forwards to. Not allowed for `socks`. A name's final dot is kept as written: `db` goes through the resolver's search domains, `db.` does not. |
| `description` | string | | 1 to 80 characters, one line. |
| `start` | string | `"with-session"` | `with-session` or `by-hand`. |
| `enabled` | boolean | `true` | Its switch. |

### `[rdp]`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `domain` | string | | The Windows domain, 1 to 255 characters, one line. |
| `credential` | string | the folder's | The credential's name; `""` asks at every connection, whatever the folder says (see Folder defaults). |
| `gateway_host` | string | | A Remote Desktop Gateway; absent connects directly. |
| `gateway_port` | integer | `443` | Only with `gateway_host`. |
| `gateway_credential` | string | the connection's | Only with `gateway_host`. |
| `screen` | string | `"fit-window"` | `fit-window` (resize with the window), `full-screen`, or `<width>x<height>` with each side 200 to 8,192 (`1920x1080`). |
| `all_monitors` | boolean | `false` | Use all monitors. |
| `share_clipboard` | boolean | `true` | Share the clipboard. |
| `share_sound` | boolean | `true` | Play the remote sound here. |
| `share_folder` | boolean | `false` | Share a folder the user picks when connecting (never the whole disk). |
| `share_printers` | boolean | `false` | Share printers. |
| `share_smart_cards` | boolean | `false` | Share smart cards. |
| `share_microphone` | boolean | `false` | Let the remote computer hear the microphone. |
| `load_balance_info` | string | | What a farm's load balancer is told, as `loadbalanceinfo` in its `.rdp` file (`tsv://MS Terminal Services Plugin.1.Farm`): 1 to 200 printable ASCII characters. It is sent in the first packet, so no line end is allowed. |
| `admin_session` | boolean | `false` | Ask for the administrative session (`mstsc /admin`). |
| `require_nla` | boolean | `false` | Connect only to a server with Network Level Authentication. The server's certificate is checked either way. |
| `keyboard_layout` | string | this computer's | The keyboard layout on the server: its Windows identifier, 8 hexadecimal digits (`"0000041f"`, Turkish Q), not zero. |

The picture's quality, the frame limit, the desktop's effects, which of the monitors are used and
the path of the shared folder are each user's own and have no keys.

### `[vnc]`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `credential` | string | the folder's | The credential's name; `""` asks at every connection, whatever the folder says (see Folder defaults). |
| `scale_to_window` | boolean | `true` | Scale the screen to the window, keeping its aspect ratio. |
| `view_only` | boolean | `false` | Send no input. |
| `clipboard` | boolean | `false` | Share the clipboard. |
| `shared` | boolean | `true` | Let others who are connected stay (the shared flag of RFC 6143, 7.3.1). |
| `require_encryption` | boolean | `false` | Connect only when the session is encrypted, by VNC itself or by a jump host; without it the user is asked once per server. |
| `ca_file` | string | the system's authorities | A PEM file of the certificate authorities that vouch for the server: a path (see Paths), 1 to 1,024 characters. It is a power (see Powers). |

### Paths

`ssh.key_file`, the three lists of host-key files and `vnc.ca_file` name files of the computer the
connection is opened on:

- a path below the home folder, starting with `~/`, which every system understands: the one to use
  in a shared source;
- a full path of Linux or macOS, starting with `/`;
- a full path of Windows with its drive letter, `C:\…` or `C:/…`, with no other colon in it. In TOML a
  `\` stands as it is between single quotes: `key_file = 'C:\keys\id_ed25519'`.

A path is kept as it is written. One of another system does not make the file invalid: it is refused
when it is about to be used, and the user is told that it means nothing on this computer.

A path that starts with two separators in any mix (`\\server\share`, `//server/share`, `\\?\…`,
`\\.\…`), or with `~/` and another separator, is **invalid on every system**: to open such a path
Windows signs in to the server it names with the user's own account.

A path with a `..` part is **invalid on every system** too, below the home folder and in a full path:
the user approves a path as it is shown, and `~/keys/../../bob/id` is not below the home folder it
seems to be in. Where it leads even depends on the system when a part of it is a link. Write the path
without it.

On Windows a path is also refused, when it is about to be used, if a part of it is a name Windows
keeps for a device (`CON`, `PRN`, `AUX`, `NUL`, `COM1`, `LPT1`…, with any extension) or ends in a dot
or a space, which Windows drops.

### Hosts

- A **DNS name**: ASCII only (an internationalised name in its `xn--` form), at most 253
  characters plus an optional final dot, labels of 1 to 63 letters, digits, `-` or `_` that do not
  start or end with `-`. A name whose last label is all digits is refused: it is an IPv4 address
  that did not parse (`10.0.0.256`, `010.1.1.1`, `127.1`), and resolvers disagree on such forms.
- An **IPv4 address** in dotted decimal, four parts, no leading zeros.
- An **IPv6 address**, with an optional zone after `%` (an interface name of 1 to 15 letters,
  digits, `.`, `_`, `-`): `fe80::1%eth0`. Asya Connect writes it without brackets and reads it with
  or without.

### Text

Every string value is checked by the model's types (`crates/model`, `text.rs`): beyond its length
and line rules, none may hold

- control characters (Unicode General Category Cc), or the line and paragraph separators U+2028
  and U+2029 (notes allow new lines and tabs);
- the characters that change the direction of text: U+061C, U+200E, U+200F, U+202A to U+202E,
  U+2066 to U+2069 ("Trojan Source");
- characters that draw nothing: all of General Category Cf and all of
  Default_Ignorable_Code_Point, as of Unicode 18 (among them U+00AD soft hyphen, U+034F
  combining grapheme joiner, U+115F, U+1160, U+3164 and U+FFA0 Hangul fillers, U+17B4 and U+17B5
  Khmer inherent vowels, U+180B to U+180F Mongolian variation selectors, U+200B zero-width
  space, U+2060 to U+206F word joiner and invisible operators, U+FE00 to U+FE0F variation
  selectors, U+FEFF byte order mark, U+FFF9 to U+FFFB, U+E0000 to U+E0FFF tags and variation
  selectors).

A few of these are needed by real writing, and are allowed only where they do that:

- U+200C zero-width non-joiner and U+200D zero-width joiner right after a virama (Devanagari and
  the other Indic scripts), as RFC 5892 (appendix A.1 and A.2) allows them in domain names;
- U+200C also between a letter that joins to the next one (Joining_Type L or D) and a letter that
  joins to the previous one (R or D), with only transparent marks (T) between: Persian and the
  other Arabic-script languages (RFC 5892, A.1);
- U+200D also between two Extended_Pictographic characters (an emoji sequence such as a family),
  the first one possibly followed by skin tone modifiers or U+FE0F;
- U+FE0E and U+FE0F (text and emoji presentation) right after an emoji that is not ASCII, or after
  `#`, `*` or a digit when U+20E3 (keycap) follows;
- U+E0100 to U+E01EF (ideographic variation selectors) right after a CJK unified ideograph.

Anywhere else they would only hide a difference: `пр\u200Cод` is refused while `прод` is not. The
properties are the Unicode Character Database's, generated into
`crates/model/src/unicode_tables.rs` by `crates/model/tools/unicode_tables.py`.

### Names

A name is used **once per folder**, by a connection or a folder alike (DESIGN "Names"). Two names
are the same when Unicode's canonical caseless match holds (the Unicode Standard, D145):
`NFD(fold(NFD(a))) = NFD(fold(NFD(b)))` with the full case folding of `CaseFolding.txt` (statuses C
and F), Unicode 18. It depends on no language: `Web`, `WEB` and `web` are one name everywhere, `é` is
one name however it is written, and under it `I` is `i`, while the Turkish `ı` is a letter of its
own and `İ` is `i` with a dot above. The rule is `crates/model/src/names.rs`, for everything that
compares names.

- Asya Connect writes names in **NFC**. A name in another form is read and shown as it is, and
  becomes NFC when Asya Connect next saves a change of that item. (The few names that would grow
  past 128 characters in NFC stay as they are.)
- A new item, a new name and a move are **refused** when the folder has the name already; nothing is
  written. Changing only the case of an item's own name is no clash.
- A duplicate is named `web-02 (copy)`, then `web-02 (copy 2)`, `web-02 (copy 3)`…; an import adds
  ` (2)`, ` (3)`… to a name that is taken. A name too long for its suffix is cut.
- **A name that is there twice** (written by someone else, or at the same moment on two computers)
  is not an error: every item is loaded and the tree marks each of them "same name". Nothing is
  renamed or left out. Each can be edited and saved as it is; renaming one takes the mark away. An
  Undo is never refused for a name either: it brings the item back, and both are marked.

### Jump hosts

A jump host comes from the connection's own `jump` or from its folder's (see Folder defaults); what
follows is the same for both. `jump` holds only an id, and ids are unique only inside a source: a source copied to another folder
holds the same ones. The file cannot say which source it means either, because a source has no
identity of its own in the format: the id Asya Connect knows it by is local to each computer, and
its name and folder differ from user to user. So the id is looked up:

1. in the connection's **own source**: what is there is the jump host;
2. only if nothing is there, in the user's other sources: when exactly one connection has the id, it
   is the jump host;
3. when several have it, none is taken, and the user is asked to choose the jump host again; when
   none has it, the jump host is **not found**.

**What a source did not load is not absent.** If a file of the connection's own source has the id
and was not loaded (a mistake in it, or a second file with the id), the jump host is not taken from
another source: the connection stops and says so. The same holds while that source has connection
files or folders that could not be read at all, when the id is not among what was: the jump host
may be in one of them. Where other sources are asked, a file there that has the id and was not
loaded counts as one that has it. So a mistake in one file never sends a connection through a copy
of its bastion in another source.

A hop's own `jump` is looked up the same way, starting from the source the hop is in. A jump host
that is not found or not clear is marked on the connections that name it ("no jump host") and stops
their connecting: it is never skipped, and never replaced by another connection of the same name.

Reasons: a copied source keeps going through its own bastions, not through the original's; a
shared source can go through a bastion that each user keeps in a source of their own, under the
same id; and nothing is guessed. Somebody who can write the shared source can add a connection with
the id of a bastion of the user's, and the shared connections then go through that one. That is
why the source and the id found are part of what the user approves (see Powers): Asya Connect asks
again.

### Tables in other forms

Any table may also be written inline (`vnc = { view_only = true }`) or with dotted keys
(`vnc.view_only = true`), and the tunnel list as an array of inline tables. Asya Connect reads all
of them; when it rewrites the file, an inline table becomes a standard one (keeping its keys).

## Folder files (`folder.toml`)

```toml
format = 1
id = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c12"
name = "Production"
notes = "Owned by the platform team."

[defaults]
user = "deploy"
sign_in = "credential"
credential = "team-deploy"
jump = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0e"
```

| Key | Type | Required | Meaning |
| --- | --- | --- | --- |
| `format` | integer | yes | `1`. |
| `id` | string | yes | The folder's stable id, as for connections. |
| `name` | string | no | Its name in the tree, as for connections. Absent: the directory's name. |
| `notes` | string | no | As for connections. |
| `defaults` | table | no | What its connections take when they do not say it themselves. |

### Folder defaults

`[defaults]` has the keys `user`, `jump`, `sign_in`, `credential`, `vault_role` and `key_file`, each
with the meaning and the limits it has in a connection. All are optional. They hold for every
connection in the folder and in the folders below it:

- **The connection's own value wins**, then the nearest folder's that says anything, then the next
  one up. Each of the three (user, sign-in, jump host) is looked up apart. The sign-in is one
  value: its `credential`, `vault_role` or `key_file` comes from where its `sign_in` does.
- **Absent and empty are two things.** An absent key leaves the value to the folder above. `""` for
  `user`, `jump` and the `credential` of `[rdp]` and `[vnc]` says *none* and ends the search, in a
  connection and in a folder; for a sign-in of SSH or a folder, `sign_in = "ask"` does.
- **RDP and VNC take only a credential.** When the folder that decides says anything else (a key
  file, the agent, a certificate), they ask; a folder further up is not taken instead, since the
  nearer one replaced it.
- **A connection with its own `proxy_command`** says with it how the server is reached, and takes no
  jump host from a folder.
- **A jump host in the folder it is the default of** does not go through itself: for that connection
  the default is passed over, and the next folder up is asked. Any other circle is an error when
  connecting, as always.
- **A `folder.toml` that cannot be used** leaves its folder's defaults unknown. A connection below
  it that would have asked that folder has no user name and asks for its sign-in, and is not
  opened while its jump host is unknown: it never connects directly because of a mistake in a file.
  A directory without a `folder.toml` says nothing, which is no mistake. Saving the folder's
  properties does not write over such a file, as what it says would be lost without a word;
  replacing it is a step of its own.

Asya Connect shows where a value comes from ("deploy, from Production"). Editing a folder's
defaults changes every connection that takes them, and asks for approval again where a power is
concerned (see Powers). Moving a connection to another folder does the same.

An import writes only what its file says: a value the file leaves open is absent, so the folder it
goes into decides it.

## Powers

A few settings act on the user's own computer, not only on the server (ARCHITECTURE section 10.3):
`jump`, `ssh.forward_agent`, `ssh.forward_x11`, `ssh.x11_full_access`, `ssh.key_file` (with
`sign_in = "key-file"`), `ssh.proxy_command`, the five host-key keys (`ssh.host_key_alias` lets another
host's saved key vouch for this server; `ssh.user_known_hosts`, `ssh.global_known_hosts` and
`ssh.revoked_host_keys` decide which keys are trusted; `ssh.accept_ssh_rsa` takes a weaker proof), every enabled tunnel, and `rdp.share_folder`, `rdp.share_printers`,
`rdp.share_smart_cards`, `rdp.share_microphone`, `vnc.clipboard` and `vnc.ca_file` (the authorities
in that file vouch for the server). A `jump` and a `key_file` count the same when they come from a
folder's defaults. **A connection uses its powers only after the user approved them on their own
computer, whatever source it is in**, My connections too: a file there may come from an import or
from another program, and a route crosses sources. What the user typed is not asked about again:
saving it in Asya Connect's own editor approves it, unless the connection had powers the user had
not approved before, or takes one from a folder. What a folder gives was not typed: a new connection
in a folder with a default jump host is asked about when it is first opened. Both are judged by the
files as they are at the moment of saving, so a folder that somebody changes while the editor is
open is not approved with it. Anything that arrives in another way (an import, a shared source, a
file written by hand, a copy, a move to another source) has no approval, and is asked about. So
nothing in the format, and nothing else, has to remember that a command was not typed by the user.

To open a connection, its own powers and those of every jump host on its way must be approved, each
under its own id. The approval is local state, kept by (source, connection id, digest of exactly
those settings and of whom they go to), never written to a source. Powers are given to a server, so
the digest covers the connection's protocol, host, effective port (the protocol's default when
`port` is absent) and user (its folder's when it has none of its own) too, whenever there is at
least one power. For `jump` it covers the whole route as it is found now (see Jump hosts): of each
hop the source and the id, its host, port and user, and its host-key keys; what else a hop may do
here is approved for the hop itself. When any power changes, the same powers point at another server
or user, or a jump host is now another connection or elsewhere, Asya Connect asks again.

**It also asks when an approved power is gone**, the last one too. A connection that loses its jump
host or its proxy command goes directly to its server, and one that loses its list of revoked keys
trusts more than it did; deleting a line, or a folder's `folder.toml`, is enough for that.

The digest covers what the values come to, not where they come from: a folder's new jump host asks
again for every connection that takes it, and for no other. Until a connection's powers are approved
its tunnels start only by hand, and nothing else of the list is used. The digest is BLAKE2b-256 over
a canonical encoding, specified in `crates/model/src/powers.rs`: it does not change with key order,
comments, tunnel order, ids or descriptions, or the case of a host name or an alias, and changes
with any change to a power or to whom they go. A host name's final dot counts (`db` and `db.` are
different names under search domains).

**A credential is sent only where the user allowed it.** A file names a credential and the server it
goes to, and its writer may be somebody else. So before a connection is opened, each credential on
its way (the connection's, every jump host's, the Remote Desktop Gateway's), named by the connection
or by a folder, must have been allowed for that service, host and port. One the user chose in the
editor for the connection is allowed by saving it; one a folder gives is not. This too is local
state.

When a `proxy_command` is run, an expanded value can never become shell syntax (CVE-2023-51385): the
command is split into words and run **without a shell**, each token expanded inside its own word. The
tokens are OpenSSH's for this option: `%h` and `%n` the connection's `host` (never its `name`, which is in no
approval), `%p` the port, `%r` the user, `%k` the `host_key_alias` or else the host, `%%` a percent sign; any other
is refused. A value that begins with `-` is refused, as a program could take it for an option. So a command that needs a shell (`|`, `>`,
`$(…)`) has to be put into a script. On Windows the program must be an `.exe` or `.com`, never a batch file (docs/SSH.md 6.2).

A key file named here is read only as a regular file of bounded size, opened non-blocking, so a
FIFO or a device put at its path cannot stall Asya Connect. The same holds for the host-key files
and for `vnc.ca_file`.

**A shared source** is every source but My connections, the one Asya Connect made itself: any folder
the user added may be somebody else's to write. Nothing in this section depends on it. It decides
only what the window says ("everyone who uses this source sees this"), and the list of sources on
each computer knows which one is My connections, wherever its folder lies.

## Unknown keys

A key this version does not know is **kept**: it is listed (at most 64 per file) for the editor's
Advanced page, and when Asya Connect rewrites the file it leaves the key, its value and its comments
where they were. So a file written by a newer Asya Connect keeps the newer fields when an older Asya
Connect saves it.

An unknown key is listed as a key path, such as `ssh.tunnels[2].priority`: each key cut to 128
characters, every character a one-line text field refuses (see Text) replaced by U+FFFD, and in
double quotes, as TOML writes it, unless it is made only of ASCII letters, digits, `_` and `-`
(`ssh."a.b"` is one key named `a.b`; `ssh.a.b` would be two).

A rewrite changes only the keys it knows: an unchanged value stays byte for byte as written
(including its formatting and the comment after it), a changed value keeps the comment after it
(a changed list is written on one line, without the comments inside it),
and a key that no longer applies (a `credential` after `sign_in` changed) is removed. Saving a
connection that did not change writes nothing at all.

An unknown key whose name means a secret (`password`, `passwd`, `passphrase`, `secret`, `token`,
`privatekey`, `apikey`, case aside: as the whole key once everything but letters and digits is
taken out, as one of its words split at other characters and at a lower-case letter followed by
an upper-case one, or, for the words longer than six letters, anywhere in it) is reported as a
warning. Asya Connect never writes such a key and never uses it. It is still **kept when Asya
Connect rewrites the file**, like every unknown key (Asya Connect does not delete what someone else
wrote); the warning asks whoever keeps the source to remove it, since everyone who can read the
source can read it. Its value is never shown.

## Limits

| What | Limit | Beyond it |
| --- | --- | --- |
| A file | 64 KiB | not read (checked before reading, and again while reading) |
| Folder nesting | 32 levels below the source's folder | the deeper folder is not read |
| Items (connections and folders) | 100,000 per source | the rest of the source is not read |
| Entries looked at (of any kind) | 1,000,000 per source | the rest of the source is not read |
| String values | as each key says above | the file is not read |
| Tunnels | 32 per connection | the file is not read |
| `keep_alive`, `keep_alive_count` | 0 to 3,600, 1 to 100 | the file is not read |
| Host-key files | 32 per list, 2,048 characters in all three together | the file is not read |
| TOML nesting | the parser's limit (`toml_edit`, bounded by default) | the file is not read |
| A path inside the source | 4,096 bytes | what the folder holds is not read |
| Problems reported | 1,000 per refresh | counted, not listed |

What is kept because it cannot be read now counts towards the items and the entries. What goes beyond
them is not kept, and the source then says that not everything was read.

The largest connection these limits allow fits in 64 KiB (a test proves it); only unknown keys
kept from a newer Asya Connect can make a rewrite too large, and then the save fails with a message
instead of writing.

## Reading

- The source's own folder may be reached through symbolic links (the user chose the path).
  **Inside it, no symbolic link is followed**: every name is opened relative to its folder,
  one at a time, without following a link or a junction, so a link (or a name swapped for one while Asya Connect looks) cannot
  lead outside the source. A link is reported and ignored.
- Files are opened non-blocking and checked to be regular files after opening, so a FIFO put in
  place of a file cannot stall Asya Connect.
- Folders are read depth first, and only the folders on the way down are open at once (one per
  level), however many folders a folder holds.
- **A file that cannot be used** (not UTF-8, not TOML, a missing or wrong key, a value the model
  refuses, two tunnels on one port, a newer `format`) is not loaded and is reported with the key
  it is about; the rest of the source loads. Its error is remembered and the file is not parsed
  again until it changes.
- **Two files with one id** (a copied file): the file at the path that held the id at the
  previous refresh keeps it, and the other is reported and not loaded (a move made by Asya Connect
  carries the id's path along). Files that appear together with one id,
  none of which held it (two copies, or a copy found at the first read), are all reported and
  none is loaded until one of them gets a new id: a newcomer never takes an id, nor the local
  state kept for it. A new item is not given an id that a file left out this way holds. A folder whose `folder.toml` repeats an id keeps its place in the tree
  without its properties, by the same rule.
- **A `folder.toml` that could not be used** is a problem of its folder, not of what is in it: the
  folder and its connections load, and what it says for them is not known (see Folder defaults).
- **The source's folder itself** is remembered by its device and inode. If another folder is at
  its path at a refresh (a share was unmounted and its empty mount point is read, or the folder
  was replaced), the refresh says so before what that did to the items, and no write goes to the
  new folder until a refresh has read it.
- A refresh reads a file again only if its device, inode, size, modification time or change time
  changed, or its modification time is within 2 seconds of the last read (file systems with coarse
  clocks can change a file twice in one tick). A refresh of a large source on a share therefore
  costs about one `stat` per entry.

## Writes

- **Atomic**: the new content goes to `.asya-connect-tmp.<uuid>.<name>` in the same folder, is
  synced (`fsync`), renamed over the file, and the folder is synced. A crash leaves the old file or
  the new one, never a mix; an interrupted write leaves only a hidden temporary file. A replaced
  file keeps its permission bits; its owner becomes the user who saved it.
- **Never over someone else's change**: an edit carries the *revision* it started from (the
  BLAKE2b-256 hash of the file's bytes). Before writing, Asya Connect reads the file again; if its
  hash differs, or the file is gone, nothing is written and both versions are handed to the conflict
  screen (DESIGN `conflict.png`), which saves over their version once the user chose. A
  cryptographic hash, so a writer cannot craft a change that keeps the hash. Between that check
  and the rename there is a window of microseconds, longer on a slow share, in which another
  computer's save could still be replaced. There are no lock files: two computers may have one source
  open, and locks would not close that window on NFS and SMB, where they are unreliable.
- **A change whose answer never came** may or may not have been made: the source is read again and the
  user is told so. On a share without an exclusive rename a file can be left under two names then;
  that is said too, and its second name is reported as a copy.
- **On Windows** no call puts a folder's names on the disk, so there a save says that this was not
  offered instead of that it was done. A file another program holds open is not changed, and the error
  says that it is in use.
- **New files** never replace one: they are renamed into place with `RENAME_NOREPLACE`, or on
  file systems without it (NFS) linked into place (`link` fails if the name exists) and the
  temporary name removed; if the old name cannot be removed, the link is taken back, so a file is
  never left under two names. On file systems that refuse hard links too (some SMB servers), a new
  file's rename is a check and a rename, which a writer on another computer could race, as for
  folders below.
- **Written, not yet on disk**: once the rename happened the save is reported as done; if the
  folder could not be synced afterwards, the save says so (a crash of the computer in the next
  seconds could undo it), but it is never reported as failed, so the next save does not see its
  own write as someone else's.
- **New folders** are built under a hidden name (with their `folder.toml`) and renamed into place,
  so others never see one half made. Where `RENAME_NOREPLACE` is missing, a folder's rename is a
  check and a rename, which a writer on another computer could race.
- **Renaming** a connection writes the new content first and then renames its file, so a crash in
  between leaves the new content under the old file name, never two files with one id. The file
  name is a convenience: if the rename fails, the save has still happened under the old file name.
  Renaming a folder works the same way (its `folder.toml` first, then the directory).
- **Moving** an item within a source is a rename (keeping its file name if it is free in the
  target folder). Copying to another source is a new item with a new id.
- **Moving under a new name**, when the target folder has the old one, is one step for the user:
  everything that could refuse it is checked first, then the new name is written, then the item is
  moved. A crash in between leaves it where it was under its new name; if the move fails, the file
  is put back as it was, unless somebody deleted, moved or changed it in between: then nothing more
  is written and the conflict is told. It is never there twice.
- **A name the folder has already** is refused before anything is written (see Names). The check
  is against what was last read, so it cannot see a name another computer takes in the same
  moment; both items then stay, marked.

## Deleting

Deleting does not ask; the window offers Undo for 8 seconds (DESIGN principle 8, `deleted.png`).
During those seconds the item is kept **in its own folder under a hidden name**,
`.asya-connect-deleted.<uuid v7>.<name>` (a folder with everything in it):

- it is gone for everyone at once (hidden names are never read), and nothing was copied: a rename
  in the same folder is atomic and cannot fail for lack of space or cross a file system;
- **Undo** renames it back (to a free file name like it if the old one was taken meanwhile; the
  item's own name stays, see Names). If a
  folder above it was renamed or moved meanwhile, it is found by its hidden name, which is
  unique (it carries a UUID), in whichever folder of the source holds it, and comes back there.
  Undo of several deletes brings the newest back first, so a folder deleted after an item in it
  is back before the item; an item's Undo alone brings back such a folder first. If Undo cannot
  be done now (the source went offline or read-only), the window says so and keeps Undo offered
  (decided 2026-12-22: an Undo asked for is never turned into a final delete);
- **an Undo asked for is written down on this computer before it is tried**, in the file
  `undo-later` in Asya Connect's data folder (next to the default source, never in a source): one
  line per Undo, the source's folder, the item's folder and its hidden name, each in hexadecimal;
  the file is only this user's (mode 0600) and is replaced whole, atomically, at every change. The
  line goes once the Undo is done or the item is nowhere in the source. So a crash, a kill or a
  power loss after Undo was pressed loses nothing: Asya Connect brings the item back the next time
  it reads that source and may write it. While a line for a source is left, or while the file
  cannot be read, Asya Connect sweeps nothing in that source (an item named there could be one the
  sweep removes); a line it cannot read is kept as it is, and a file it cannot read is never
  rewritten;
- when Asya Connect closes with an Undo still not done and the source can be written, the item is
  renamed to `.asya-connect-restore.<uuid v7>.<name>`, which no sweep removes, and is brought back
  at the next start;
- if the server stops answering during the delete, the folder is read again. If the item is there under
  its hidden name, it is deleted and Undo is offered. Otherwise it is not known: the item is held as a
  deleted one, and Undo brings it back if it was deleted. Undo also looks for the
  `.asya-connect-restore` name of an item, and the other way round;
- when Undo is no longer offered, Asya Connect removes it for good (never following a link inside
  it);
- if Asya Connect stopped before that (a crash), the leftover is removed later: Asya Connect removes
  its hidden leftovers older than a week (below), taking the age from the UUID v7 in the name (a
  rename keeps a file's dates, and dates can be set by anyone). Hidden files that are not Asya
  Connect's are never touched.

A folder that holds items this window deleted a moment ago and still offers to undo can be
deleted: those hidden items are its own, not entries the user did not see, and go with the
folder (an item whose Undo was asked for and is still waiting is not: it must stay where its Undo
finds it).

A connection is deleted only over the revision the user saw; if it changed meanwhile, the delete
is a conflict like a save. A folder is deleted only if what it holds is what was read: before it
is renamed away it is read again, and if a connection or folder was added, changed or removed in
it, or a file that could not be read changed, nothing is deleted and the conflict says so. If it
holds **entries the tree does not show** (a README, a file whose name is not allowed, a symbolic
link, a folder nested too deep, a hidden entry such as a colleague's Undo, a file that could not
be read, a copy left out for its id), nothing is deleted either: the conflict lists them (the
first 100 by path, the rest counted) and the user is asked. Deleting again with that answer
deletes them too, only if the folder still holds exactly those entries. Removing a folder for good
stops after a million entries in the whole tree, so a tree someone keeps filling cannot keep it
going.

Leftovers are removed when they are more than **a week** old. The age comes from the clock of
the computer that made the leftover, and computers sharing a source do not agree on the time to
the minute; a week is far more than any Undo and any difference between clocks, so a colleague's
item in its 8 seconds of Undo is never removed. A leftover that cannot be removed is counted and
left for the next time, and does not stop the others; a sweep removes at most 1,000 from one folder, and
the next one goes on; folders are read entry by entry, without
holding their listing.

**A shared source has one gap**, written down here because it cannot be closed without a server:
the `undo-later` file protects an Undo only from this user's own sweeps. Another user's Asya
Connect, sharing the source, does not know of it and sweeps a `.asya-connect-deleted` item once it
is old enough; and an Undo asked for while the source is offline cannot be renamed to its
`.asya-connect-restore` name until the source is back. So an item whose Undo was asked for on a
computer that then stays away from the shared source for longer than the leftover age can be removed
by a colleague's Asya Connect. That is why the age is a week, not a day (decided 2026-12-22): it
covers a weekend or a holiday away from the share, and a longer age costs only that a crash's
leftovers stay hidden longer (they take some space, and deleting the folder that holds one asks
first).

## Watching for changes by others

- On a **local** disk the system says when something changed: inotify with one watch for each folder on
  Linux, `ReadDirectoryChangesW` for the whole tree on Windows, File System Events for the whole tree on
  macOS. A refresh follows after 200 ms of quiet, at most 1 s after the first change; events about
  hidden names alone are ignored. On Linux new folders are watched after the refresh that finds them,
  and one more refresh catches what was written into them before.
- On **every other** disk (NFS, SMB, FUSE such as sshfs, rclone and gvfs, other network and cluster file
  systems, or one of an unknown kind) the system does not see other computers' changes, or we cannot
  tell, so the source is refreshed **every 10 seconds** and when the window gains focus.
- On Linux each folder is watched through a descriptor opened the way a refresh opens it (one name at a
  time, no symbolic link followed) and handed to inotify as `/proc/self/fd/<n>`, so a folder swapped
  for a link is never watched where the link points.
- If the system cannot watch (on Linux: no instances or watches left, no `/proc`), the source is polled
  instead. If it lost events, the whole source is refreshed.
- The source's own folder is compared with the one that was there when watching began, at every refresh
  and every 10 seconds. If another one is at its path (it, a folder above it or a link was changed),
  watching begins anew.
- A Linux file system we do not know by its number counts as of an unknown kind, and is polled.

## Offline and read-only sources

- A source whose folder is missing, is not a folder, cannot be read, or whose file system fails
  (an unmounted or unreachable share: `EIO`, `ESTALE`, `ENOTCONN`, timeouts) is **offline**: it
  keeps the connections of its last read, marked offline and read-only, and can still be opened;
  edits wait until it is back. It is read again at the next refresh.
- A source Asya Connect may not write (folder permissions, or a read-only mount) is **read-only**:
  read normally, never written.
- A hard-mounted NFS share whose server is down makes every file call wait until the server is
  back. So every call into a source is made on a blocking thread, never on the window's or the
  async runtime's threads, and no second call is started on a source whose last one has not
  returned (a requirement `crates/sources` states for its caller, the core).

A file or folder that is there but **cannot be read now** (another program holds it, or its rights
forbid it) keeps what was read before, with its id, and is marked; no copy takes its place. It is read
again at the next refresh, which comes after 10 seconds, as no system says when a file is let go of.
All waiting for such files takes at most about a second per refresh. Nothing is kept when the source's
folder was replaced.

What is kept this way is one of two things:

- **Only unreadable**: nothing says that it changed. Connections that use it are made, and the mark is
  shown.
- **Changed since**: it is known to be another version than the one read. The file is another one, or has
  another length or modification time; a `folder.toml` is there where there was none; or the names in a
  folder that cannot be listed changed. Whoever may read a shared source can hold a file, and would
  otherwise keep everybody on the host, the jump host or the list of revoked keys that was just replaced.
  So a connection that uses it **is refused** until it can be read, and the message says what is held and
  for how long.

A connection uses its own file (its gateway is in it), the settings and the names of every folder above
it, and the same of each of its jump hosts, in whatever source they are. A change of rights alone is not
a change. Where the version cannot be looked at, and for changes inside files below a folder that cannot
be opened, nothing is known, and it counts as only unreadable. FAT does not keep when the names in a
folder changed.

## Compatibility

- `format` changes only when an older Asya Connect could misread a file. New keys do not change it:
  they are unknown keys to an older Asya Connect, which keeps them. A new key that an older one could
  not pass over safely (one that says how a server is reached, or that makes a check stricter)
  raises `format`. The keys of this document are all part of format 1, as no version was released
  without them.
- A file with a higher `format` is shown as a problem ("written by a newer Asya Connect") and never
  rewritten.
