# Importing connections from CSV

Asya Connect reads a list of connections from a CSV file: a spreadsheet saved as CSV, or the output
of a script or of a tool Asya Connect has no reader for. This is the format `crates/import`
(`csv.rs`) reads; ARCHITECTURE section 3.3 has the decisions behind imports.

## The file

- **Text**: UTF-8, with or without a byte order mark, or UTF-16 with its byte order mark (what
  spreadsheets write for "Unicode text"). Bytes that are not valid text refuse the file.
- **Records**: RFC 4180. Lines end in CRLF or LF. A field in double quotes may hold the
  separator, line breaks and quotes written twice (`""`); a quote must then end the field.
- **Separator**: a comma; a semicolon when the first line has no comma (spreadsheets in many
  languages write that); a tab when it has neither.
- **The first line names the columns**, in any order. Names are read without regard to case,
  and a space or `-` counts as `_` (`Key File`, `key-file` and `key_file` are one column). A
  column named twice refuses the file. Blank lines are passed over.
- **Bounds**: 16 MiB, 100,000 rows, 256 columns, 64 KiB per field, 10,000 different passwords of at
  most 16 KiB each. A password past the last two is reported, and its row is imported without it.
- **Spaces** at the ends of a field do not count, except in `password`, which is taken exactly as it
  is written.

## Columns

Only `host` is required. Every other column may be left out, and every field may be empty.

| Column | What it holds | When it is empty |
| --- | --- | --- |
| `host` | The server's name or address: `server.example.com`, `192.0.2.10`, `2001:db8::10` or `[2001:db8::10]` | the row is skipped |
| `name` | The connection's name in the tree | the host |
| `protocol` | `ssh`, `rdp` or `vnc`, in any case | `ssh` |
| `port` | 1 to 65535 | the protocol's own (22, 3389, 5900) |
| `user` | The user name to sign in as | asked when connecting |
| `folder` | Where the connection goes, a path whose parts are separated by `/`: `Production/Web` | the top of the place the import goes into |
| `domain` | The Windows domain (RDP only; on other rows it is left out with a note) | none |
| `key_file` | SSH only (on other rows it is left out with a note): the path of a private key, in the home folder (`~/.ssh/id_ed25519`) or a full one of Linux, macOS or Windows (`/home/alice/.ssh/id_ed25519`, `C:\Users\alice\.ssh\id_ed25519`) | the sign-in is asked |
| `credential` | The name of a credential in the user's vault, which the connection signs in with once the user has allowed it (see below) | none |
| `notes` | Free text; it may span lines | none |
| `jump`, or `jump_host` | The `name` of another row, an SSH connection to go through (any protocol may go through one) | a direct connection |
| `password` | A password in clear text (see below) | none |

Any other column is passed over, and the import lists its name. One that says how the server is
reached is not passed over in silence: where a column that is not in the table has `proxy`,
`gateway`, `jump`, `tunnel`, `vpn` or `bastion` in its name (`proxyjump`, `proxy_command`, `RD Gateway`), a
row with a value in it is **skipped**, as the connection would otherwise go directly to a server
that is not meant to be reached so. Empty, `0`, `false`, `no`, `none`, `off`, `never` and `direct` are
no such value, and a column whose name ends in `port`, `user`, `username`, `domain` or `password` says
nothing of its own.

## What the import does with it

- **Names** are used once per folder, compared as DESIGN "Names" says (Unicode's canonical
  caseless match): a name already taken gets " (2)", " (3)"… Control and direction characters
  in a name are replaced and the import says so.
- **A row that cannot be a connection** is skipped with its reason: no host, a host or port
  that is not valid, a protocol other than the three, a `jump` that names no row, names more
  than one, is not SSH, or makes a loop or a chain longer than eight hops. The rows that go
  through a skipped row are skipped too; a jump host is never dropped silently. When two rows
  have the name a `jump` gives and one of them is skipped, the other is not taken for it: which
  one was meant cannot be told.
- **A field that is not valid** (a user name with shell characters, a key path that is not
  a full one or in the home folder, or is on another computer, such as `\\server\share\id`) is left out with a note, and the connection is imported
  without it.
- **`credential`** names an entry of the vault that the file's writer did not make: the import
  lists the name, and Asya Connect asks before it is used for the row's server. A key file is asked
  about in the same way (ARCHITECTURE section 10.3).
- **One way to sign in**: a row with a `credential` uses that, whatever else it holds; one with a
  `key_file` and no `credential` uses the key. A `key_file` beside a `credential`, and a `password`
  beside either, is not used, and the import says so.
- **`password`**: a file with passwords in clear text is read, and the import warns that it
  holds them. Each password is offered for the user's vault under a credential name (one per
  user and password, however many rows use it); the connection then refers to that name. A
  password is never written into a connection file. Delete the CSV file once the import is
  done.

## Example

```csv
name,protocol,host,port,user,folder,key_file,jump,notes
bastion,ssh,bastion.example.com,,alice,Production,~/.ssh/id_ed25519,,The way in
web-01,ssh,192.0.2.21,,alice,Production/Web,,bastion,
"Desk, upstairs",rdp,desk.example.com,3390,alice,Office,,,"Two lines:
second"
screen,vnc,[2001:db8::30],5901,,Office,,,
```
