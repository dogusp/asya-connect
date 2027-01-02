# Settings format, version 1

`settings.toml` holds what a user prefers. It is a plain TOML file that a person may edit by hand;
the Settings window writes the same file. This is the specification `crates/settings` implements.

| | The file |
| --- | --- |
| Linux | `$XDG_CONFIG_HOME/asya-connect/settings.toml` (`~/.config/asya-connect`) |
| Windows | `%LOCALAPPDATA%\Asya Connect\settings.toml` |
| macOS | `~/Library/Application Support/Asya Connect/settings.toml` |

**A preference, never a permission.** Nothing in this file makes Asya Connect check or ask less, so
it can be copied from another computer or kept with other dotfiles. What the user allowed (a
connection's powers, a credential for a server, sessions with weaker isolation, a question that is no
longer asked) is kept in the local state of each computer and has no key here.

**No secret.** Passwords, private keys, passphrases and tokens have no key in this format. A
credential is a place to look.

## Example

```toml
format = 1

[sessions]
connect_timeout = 30          # seconds
picture = "best"

[terminal]
font_size = 15
dark_colors = "Solarized Dark"

[security]
lock_after = 30               # minutes, or "never"

[hashicorp_vault]
address = "https://vault.example.org:8200"
sign_in = "oidc"
kv_mount = "kv"

[connections]
new_in = "0193b2c4-0000-7000-8000-000000000002"

[[source]]
id = "0193b2c4-0000-7000-8000-000000000001"
name = "My connections"
folder = "/home/user/.local/share/asya-connect/connections"

[[source]]
id = "0193b2c4-0000-7000-8000-000000000002"
name = "Team"
folder = "/mnt/team/connections"

[credentials."prod-admin"]
from = "hashicorp-vault"
path = "ops/prod-admin"
kind = "password"
field = "password"
user_field = "username"

[credentials."guest"]
from = "ask"
```

## Rules

- UTF-8, at most 1 MiB. `format` is `1`; a file without it is read as format 1. It gets another
  number only when a key that is there gets another meaning.
- **Every key may be left out**; the default then holds. Asya Connect writes no key for a value that
  is its default.
- **A value that cannot be used** (another type, out of its bounds, a word that is not known) is
  named in the Settings window with its line. Its default holds, and the file keeps it until the
  setting is changed. Two values are stricter than that, because the default would be less careful: a
  `server_certificate` that cannot be read trusts nobody, and a credential that cannot be read leads
  nowhere.
- **Unknown keys and tables are kept.** They are what a newer version wrote, or a mistake in
  spelling: nothing is said about them.
- **Comments, the order of keys and the way tables are written stay** when a value is changed. A
  comment on the line above a key goes with the key when the value is set back to its default.
- **A file that cannot be used at all** (not TOML, not UTF-8, too large, of a newer format, a link or
  a folder in its place) is left as it is. Asya Connect goes on with what it read before, or with the
  defaults, and changes nothing until the file is mended or the user says to start afresh. Then it is
  renamed to `settings.toml.damaged-<seconds since 1970>` and never deleted.
- The folder may be a link, the file may not: a change replaces the file, and would replace the link.
  Link the folder to keep the settings elsewhere.

## Writing

A change is made under an exclusive lock on `settings.lock` beside the file: the file is read,
changed, written beside it, flushed and renamed in its place. A program that writes this file should
take the same lock (`flock` on Linux and macOS, `LockFileEx` on Windows). An editor does not: Asya
Connect looks once more just before it replaces the file and begins anew when it is another one. It
notices a change by others within a few seconds.

## Keys

### `[sessions]`

| Key | Value | Default |
| --- | --- | --- |
| `connect_timeout` | seconds, 5 to 120 | `15` |
| `reconnect` | make a lost connection again, five tries | `true` |
| `share_jump_hosts` | tabs with the same way share the connections to its jump hosts | `true` |
| `ask_before_closing` | ask before a window with open sessions closes | `true` |
| `picture` | remote screens: `"automatic"`, `"best"`, `"least-data"` | `"automatic"` |
| `send_system_shortcuts` | Alt+Tab and others go to the remote screen | `true` |
| `full_screen_bar` | show the bar for two seconds in full screen | `true` |

### `[files]`

| Key | Value | Default |
| --- | --- | --- |
| `downloads` | `"downloads"` (the user's folder), `"ask"`, or a full path | `"downloads"` |
| `show_hidden` | show names that start with a dot | `false` |
| `name_clash` | a name is taken: `"ask"`, `"keep-both"`, `"skip"` | `"ask"` |

### `[terminal]`

| Key | Value | Default |
| --- | --- | --- |
| `font_size` | logical pixels, 6 to 72 | `13` |
| `light_colors`, `dark_colors` | name of a colour scheme, 1 to 64 characters | `"Graphite light"`, `"Graphite dark"` |
| `cursor` | `"block"`, `"bar"`, `"underline"` | `"block"` |
| `cursor_blink` | | `false` |
| `scrollback` | lines, 0 to 100000 | `10000` |
| `bell` | `"mark-tab"`, `"sound"`, `"off"` | `"mark-tab"` |
| `copy_on_select` | | `false` |

### `[appearance]`

| Key | Value | Default |
| --- | --- | --- |
| `theme` | `"system"`, `"light"`, `"dark"` | `"system"` |
| `contrast` | `"system"`, `"more"` | `"system"` |
| `size` | `"system"`, `"110%"`, `"125%"`, `"150%"`, `"175%"`, `"200%"` | `"system"` |
| `movement` | `"system"`, `"less"`, `"full"` | `"system"` |
| `show_protocol` | the protocol before each name in the list | `true` |

### `[keyboard]`

| Key | Value | Default |
| --- | --- | --- |
| `release_key` | lets go of the keyboard. Linux, Windows: `"right-ctrl"`, `"ctrl-alt"`, `"scroll-lock"`, `"pause"`. macOS: `"right-command"`, `"control-option"` | the first |
| `command_as_ctrl` | macOS: ⌘C, V, X, A and Z act as Ctrl in a remote screen | `true` |
| `option_is_alt` | macOS: ⌥ is Alt in a terminal | `false` |

### `[security]`

| Key | Value | Default |
| --- | --- | --- |
| `lock_after` | minutes without use, 1 to 1440, or `"never"` | `15` |
| `lock_with_screen` | lock the vault with the screen and before sleep | `true` |

### `[hashicorp_vault]`

The server of HashiCorp Vault or OpenBao. Without `address` there is none.

| Key | Value | Default |
| --- | --- | --- |
| `address` | `https://…`; `http://` to this computer only | |
| `namespace` | | |
| `server_certificate` | `"system"`, or the full path of the authority's file | `"system"` |
| `sign_in` | `"oidc"`, `"ldap"`, `"userpass"`, `"token"` | `"oidc"` |
| `sign_in_mount` | where that is mounted | its usual place |
| `oidc_role` | | the server's own |
| `user` | for `"ldap"` and `"userpass"` | |
| `kv_mount` | | `kv` |
| `ssh_mount` | | `ssh-client-signer` |
| `ssh_role` | offered to a new connection | |
| `certificate_minutes` | how long a certificate is asked to live, 1 to 1440 | `10` |

### `[connections]`

| Key | Value | Default |
| --- | --- | --- |
| `new_in` | `id` of the source that gets new connections | the first source |

### `[[source]]`

One for each folder of connections, in the order of the list. All three keys are needed.

| Key | Value |
| --- | --- |
| `id` | a UUID, once in the file. What is allowed on this computer is kept by it, so it stays when the folder is moved or renamed |
| `name` | as the list shows it, 1 to 128 characters |
| `folder` | its full path |

### `[credentials."name"]`

Where the name of a credential leads. A name without a table here is the entry of that name in the
user's own vault. A table here goes before such an entry.

| Key | Value |
| --- | --- |
| `from` | `"hashicorp-vault"`, or `"ask"` to be asked at every connection |
| `mount` | the KV version 2 mount; `kv_mount` if left out |
| `path` | the secret in it, `ops/prod-admin` |
| `kind` | `"password"`, `"ssh-key"`, `"key-passphrase"`, `"token"` |
| `field` | the field with the password, private key, passphrase or token |
| `user_field` | the field with the user name |
| `user` | the user name, when no field has it |
| `passphrase_field` | for a key: the field with its passphrase |
| `key_file` | for a passphrase: the key file it opens |

`path`, `kind` and `field` are needed for `"hashicorp-vault"`.
