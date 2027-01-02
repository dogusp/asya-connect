# Asya Connect design

How Asya Connect looks and behaves, and why. The owner approved the look on 2026-12-16 after two
rounds of drawings; the 36 screens below are that approval. **Interface code follows these
screens.** A screen that is not drawn here is drawn first (in the same style, light and dark) and
approved by the owner before its code is written; a change to an approved screen is drawn and
approved the same way. Decisions that the screens leave open are taken by the rules in this document
and written here with their reason.

## Principles

These are the decisions behind every screen, each with its reason.

1. **Keys belong to the remote side.** While a terminal or a remote screen has the focus, every
   key goes to it, so Ctrl+K, Ctrl+W or Ctrl+R still work in bash, vim and Windows. Asya Connect's
   own shortcuts use Ctrl+Shift, as terminal programs do. In RDP and VNC the keyboard is grabbed
   (system shortcuts such as Alt+Tab and Meta go to the remote computer) and **Right Ctrl** lets go
   of it, like VirtualBox's host key.
2. **Status is never shown by colour alone.** Filled circle: connected. Ring: connecting.
   Triangle: lost or failed. Each mark has an accessible name ("Connected", "Connecting",
   "Connection lost", "Failed"), and the session header and banners say the state in words.
   Reason: about one man in twelve cannot tell the status colours apart, and screen readers need
   words.
3. **Selection reads without colour**: an accent background plus a 3 px accent bar on the leading
   edge. A context menu's target row gets an accent outline while the menu is open.
4. **Our own title bar.** The tab strip is the title bar, as in browsers: drag it to move,
   double-click to maximise, edges resize, our window buttons on the right. Asya Connect asks
   Wayland for client-side decorations (and draws them on X11 too), so the window is the same under
   KDE, GNOME and every other desktop. Reason: one product on every desktop, and 44 px of vertical
   space saved.
5. **Errors say what happened and what to do**, in one or two sentences, in sentence case. No
   "Error:" prefix, no codes without words. The technical details sit behind **Show log**.
   Connecting shows its steps (name found, jump host reached, host key checked, certificate got,
   shell opened) so the failing step is visible.
6. **Host keys are checked, never accepted silently.** A new key is shown with its SHA-256
   fingerprint and where to compare it; "Trust once" is offered beside "Trust and connect". A
   changed key stops the connection before anything is sent; replacing it means typing the
   host's name. Asya Connect keeps its own known-hosts file; `~/.ssh/known_hosts` is read, never
   changed.
7. **Text from a server or a shared source stays plain**: names, banners, file names, window
   titles and connection fields are shown as plain text, cut with an ellipsis, never as links or
   markup. Reason: they may be written by an attacker (see the `untrusted-remote` skill).
8. **Messages.** Inside the window: a short message at the bottom with Undo, for 8 seconds (a
   delete is undone, never confirmed with a dialog). On the desktop, through the notification
   portal, only while Asya Connect is not in front: a session lost, a transfer finished, a Vault
   sign-in about to expire. Desktop notifications never quote server output.
9. **Remote screens keep their aspect ratio** on a dark surround, never stretched. In full screen
   a bar slides down from the top edge, hides after two seconds and can be pinned.
10. **Shared sources hold no secrets**, and the screens say so where it matters (the editor's
    folder field, the credential name set-up, the import summary).
11. **Accessible and keyboard-operable everywhere**: every control is reachable with Tab and the
    arrow keys, has an accessible name and role, and shows a visible focus ring; nothing is
    smaller than 11 px; contrast follows WCAG 2.2 AA (4.5:1 for text, 3:1 for marks and borders
    that carry meaning).

## Tokens

### Colour

my-mail's graphite palette. Names are the token names the interface uses.

**Which theme** (2026-12-22): the desktop's light/dark preference from the Settings portal
(`color-scheme`), followed live; Settings → Appearance can fix it to light or dark. When the
desktop states no preference, or there is no portal, Asya Connect is **dark**: every screen was
drawn and approved in dark first, and a connection manager is mostly terminals and remote screens on
the dark surround. The portal's high-contrast preference is read but has no tokens yet.

| Token | Dark | Light | Use |
| --- | --- | --- | --- |
| `win` | `#14171c` | `#e1e4ea` | window background, title bar |
| `pane` | `#1a1e24` | `#e9ecf0` | panes, active tab |
| `raised` | `#232830` | `#e9ecf0` | dialogs, menus, cards (light: same as the pane) |
| `term` | `#0d0f12` | `#f8f9fb` | terminal background, remote-screen surround (dark) |
| `tfg` | `#d7dce4` | `#232831` | terminal default foreground |
| `border` | `#2c323b` | `#c5ccd6` | separators, control borders |
| `bstrong` | `#4a5361` | `#a3adba` | window border, dialog border, strong separators |
| `text` | `#e6e9ef` | `#232831` | primary text |
| `soft` | `#c9cfd8` | `#3a414c` | secondary text, inactive tabs |
| `muted` | `#9aa3b2` | `#565d6a` | hints, notes, icons |
| `faint` | `#6b7381` | `#7d8592` | disabled text |
| `accent` | `#62a9ef` | `#005db9` | primary buttons, focus, selection bar, links of our own |
| `on` | `#0d0f12` | `#ffffff` | text on `accent` |
| `sel` | `#203f5f` | `#bfd2e6` | selected row background |
| `seli` | `#262e3a` | `#d6dce4` | protocol badges, inactive selection |
| `pos` | `#36c888` | `#146c43` | connected mark, success |
| `warn` | `#feca6e` | `#84550b` | lost mark, offline source, warnings |
| `neg` | `#f15e5f` | `#a11620` | failed mark, destructive actions |
| `hl` | `#5c4a14` | `#f3dfa6` | search match background in the terminal |
| `tint` | `rgba(20,23,28,.45)` | `rgba(225,228,234,.45)` | dialog scrim, first layer (washes the window) |
| `scrim` | `rgba(0,0,0,.40)` | `rgba(35,40,49,.20)` | dialog scrim, second layer (darkens it) |

Dialogs dim the window with both layers, `tint` under `scrim`, and carry the shadow
`0 18px 48px rgba(0,0,0,.35)`. The terminal's 16 ANSI colours are a separate, user-selectable
scheme, in "The terminal's colour schemes" below.

### Colour with more contrast

For people whose system asks for more contrast (`window-contrast.png`). What is not named here stays as it is. Text is
7:1 or more on every surface; on a selected row, where only `text` and `soft` are used, 4.5:1 or more; edges are 3:1 or more. The focus ring and
the edges of inputs are thicker ("Size and shape").

| Token | Dark | Light |
| --- | --- | --- |
| `win` | `#000000` | `#ffffff` |
| `pane` | `#000000` | `#ffffff` |
| `raised` | `#000000` | `#ffffff` |
| `term` | `#000000` | `#ffffff` |
| `tfg` | `#ffffff` | `#000000` |
| `border` | `#9aa3b2` | `#565d6a` |
| `bstrong` | `#9aa3b2` | `#565d6a` |
| `text` | `#ffffff` | `#000000` |
| `soft` | `#ffffff` | `#232831` |
| `muted` | `#c9cfd8` | `#3a414c` |
| `faint` | `#9aa3b2` | `#565d6a` |
| `accent` | `#62a9ef` | `#004a94` |
| `on` | `#000000` | `#ffffff` |
| `sel` | `#203f5f` | `#bfd2e6` |
| `seli` | `#203f5f` | `#bfd2e6` |
| `pos` | `#36c888` | `#0b5232` |
| `warn` | `#feca6e` | `#663f00` |
| `neg` | `#ff8080` | `#a11620` |
| `tint` | `rgba(0,0,0,0)` | `rgba(0,0,0,0)` |
| `scrim` | `rgba(0,0,0,0.60)` | `rgba(0,0,0,0.60)` |

### Type

Ubuntu Sans for the interface and Ubuntu Sans Mono for terminals, addresses, fingerprints and
badges, both bundled (Ubuntu Font Licence 1.0) and never taken from the system.

| Style | Font | Use |
| --- | --- | --- |
| `title-l` | 600 20/26 | first-start and empty-state titles |
| `title-m` | 600 18/24 | dialog titles |
| `title-s` | 600 16/20 | settings page titles, card titles |
| `body` | 400 14/20 (21 in prose) | dialog text, settings text |
| `body-strong` | 500 14/20 | field values that matter |
| `ui` | 400 13/18 | tree rows, buttons, inputs, menus |
| `ui-strong` | 500 13/18 | open connections in the tree, button labels |
| `small` | 400 12/16 (17 in prose) | hints under fields, status bar |
| `small-strong` | 500 12/16 | section labels, tab labels |
| `key` | 500 11/14 | key caps (`Ctrl Shift K`) |
| `badge` | Mono 500 11/15 | protocol badges (`SSH`, `RDP`, `VNC`) |
| `mono` | Mono 400 13/18 | terminal (default size, user-adjustable), addresses, fingerprints |

Nothing is smaller than 11 px.

### Size and shape

| Element | Value |
| --- | --- |
| Title bar / tab strip | 44 px high |
| Tab | 176 px wide, 36 px high, radius 6 px at the top, active tab on `pane` with a 2 px accent top bar |
| Connection pane | 264 px wide by default, resizable, can be hidden |
| Tree row | 28 px, indent 16 px per level, protocol badge 32 px wide |
| Buttons and inputs | 30 px high, radius 6 px, padding 12 px |
| Icon buttons | 30×30, icons 16 px, stroke 1.8 |
| Dialogs and cards | radius 12 px, padding 28×32 px |
| Window | radius 8 px when not maximised, 1 px `bstrong` border |
| Spacing | 4, 6, 8, 10, 12, 16, 24, 32 px |
| Status bar | 28 px |
| Focus ring | 2 px wide, `accent`, on the control's own edge and radius |
| Window resize | 6 px inside the edge, 10 px squares at the corners resize both ways |
| Pane resize handle | 8 px wide to grab; the drawn separator stays one hairline |
| Empty state | tile 56 px, its glyph 24 px |
| Tooltip | shown after 600 ms on an icon button |
| Selection | 3 px accent bar; the context menu's row: 1 px accent outline |
| Status mark | 8 px |
| Protocol badge | 15 px high, radius 4 px |
| Input edge | 1 px |
| Menu | items 32 px high, padding 4 px, radius 8 px, at least 270 px wide |
| Message | at least 48 px high, at most 3 lines of text, radius 8 px, 16 px above the status bar |
| Key cap | 18 px high, radius 4 px, padding 6 px |
| Scroll bar | 6 px wide |
| More contrast | focus ring 3 px, input edge 2 px |
| Dialog widths | 440, 500, 560 or 860 px, 16 px from the window's edge |
| Dialog icon | circle 44 px |
| Form field | 32 px high |
| Small button | 28 px high |
| Switch | 34×20 px, knob 14 px |
| Check box | 16 px, radius 4 px |
| Card | radius 8 px |
| Waiting mark | 14 px, a turn in 900 ms |
| Strength | 160×4 px |
| Settings | 1060×700 px, header 56 px, page list 220 px, row 54 px, credentials 290 px |

The pane's resize handle tells a screen reader its width as text ("264 pixels wide"), not as a
value: a value interface needs our own C++ accessible, which comes with the tree's (section 5 of
ARCHITECTURE). A double click on the title bar maximises using Qt's double-click interval
(400 ms): Asya Connect reads no desktop's settings, so it does not follow the desktop's own
interval.

## Screens

Each picture is 1280×800 logical pixels. Where only the dark version is drawn, the light one
follows the tokens above the same way the drawn light pairs do.

### The main window

| Screen | What it settles |
| --- | --- |
| ![](design/screens/main.png) `main.png` | The window: tab strip as title bar (tabs with protocol badge, status mark, close), quick connect field with its key, lock and menu buttons, window buttons. Connection pane: filter, sources as sections with their kind (local folder, NFS share) and state (offline · read-only, with a lock), folders, connections with badges and a mark when open. Session header: the verified identity (user@host, address, jump host, host key type, "verified"), session actions (Files, Tunnels, Split, Search, more). Status bar: vault state, Vault sign-in time left, each source's last check, session count, encoding, terminal size. |
| ![](design/screens/main-light.png) `main-light.png` | The same in light. |
| ![](design/screens/sftp.png) `sftp.png` | Files beside the terminal on the same connection: path bar, list (name, size, date), symlinks with their target, transfers at the bottom with progress and Show. |
| ![](design/screens/split.png) `split.png` | Two terminals side by side, the focused one marked; the search bar with match count and previous/next; matches highlighted with `hl`. |
| ![](design/screens/rdp.png) `rdp.png` | An RDP session: header with the certificate state, Fit to window, Send keys, Clipboard on/off, Full screen; the remote screen at its aspect ratio. |
| ![](design/screens/vnc.png) `vnc.png` | A VNC session: Scale to window, View only, Send keys, Clipboard. |
| ![](design/screens/rdp-fullscreen.png) `rdp-fullscreen.png` | Full screen: the slide-down bar with the session, Send keys, Clipboard, Leave full screen (Ctrl+Alt+Enter), pin. |
| ![](design/screens/empty-main.png) `empty-main.png` | No connections yet: one sentence, Import and New connection. |

### Connecting and failing

| Screen | What it settles |
| --- | --- |
| ![](design/screens/connecting.png) `connecting.png` | The steps of a connection, each ticked when done, the current one with a ring; Show log, Cancel. |
| ![](design/screens/auth-failed.png) `auth-failed.png` | Sign-in refused: what the server said in plain words, the steps that worked, the one that failed; Show log, Edit connection, Try again. |
| ![](design/screens/unreachable.png) `unreachable.png` | Nothing answered: which port, how long it waited, the likely causes. |
| ![](design/screens/disconnected.png) `disconnected.png` | A lost session: a banner over the kept output with the reason, Stop trying, Close tab, Reconnect now (it retries by itself: "in 8 seconds · attempt 2 of 5"). |

### Connections

| Screen | What it settles |
| --- | --- |
| ![](design/screens/quick-connect.png) `quick-connect.png` | Ctrl+Shift+K: one field that searches connections and actions and connects to an address without saving (`ssh db` uses `~/.ssh/config`); keys listed at the bottom; `ssh://`, `rdp://`, `vnc://` accepted. |
| ![](design/screens/editor.png) `editor.png` | Editing an SSH connection: protocol, name, folder (with who can see it), host, port, user, jump host with the hop chain, credential by name, the saved host key with Forget; Test connection; the file it is saved as. |
| ![](design/screens/editor-rdp.png) `editor-rdp.png` | RDP: domain, credential, RD Gateway, screen size, shared devices, the pinned server certificate. |
| ![](design/screens/editor-tunnels.png) `editor-tunnels.png` | Tunnels: local, remote and SOCKS, each with when it starts and a switch; a warning for remote tunnels; agent and X11 forwarding. |
| ![](design/screens/context-menu.png) `context-menu.png` | The connection menu: Open, Open beside, Connect as someone else, Edit, Duplicate, Rename, Copy the address, Move to, Copy to another source, Delete, each with its key. |
| ![](design/screens/deleted.png) `deleted.png` | Delete without a dialog, with Undo for 8 seconds. |
| ![](design/screens/conflict.png) `conflict.png` | Two edits of the same connection: field by field, choose a value or keep both; nothing is overwritten. |
| ![](design/screens/import.png) `import.png` | Import from `~/.ssh/config` (also Remmina, mRemoteNG, Remote Desktop Manager, `.rdp` files, CSV): hosts found, which to take, `ProxyCommand` imported switched off, keys referenced by path, duplicates skipped. |
| ![](design/screens/editor-terminal.png) `editor-terminal.png` | **Drawn and approved by the owner 2026-12-22.** The editor's Terminal page: font size, colours, cursor and blink, scrollback, bell (off, mark the tab, sound), copy on select, asking before a paste of several lines, all kept on this computer for the user alone and "as in Settings" until changed; the terminal type, saved in the connection; the encoding shown as UTF-8, not a choice. Decisions below ("The M2 screens"). |
| ![](design/screens/editor-files.png) `editor-files.png` | **Drawn and approved by the owner 2026-12-22.** The Files page: the folder SFTP starts in (saved in the connection), hidden files, where downloads go, what happens when a file of that name is already there (ask, keep both, skip; never replace unasked). |
| ![](design/screens/editor-advanced.png) `editor-advanced.png` | **Drawn and approved by the owner 2026-12-22.** SSH's Advanced page, shown for `web-02`: the proxy command shown whole, the host-key alias, known-hosts and revoked-keys files, keep-alive, the settings this version does not know; the card that says the connection's powers are off until allowed on this computer, listing each with its page. |
| ![](design/screens/move-to.png) `move-to.png` | **Drawn and approved by the owner 2026-12-22.** Move to (and, with the same dialog, Copy to another source): sources and their folders, filter, the current folder marked "Here now", a read-only and offline source unavailable with its reason, a name already taken in the chosen folder (both kept, this one renamed), New folder. |
| ![](design/screens/delete-folder.png) `delete-folder.png` | **Drawn and approved by the owner 2026-12-22.** Deleting a folder that holds files Asya Connect does not show: the files listed by path, plain text, bounded; who else loses them; Undo for 8 seconds; Cancel is the default; Open folder. |
| ![](design/screens/move-to-jump-host.png) `move-to-jump-host.png` | **Drawn and approved by the owner 2026-12-22.** The Move dialog for a connection others go through (`bastion-01`, to My connections): the connections that go through it, five by name and "and 2 more", what a move does to them; Copy here is the default button, Move anyway the second; the new-id line for another source. |
| ![](design/screens/tree-marks.png) `tree-marks.png` | **Drawn and approved by the owner 2026-12-22.** The pane's two marks: `web-02` "no jump host" (hovered, with its tooltip naming the missing jump host and what to do) and two `db-replica` rows "same name". Short words at the row's end in `warn`; the full sentence in the tooltip and the accessible description ("The M2 marks" below). |

### Trust

| Screen | What it settles |
| --- | --- |
| ![](design/screens/host-key-new.png) `host-key-new.png` | An unknown host key: fingerprint to compare, the command to print it on the server, the trusted jump host; Trust once, Cancel, Trust and connect. |
| ![](design/screens/host-key-changed.png) `host-key-changed.png` | A changed host key: saved and offered keys side by side, why it may have happened; Close is the default; replacing needs the host's name typed. |

### The vault and credentials

| Screen | What it settles |
| --- | --- |
| ![](design/screens/welcome.png) `welcome.png` | First start: create the vault (password with strength, repeat, unlock with the desktop keyring), the warning that a lost password cannot be recovered, where the data lives. |
| ![](design/screens/unlock.png) `unlock.png` | The vault locked after inactivity; open sessions keep running. |
| ![](design/screens/credentials.png) `credentials.png` | Settings · credentials: the list with kind and where each is kept, a missing name used by shared connections, a key's details (public key, hidden private key and passphrase, clipboard cleared after 30 s), usage count, replace, encrypted export, delete. |
| ![](design/screens/setup-name.png) `setup-name.png` | Setting up a credential name a shared connection uses: from my vault, from HashiCorp Vault (path), or ask every time. |
| ![](design/screens/vault-settings.png) `vault-settings.png` | Settings · HashiCorp Vault / OpenBao: signed-in state, token kept only in the keyring, address, namespace, certificate, sign-in method (OIDC, LDAP, user name, token), KV v2 mount, SSH signer mount, role and validity. |
| ![](design/screens/vault-sign-in.png) `vault-sign-in.png` | OIDC sign-in in the browser with a countdown and the address to open by hand. |

### Settings

| Screen | What it settles |
| --- | --- |
| ![](design/screens/settings.png) `settings.png` | Settings · sources: each source with its folder, kind, state and actions; where new connections go; what happens when a source is offline. The settings pages: Sources, Credentials, HashiCorp Vault, Terminal, Appearance, Keyboard, Security, About. |
| ![](design/screens/shortcuts.png) `shortcuts.png` | Every shortcut, grouped: sessions, remote screens, connection list. |

Adding and moving sources needs no new screen (checked 2026-12-22): `settings.png` draws the
Sources page with Add a folder…, Move… and each source's menu, and the folder itself is chosen
in the desktop's file chooser (the portal), which is not ours to draw. What happens after the
chooser is decided in words ("Adding and moving a source", under "The M2 screens").

### Light pairs and the decisions board

`main-light.png`, `quick-connect-light.png`, `editor-light.png`, `host-key-changed-light.png`,
`unlock-light.png` and `settings-light.png` show the light theme; `decisions.png` is the summary
board the owner approved with the screens (its points are the principles above). The five
screens drawn on 2026-12-22 have their light pairs beside them (`editor-terminal-light.png`,
`editor-files-light.png`, `editor-advanced-light.png`, `move-to-light.png`,
`delete-folder-light.png`); so do the two drawn after them (`move-to-jump-host-light.png`,
`tree-marks-light.png`).

## The connection pane (decided 2026-12-22)

What `main.png`, `context-menu.png`, `deleted.png` and `empty-main.png` leave open, decided by
the rules above. The sizes of the rows from "Selection" to "Scroll bar" of "Size and shape" were measured on those
screens.

- **Sources are the tree's first level.** Each source is a section heading that screen readers
  get as a level-1 tree item ("My connections", "Local folder"); it is never collapsed (the
  screens draw no chevron on it), so Left on a folder at the top goes to its source. A source
  that is still being read says "Reading the folder…"; an offline one with nothing kept says
  why ("The folder is not there."); an empty one says "No connections yet".
- **Order**: folders first, then connections, each by name the way people read numbers
  ("web-2" before "web-10"), ignoring case, then by id (`natural_cmp` in asya-connect-model). A
  folder with nothing in it has no chevron.
- **Filter**: a connection is shown when its name or its address holds the typed text, ignoring
  case; a folder when its name does, with everything in it. The folders above what is shown
  are shown expanded; Left still collapses one while the filter stays, and clearing the filter
  gives back the tree as it was, except that the folders above the current item (and the one
  being renamed) open, so what the user found through the filter stays in view. Sources with nothing shown are left out; when nothing at all is
  shown, one line says `No connections match "…"`. Down, Enter or Escape (once the field is
  empty) go from the field to the tree; Escape first clears it; Ctrl+F in the tree, and Escape
  there while a filter is set, come back to the field.
- **Keyboard** (the WAI-ARIA tree view pattern): the tree is one Tab stop; Up, Down, Home, End,
  Page Up, Page Down move; Right expands, then goes in; Left collapses, then goes to the row
  above in the tree; Enter opens a folder (a connection opens a session, M3); typed letters
  jump to the next row whose name starts with them (one second resets the search; one letter
  again goes to the next row starting with it; a space continues a name being typed, "home
  web", and never starts one); Shift+F10 and the Menu key open the menu. When the tree gets the
  focus with no current row, the first row becomes current. A held key repeats moves and
  type-ahead, never an action done once per press (Enter, Alt+Enter, F2, Delete, Ctrl+D,
  Ctrl+Z, the menu keys, Escape): holding Delete deletes one row, not row after row
  (2026-12-22).
- **Screen readers** get the rows in the order they are shown, each with its level (AT-SPI
  "level"), expandable, expanded and selected states; rows the list keeps for reuse, hidden,
  are not reported.
- **Chevron**: a click anywhere in a folder row's lead, from the gap before the chevron to the
  folder icon, the row's full height (28 by 28 px), opens or closes it (WCAG 2.5.8 asks for 24).
- **Selection and hover**: the current row is `sel` with the 3 px bar while the tree has the
  focus and `seli` with the bar while it does not (DESIGN's "inactive selection"); a focus ring
  is drawn on it only when the focus came from the keyboard. Hover is `seli`. On the selected
  row, secondary text (a source's kind and state, its lock) is `text`: `muted` and light `warn`
  are under 4.5:1 on `sel`.
- **Context menu**: a right click opens the menu of the row under the pointer and outlines that
  row; the current row stays where it was, and the menu acts on the outlined row
  (`context-menu.png`). Items whose feature is not built yet (sessions, the editor, the folder
  and source pickers of Move to and Copy to another source) are shown unavailable, so the menu
  keeps its drawn shape. A folder's menu, not drawn, has the folder actions that exist: Rename
  and Delete. Sources have no menu; they are managed in Settings, Sources.
- **Menus**: `raised` with a `bstrong` edge; the highlighted item is `sel`; keys are `muted`
  (`soft` on the highlighted item, for 4.5:1); a destructive item (Delete) is `neg`, and `text`
  while highlighted, since `neg` on `sel` is 3.35:1 in dark.
- **Rename** (F2) turns the name into a field with the name selected: Enter saves, Escape leaves
  it unchanged, and leaving the field saves what is in it, as file managers do. A name that
  cannot be used (empty, too long, control characters, already used in the folder: "Names"
  under "The M2 screens") keeps the field open after Enter and the message says why; when the
  focus left the field, the name is left as it was and the message says why. Spaces at the
  ends are taken off. Rename from the menu opens the field once the menu has closed.
- **Duplicate** (Ctrl+D) saves a copy next to the connection, named "web-02 (copy)", with a new
  id, and makes it current; when that name is taken, "web-02 (copy 2)", then 3 and on; a copy
  of "web-02 (copy)" counts on from "web-02". If the copy is not shown (the filter hides it),
  the selection does not jump to it later.
- **Copy the address** copies the host, with the port when it is not the protocol's own
  (`192.0.2.7:2222`, IPv6 in brackets), and the message says so.
- **Delete** never asks; the message offers Undo for 8 seconds (principle 8). When the current
  row is deleted, the row now in its place becomes current, or the one above at the end of the
  list. A folder that holds files Asya Connect does not show (a README, a link) is not deleted, and
  the message says so: removing them is the user's call, in a file manager. The owner approved
  `delete-folder.png` on 2026-12-22, so such a delete will ask instead, listing the files ("The
  M2 screens" below); until that dialog is built the refusal stands. A folder is deleted only
  if it still holds what the tree showed; if someone else changed it meanwhile, nothing is
  deleted and the message says to look again. Deletes in a row are one message, "3 items were
  deleted.", whose Undo brings them all back, newest first (a folder deleted after an item in it
  comes back before the item); a second Delete of a row on its way out does nothing. A folder
  that holds items deleted a moment ago, whose Undo is still offered, is deleted with them. If
  Undo cannot be done (the source went offline or read-only), the message says so
  and keeps Undo; it is tried again by itself whenever the source can be written, and an Undo
  asked for is never made final, not even when Asya Connect closes first (`docs/source-format.md`,
  Deleting; decided 2026-12-22).
- **Changes by others** (another computer on a shared source) show at once; the current row stays
  on its item. A delete, rename or duplicate of an item someone else changed meanwhile is not
  done, the message says so, and the tree shows their version.
- **Messages** (principle 8): one at a time, at the bottom of the session area. The 8 seconds
  stop while the pointer is over the message or the focus is in it, and start again from the
  full time when both leave (WCAG 2.2.1); a message that says something failed stays until it
  is closed or replaced. A failure or a delete takes over the Undo of the message it replaces and
  says so ("Undo also brings back web-01."), so a failure never silently makes an earlier delete
  final (decided 2026-12-22, after the review); only a plain notice (an address copied) makes it
  final, as closing the message does. A message wider than half the window wraps, to at most 3
  lines, and the bar grows with it; past that it is cut with "…", and screen readers still get
  it whole. Screen readers get it as an alert.
- **Inputs**: a text field's edge is `faint`, 1 px, which keeps 3:1 against the pane in dark
  (3.49) and light (3.14); `border` and `bstrong` do not (M0, `research/m0/toolkit`). The focus
  ring replaces the edge while the field has the focus.
- **Scroll bar**: the thumb is `faint`, `muted` while dragged, for the same 3:1 against the
  pane (WCAG 1.4.11; `tests/theme_tokens.rs` checks it); it shows while the list moves or the
  pointer is over it.
- **Names in messages** are set apart for bidirectional text (U+2068 … U+2069), so a name
  written right to left, or holding direction marks, cannot reorder the message around it.
- **The empty session area** says "No connections yet" while no source holds a connection, and
  "No session open" once one does.

## The M2 screens (drawn and approved by the owner 2026-12-22)

`editor-terminal.png`, `editor-files.png`, `editor-advanced.png`, `move-to.png` and
`delete-folder.png`, each with its light pair. The owner approved them on 2026-12-22, together
with the answers to the nine questions they left open (written into the sections below), so
interface code follows them now. The decisions they carry, with their reasons:

- **One field edge everywhere** (2026-12-22): every text field is drawn from the one input
  token, the `faint` 1 px edge decided above ("Inputs"), on every screen. The 2026-12-16 editor
  pictures draw a weaker edge; they are not redrawn, and the code draws their fields with
  `faint` too. Reason: one token keeps every field at 3:1 against the pane, and a picture
  redrawn only for its edge would show nothing new to approve.
- **Settings of a connection have two owners** (2026-12-22, for every editor page, as Remote
  Desktop Manager's user-specific settings): only what changes how the server behaves is saved
  in the connection, for everyone who uses it (the terminal type, the folder SFTP starts in,
  keep-alive, the Advanced page's fields). Appearance and habits stay on this computer, in
  local state for this user alone (font size, colours, cursor, scrollback, bell, copy on
  select, the paste question, hidden files, the download folder, what to do with a file of
  the same name). Reason: a team's shared file must not change because one person likes a
  bigger font, and whoever writes a shared source must not decide where files land on someone
  else's disk or switch off their paste question.

### The editor's Terminal page

- **Two owners.** Font size, colours, cursor, scrollback, bell, copy on select and the paste
  question are the user's own: per-user overrides in local state (ARCHITECTURE 3,
  `state.sqlite`), keyed by (source, connection id), never written into the connection file
  (the two-owner rule above; ARCHITECTURE 10.3). Each starts "as in Settings" (Settings › Terminal) and follows it until it
  is changed here; picking the "as in Settings" entry of its list goes back. The page's first
  line says so. Only what the server needs is saved in the connection, for the whole team: the
  terminal type sent as `TERM`, `xterm-256color` by default.
- **Encoding: UTF-8 only**, shown as text, not as a list. The `vte` parser inside
  `alacritty_terminal` reads UTF-8 only (ARCHITECTURE 4.4), and converting other encodings would
  be one more parser of server bytes; Alacritty and kitty are UTF-8 only too.
- **Colours** follow light and dark as in Settings; one connection can have a scheme of its own,
  the usual way to tell a production server apart ("The terminal's colour schemes" below).
- **Cursor**: block, bar or underline, block by default; blinking off by default (a blinking
  cursor is movement the user did not ask for; the check box is the way to have it).
- **Scrollback**: 10,000 lines by default, at most 100,000 (Alacritty's own default and
  maximum); a terminal wider than 240 columns keeps fewer than 100,000, as its lines are larger
  (50,000 at 480 columns). The oldest lines go first, without a message, and 10,000 fit at every width; held in the worker's memory only and never written to disk, because a session's
  output can hold secrets. It goes with the tab.
- **Bell**: off, mark the tab (default) or sound. The mark is a bell on the tab until the tab is
  looked at. The screen never flashes (WCAG 2.3.1), and a bell counts at most once a second
  (ARCHITECTURE 4.4).
- **Copy on select**: off by default; Ctrl+Shift+C copies. Selecting always fills the primary
  selection, which middle-click pastes, as every Linux terminal does.
- **Paste question** (decided 2026-12-22): "Ask before pasting more than one line" is on by
  default and each user can switch it off, here for one connection or in Settings › Terminal
  for all, as Windows Terminal's multi-line paste warning can be. It asks when a line break
  would run what is pasted at once, that is while the program in the terminal has not turned on
  bracketed paste (a shell that has holds the lines until Enter; `crates/terminal-wire` already
  decides it this way). It is
  the user's own (local state), so a shared source cannot switch it off. A paste over 5 KiB, one
  holding control characters (they are removed before sending), direction controls or other
  invisible characters, or one copied from cells the server hid, is **always** shown for
  review, and no setting turns that off: pastejacking works exactly through those, where what
  is pasted is not what the user saw (ARCHITECTURE 4.4, 10.5). "Invisible" is Unicode's
  Default_Ignorable_Code_Point, except the zero-width joiner and non-joiner and the variation
  selectors, which scripts and emoji need.

### The editor's Files page

- **Start in**: a path on the server, in mono; empty means the home folder, as `sftp` does.
  Saved in the connection, since it belongs to the server. A path that is not there opens the
  home folder and the Files pane says so.
- **Show hidden files** (names starting with a dot): off by default, as in file managers.
- **Save downloads in**: the user's Downloads folder by default, or "Ask every time", which opens
  the file chooser through the portal (ARCHITECTURE 6). Yours alone: a shared source must never
  choose where files land on someone's disk.
- **A file of that name already there**: Ask me (default), Keep both (the new one is numbered:
  `report (2).pdf`) or Skip it. "Replace" is not a standing choice: replacing without seeing
  both files loses data, so it is offered only inside the question, per file, with "do the same
  for the rest". The question shows both files' size and date.
- These three are the user's own, as on the Terminal page; the subtitle says so.
- No transfer limits: ARCHITECTURE sets none per connection, so the page has none.

### The editor's Advanced page (SSH)

- **Fields, and only these**, each from the model or the ROADMAP:
  - *Proxy command* (`ssh.proxy_command`, one line, at most 1,024 characters): shown whole,
    wrapped, never cut with an ellipsis, because it is approved exactly as written. It runs
    without a shell (ARCHITECTURE 10.3).
  - *Look up its host key as* (`HostKeyAlias`), *known-hosts files it reads* (yours and the
    system's: `UserKnownHostsFile`, `GlobalKnownHostsFile`) and *revoked keys*
    (`RevokedHostKeys`): the ROADMAP decision "SSH host-key settings as connection fields". Empty
    means as OpenSSH; the files are only read, and keys the user trusts go into Asya Connect's own
    file. The alias is a power: the host-key screens show it next to the real host.
  - *Keep-alive every* and *give up after* (`ServerAliveInterval`, `ServerAliveCountMax`; M3's
    keep-alives): 30 seconds and 3 by default (decided 2026-12-22), so a server that stops
    answering is shown as lost after about 90 seconds (`docs/SSH.md` 7.5). OpenSSH's own default is off, but then
    NAT routers and firewalls drop an idle session's state and the session dies silently, found
    only at the next key press. The broker's TCP keep-alive already notices a vanished computer
    in two minutes; SSH's own keep-alive also keeps the idle state alive and finds a server whose
    TCP still answers but whose SSH does not.
  - *Settings this version does not know*: the unknown keys of the file (ARCHITECTURE 3.1), at
    most 64 listed, plain mono text, kept unchanged on every save.
- **Not offered** (decided 2026-12-22):
  - *A connect timeout per connection.* How long to wait for an answer is one value for all
    connections, in Settings: 15 seconds by default, 5 to 120 (ARCHITECTURE 2.2). Below 5 a slow
    VPN or satellite link fails for no reason; above 120 Linux has given up on the connection
    itself (six SYN retries, about 127 s). Its place in Settings is drawn with the Settings
    pages not drawn yet (ROADMAP M3). Name resolution keeps its fixed 10 s.
  - *Algorithm lists* (ciphers, key exchange, MACs, host-key algorithms). The defaults are
    secure ones and follow russh and OpenSSH as they change; a list chosen per connection
    freezes old choices into shared files. A `HostKeyAlgorithms` or `CASignatureAlgorithms`
    list from `~/.ssh/config` or an import that can widen the defaults is already a power
    (ARCHITECTURE 4.1) and is used only once approved on this computer, like every power; the
    other lists (`Ciphers`, `KexAlgorithms`, `MACs`) are reported as not used.
- **The approval card** appears while the connection has powers not allowed on this computer
  (ARCHITECTURE 10.3, `asya-connect-model` `powers`). It lists every power of the connection, with
  the page of each one that is elsewhere ("Forwards your SSH agent (Tunnels)"), because one
  approval covers the digest of all of them. "Allow on this computer" records the approval for
  (source, connection id, digest); afterwards the card is one line, "Allowed on this computer on
  22 December", with Withdraw. Every source asks, My connections too, since a route can go through a
  shared one (2027-01-02). What the user typed in the editor is allowed by saving it
  (`TypedChange`), so nobody is asked about their own typing. What a folder gives is never approved
  by saving. The card also appears when an approved power is gone, and says what was lost. And when the connection
  already had powers that were not allowed, saving allows nothing: a change that came from the share
  or an import would otherwise be approved by saving an unrelated field. The card also lists the
  powers of every jump host on the way, by connection, and every credential the connect will send,
  with the host it goes to and what names it. That "Allowed on … · Withdraw" state
  of the card, the approval question asked when connecting and the credential questions are the
  boards `approval-states`, `approval` and `connect-questions` (approved 2027-01-02).
- The picture shows `web-02` (saved as `web-02.toml`), because `web-01` goes through a jump
  host, and OpenSSH uses a jump host or a proxy command, never both (whichever is set first
  wins). A connection has one of the two: while one is set, the other's field is unavailable
  and says why ("Not used: web-01 goes through a jump host, on General").

### Move to and Copy to another source

- **The picker**: sources as the first level, each one a target itself (its top folder), then
  their folders; connections are not shown. The same order, filter and keyboard as the pane's
  tree. The folder the item is in now is marked "Here now" and cannot be chosen.
- **Unavailable sources** (read-only, offline) are shown, unavailable, with the reason in words
  under the list ("Customer A can't take connections: it is read-only, and offline since
  09:58") and as the row's accessible description. They stay reachable with the arrow keys, so
  a screen reader hears why (WAI-ARIA: unavailable items stay focusable). **A move or copy into
  an offline source is not held until it is back** (decided 2026-12-22): a move between sources
  touches two of them, and half done it would leave the connection in both or in neither. The
  reason under the list ends with "Try again when it is back." Moving an item out of an offline
  source is unavailable the same way (it is read-only while offline). This is the one exception
  to `settings.png`'s "Edits to them wait until it is back": that sentence is about edits inside
  one source; moves and copies between sources are never held.
- **Inside one source** the file is moved (`Source::move_item`) and keeps its id, so its history,
  approvals and pinned identities stay; the line above the buttons says so. **To another
  source** it is a copy with a new id, then a delete here with Undo; for such a target the line
  says that its approvals are asked again there and its history stays behind, because local
  state is keyed by (source, id).
- **A name already taken** in the chosen folder: both are kept. A field appears with the next
  free name (`db-replica (2)`) and the focus, and Move here waits until the name is free. There
  is no Replace: it would delete the other connection, its id and its local state from a
  dialog about moving. A folder of the same name is handled the same way.
- **Copy to another source** is the same dialog, titled "Copy db-replica to another source",
  with Copy here; the item's own source is shown collapsed and unavailable ("Use Duplicate for
  a copy here, Ctrl+D").
- **New folder** makes a folder inside the chosen row and puts its name in a field, as Rename
  does. Afterwards the in-window message says where the item went, with Undo.
- **A connection others use as their jump host** (decided 2026-12-22). A jump names the jump
  host's id, and a move to another source gives the item a new id, so the connections going
  through it would lose their way. When such a target is chosen, the line above the buttons
  lists them before anything is done ("web-01, web-03 and 2 more go through db-bastion. Moved,
  they lose their jump host; a copy keeps them working."), at most five by name, then "and N
  more". The default button becomes **Copy here** (the original stays and keeps serving them);
  **Move anyway** is the second button. Inside one source the id is kept, so nothing is listed.
  After a move anyway, each of those connections is marked in the tree ("no jump host" at the
  row's end, "Jump host not found" in its tooltip and accessible description; `tree-marks.png`
  and "The M2 marks" below) and its editor
  says so on the jump host field, with the missing name; connecting to it stops at that step
  and says the same. It is never connected without the jump or through another host of that
  name. The same mark shows whenever a jump host is missing, whatever removed it (a delete,
  someone else's change in a share). Reason: never break a working connection silently; the
  user sees who depends on the item before choosing.

### Deleting a folder that holds files Asya Connect does not show

- **Why it asks**, against principle 8: those files are not in the tree, so the user cannot see
  what they delete, and in a share they may be someone else's (a README, a script).
- **The list**: what `Source::delete_folder` collects (hidden entries, files that are not
  connections, links, folders nested too deep, unreadable files, a copy left out for its id), by
  path inside the folder, in mono, plain text (principle 7; characters a name may not hold shown
  as U+FFFD), one per line, cut with an ellipsis; at most 100 listed (`MAX_UNSHOWN_LISTED`),
  scrolling after five, then "and N more". The counts above it ("3 connections and 1 folder")
  are what the tree shows inside the folder.
- **The answer covers exactly that list**: if an entry is added or removed meanwhile, nothing
  is deleted and the dialog shows the new list (`Unshown` carries a digest of the paths).
- **Buttons**: Cancel is the default (Enter, Escape), as Close is on `host-key-changed.png`;
  Delete all is `neg`; Open folder opens it in the file manager through the portal, so the user
  can look first.
- **Undo** brings everything back for 8 seconds, the other files too: the folder is renamed to a
  hidden name and removed for good only when Undo is no longer offered.

### Names (decided 2026-12-22)

- **One rule everywhere**: a name is used once per folder, by a connection or a folder alike,
  and once among the sources. Rename, New connection, New folder, Duplicate, Move to, Copy to
  another source and imports all follow it. Reason: type-ahead, the filter, quick connect and
  every message ("Moved db-replica to Production") point at an item by its name, and two items
  that read the same cannot be told apart there.
- **Compared without regard to case, after Unicode normalisation**: two names are the same when
  their NFC forms are equal under Unicode's full case folding (not locale-dependent, so "Web",
  "WEB" and "web" are one name, and the answer is the same on every computer of a team whatever
  its language). **NFC**, because it joins only what is the same character written two ways
  ("é" as one code point, or "e" plus a combining accent, as macOS writes names onto shares),
  which no one can tell apart on screen; NFKC would also join characters that look different and
  may be meant ("ﬁ" and "fi", "²" and "2", full-width letters). Asya Connect writes the names it
  saves in NFC, the form the W3C Character Model recommends and keyboards produce; a name someone
  else wrote is shown as it is.
- **Imports** add " (2)", then " (3)" and on, to a name that collides; the import summary says
  which ones were renamed.
- **A duplicate written by someone else** into a shared folder (another computer, an older
  Asya Connect, a file copied in by hand) is not refused and not renamed: both stay in the tree,
  each marked "same name" at the row's end ("Same name as another" in its tooltip and accessible
  description; `tree-marks.png`), and Rename on either resolves it. Reason: refusing would hide a connection the
  user may need, and renaming someone else's file in a share behind their back would surprise
  them.

### Adding and moving a source (decided 2026-12-22)

Words only: `settings.png` draws the Sources page, and the folder is chosen in the desktop's
file chooser through the portal.

- **Add a folder…** opens the file chooser for a folder. The new source then appears in the list
  with its name in a field, filled in from the folder's name and selected, so typing replaces it
  and Enter keeps it (as Rename does; the name follows "Names" above).
  - A folder that already holds Asya Connect files opens as it is, with its connections.
  - An empty folder becomes a new, empty source; nothing is written into it until the first
    connection or folder is saved there.
  - Files Asya Connect does not know are left alone: never shown, changed or deleted.
  - A folder that is already a source, or lies inside one or holds one, is refused and the
    message says which source it is: its connections would be listed twice with the same ids.
  - A folder Asya Connect may not write is added as read-only, and its row says so.
- **Move…** (offered for sources on this computer's own disk, as the picture shows it on My
  connections; a shared source is not moved by one person, since the others would keep using the
  old folder) opens the file chooser for an empty folder. Everything in the source is copied
  there, except Asya Connect's own temporary files, and each copy is checked against the original by
  its content; only then does the source switch to the new folder. While it copies, the source
  takes no edits. If any copy fails or differs, the source stays where it was, the partial copies
  Asya Connect made are removed, and the message says what failed. The old folder is **never**
  deleted automatically: the message says "My connections now lives in ~/Documents/asya-connect. The
  old folder is still at ~/.local/share/asya-connect/connections; you can delete it.", with Open
  folder. A source is known by its own id, not by its folder, so its approvals, pinned identities
  and recent connections move with it (ARCHITECTURE 3.1).

### The M2 marks in the tree (drawn and approved by the owner 2026-12-22)

`tree-marks.png` and `move-to-jump-host.png`, each with its light pair.

- **What the row shows**: a short word group at the row's end, where the open-session mark and a
  source's state already sit, in `warn`, 12 px: "no jump host", "same name". The name keeps its
  place and is never cut for a mark. Reason: the pane is 264 px wide and a connection three
  levels down has about 145 px after its badge; "jump host not found" with the name would not
  fit, and a word is never colour alone (principle 2). No triangle is added: the triangle
  already means "lost or failed" for a session (principle 2), and a mark that read as a failed
  connection would mislead.
- **The full sentence** is the row's tooltip, shown after 600 ms of hover as on icon buttons,
  and the row's accessible description, so a screen reader hears it after the name: "Jump host
  not found: bastion-02 is in no source now. Edit web-02 to choose another one." and "Same name
  as another connection in this folder. Rename one of them." The tooltip is `raised` with a
  `bstrong` edge, radius 6, `small` text, plain (principle 7).
- **On the selected row** the mark is `text`, as other secondary text there (light `warn` is
  under 4.5:1 on `sel`).
- **Both at once**: the row shows only "no jump host", the one that stops a connection; the
  tooltip and the description say both sentences. A long name at a deep level would otherwise
  be cut to make room.
- **The editor** says the same on the General page's jump host field ("Not found: bastion-02 is
  in no source now"), in words, as the Move section above says; it needs no new picture, being the
  approved field with a line of text under it.
- **Move dialog**: when the item is the jump host of others and the target is another source,
  the warning sits where the name clash note sits on `move-to.png`, the default button is Copy
  here (Enter), Move anyway is beside it, Cancel stays first. With a name clash too, both notes
  are shown, the clash first.

### Drawn since (2027-01-02)

What was missing on 2026-12-22 (the approval question and its card, the RDP and VNC editors, the
other Settings pages) is among the boards of `docs/design/to-draw.md`, which the owner approved on
2027-01-02. The boards of the next section came after that approval.

## Connecting, files and trust: the boards of 2027-01-02

Written as boards in `docs/design/boards/boards/`. The owner approved the screens of v1.0.0 in advance
(2027-01-02), looks at the pictures when they are done and may still change them. A board with the name of an
older picture takes its place.

| Board | Kind | What it settles | Takes the place of |
| --- | --- | --- | --- |
| `host-key-revoked` | screen | a key listed as withdrawn: no way on | new |
| `known-hosts-damaged` | screen | the lines that can't be read, what Repair takes away | new |
| `host-key-states` | sheet | a new key of a jump host, a certificate that does not hold, a withdrawn authority, an unreadable list, an unknown kind of key, what is said after saving | new |
| `host-key-new`, `host-key-changed` | screens | the product's name; the focus on Cancel in the first | the same names |
| `connecting` | screen | a way through a jump host, one line for each hop that is done | the same name |
| `auth-failed` | screen | "db-primary says", folded | the same name |
| `ssh-states` | sheet | two jump hosts, a hop that refuses, what the server said, hints of a proxy command, settings of `~/.ssh/config` that aren't used, a server with outdated host keys only | new |
| `files-menu` | screen | `sftp.png` with the menu of a file | new; `sftp.png` stays |
| `files-states` | sheet | the list's states, renaming, permissions, several rows, every end of a transfer | new |
| `delete-remote` | screen | deleting on a server | new |
| `editor-tunnels` | screen | the hints for remote tunnels and X11, "Full access to your screen and keyboard" | the same name |
| `editor-advanced` | screen | lost "after about 90 seconds", "Accept older host keys (ssh-rsa)" | the same name |
| `host-key-announced` | screen | a new key that the server announced while its old one was verified | new |
| `header-warnings` | sheet | what the session header warns of, and where that goes in a narrow tab | new |
| `isolation` | sheet | Check, what held, allowing weaker isolation, and where it stays visible | new |
| `session-stopped` | sheet | a server that wasn't one: Reconnect opens in a new tab | the same name |
| `approval-questions` | sheet | full screen access, older host keys, what "Connect without them" leaves out, a command that changed, a name that leads elsewhere, the first sign-in to a HashiCorp Vault server | the same name |
| `connect-questions` | sheet | the SSH agent's question in its four forms | the same name |
| `settings-sessions` | screen | "Share jump hosts between tabs" | the same name |
| `settings-allowed` | screen | six kinds, hosts of `~/.ssh/config` among the connections | the same name |
| `vault-password` | sheet | checking the password, a new one in place of a forgotten one, turning on the keyring | new |
| `vault-trouble` | sheet | "Save mine over it" when the versions open differently | the same name |
| `credential-edit` | sheet | changing a user name alone, import, what is said after an export | the same name |
| `editor-terminal`, `settings-terminal` | screens | the names *Graphite light* and *Graphite dark* | the same names |
| `session-panels` | sheet | "no answer for 20 s", the lines of an ended and of a renewed shell, more states of a tunnel | the same name |
| `colour-schemes` | sheet | every scheme, and the list they are chosen from | new |
| `security-key` | sheet | the PIN before the touch, several keys, Windows, the command for the Flatpak | the same name |
| `settings-security`, `settings-states` | screen, sheet | the row "Older copies", whether the screen's lock is heard, Check for the password and for isolation, the other kinds of what is allowed | the same names |
| `vault-copies` | sheet | the older copies with what opens each, a save nobody can confirm, whether the lock and sleep are heard | new |
| `tree-unreadable` | screen | what can't be read now, and what can't be connected to because of it | new |
| `file-dialog` | sheet | waiting for the system's file window, and stopping it | new |

### Host keys (decided 2027-01-02)

- **A withdrawn key has no way on**, not even by typing the host's name: whoever listed it said that it
  is never to be trusted again, and a stolen key proves nothing. The card names the file and the line, and
  offers Edit connection, as the list is set there.
- **A list of withdrawn keys that can't be read stops the connection too.** Otherwise whoever can make the
  file unreadable could bring a stolen key back.
- **Repair says what it takes away before it does it**: what the lines said is forgotten, a withdrawal
  too. Close has the focus and Enter; Repair is `neg`. The lines are shown in the card and not behind a
  button, as the user decides about them. They are plain text, cut to one line, at most 100, scrolling after
  five. They are kept beside the file, where nothing reads them. If the file changed meanwhile, nothing is done
  and the new lines are shown.
- **After a repair, for that day, every question about a new key says so**, since a "new" key may be one that
  was known.
- **A key of a kind this version does not know is no damage.** Repair is not offered, as it would change
  nothing; the name can be typed to replace the key.
- **The jump host's question names both** ("On the way to web-01."), or the user would compare the wrong
  fingerprint.
- **A certificate that does not hold is one `warn` line**, and the key is then asked about like any other.
- **The focus is on Cancel** in `host-key-new`, as in every question about trust, so that Enter typed into a
  terminal never answers it.
- **After replacing a key that may not be on the disk yet**, one sentence says that the old one may count again
  if the power fails in the next few seconds.
- **A key that the server announced is the mild question** (`host-key-announced`): blue shield, no `neg`, no name to
  type, as the old key vouched for it. Cancel has the focus, and it is asked again next time. The old key stays
  beside it. Announced keys are listed under "Server keys" with when they were announced, and Forget.
- **Older host keys (`ssh-rsa`) are a switch of the connection, off**, and a power, also of a jump host. The switch
  says only what it costs: "They can be forged. For old devices only."

### The session header's warnings (decided 2027-01-02)

- **A button between the address and Files**, `warn`, with the triangle and the warning in words: "signed in without
  your key", "older host key", "full access to your screen", "partly isolated". It lasts as long as the session.
  Reason: a warning that can be pointed at and reached with the keyboard can also explain itself.
- **Two or more are one button**, "3 warnings", with the list behind it.
- **When the tab is narrow the warning goes last.** First the address is cut; under 720 Search, Split, Tunnels and Files
  go into "…", in this order; under 420 the button shows only the triangle and the number, also for one.
- Enter or a click opens the words, Escape closes them. Accessible name: the warning, or "3 warnings: " and all of them;
  the description is the sentence. A screen reader hears it once, when the session starts.
- "No answer for 20 s" stays plain text in the header: it passes, and there is nothing to open.

### How well a session is locked in (decided 2027-01-02)

- **Check** (Settings, Security) starts a process as a session does, without a connection, and lists what held, each
  line with a check mark or a triangle. Reason: what the system promises is a forecast; only a locked process is proof.
- **Nothing starts when a wall is missing**, until "Allow weaker isolation" is switched on. The switch asks, names what
  is missing on this computer ("could then open connections of its own, into your network too"), and Cancel has the focus.
  It is there only on Linux and only while a wall is missing. What can't be allowed (no seccomp, and everything on Windows
  and macOS) has no switch.
- **The way out comes before the switch**: a newer Linux, another package than the Flatpak, or the system's setting by
  its name.
- **It stays visible**: the open shield and "partly isolated" in the header of every session, and the card in Settings. Open
  sessions keep what they have when it is switched off. Once every wall is there again, a message offers to switch it off.

### A server that wasn't one (decided 2027-01-02)

- **Nothing is tried again by itself** after a wrong signature, a broken protocol or a changed or withdrawn key, and
  the button says "Reconnect in a new tab". The old tab keeps its text until it is closed, to be read, copied and saved.
- **Reconnect has no key there** and isn't in focus: Enter typed into a terminal must not reach such a server again.

### What a connection may do, and with which credential (decided 2027-01-02)

- **"Connect without them" says what it leaves out**: "Without them: no keys from your SSH agent, no tunnel on port
  5432." It is offered only when every row can be left out: agent, X11, full access, tunnels, shared devices, older host
  keys. With a jump host, a command, a key file, where keys are looked up, or a credential among them it isn't there. It counts for this
  one connection and is asked again next time.
- **Full access to the screen** has the triangle and a row of its own beside the one for X11.
- **A changed command says "Changed" and no "Was"**: of a command only its digest is kept.
- **A credential is allowed with the secret its name leads to.** Leads the name elsewhere, it is asked again: "`bank` was
  allowed for this server when it led to another secret.", with where it leads now, never the secret.
- **The first sign-in to a HashiCorp Vault server is asked**, with its address, its namespace and who vouches for it, and
  again when one of them changes. Reason: whoever can change the settings file could otherwise collect the sign-in.
- **The SSH agent's question** says for what the key is wanted, as far as the request tells: to sign in as whom on which
  known server, to sign in somewhere, to sign a file, or something unknown. It never says "on web-01", as nothing proves that.
- **Jump hosts are shared between tabs**, so a code is asked for once (Settings, Sessions). It counts for new connections.

### What was allowed on this computer (decided 2027-01-02)

- **Six kinds**: Connections, Credentials, Server keys, Certificates, HashiCorp Vault, Questions off. The filter stands beside the title,
  as six kinds take the width. Hosts of the user's `~/.ssh/config` are among the connections, with "In your ~/.ssh/config"; VNC
  servers without encryption are among the certificates.
- **Questions** are listed with a switch for every connection; a question switched off for one connection has "Ask again". The
  number counts those that are off. There is no date, as none is kept.
- **Withdrawing a HashiCorp Vault server signs out there.** Undo allows it again; signing in is the user's.

### Connecting (decided 2027-01-02)

- **Settings of `~/.ssh/config` that aren't used** are counted on the connecting card ("3 settings of your ~/.ssh/config
  aren't used here."), with "Show them": the keyword and why. The connection doesn't wait for it, and the log has them too.

- **A hop that is done is one line** ("Through bastion-01", with its host key and its sign-in under it); the
  hop being made shows its steps. So three hops still fit, and a failing step is still seen.
- **What a server says is folded** ("db-primary says"), plain, at most 8 lines and then scrolling. It is the
  server's text, and next to our own words it could pass for them.
- **"No answer for 20 s" stands in the header**, `warn`, in words, and is no banner: nothing is lost yet, and a
  banner would move the terminal. A screen reader hears it once.
- **An ended shell** leaves a line of our own in the output ("Ended with status 127 · Enter closes this tab").
  A shell that ended with 0 closes its tab.
- **A remote tunnel's hint** says that many servers keep it to their own programs and don't tell us: no error
  comes back, so the user has to hear it before.
- **A proxy command that needs a shell** is said while it is typed, not when it fails.

### Files (decided 2027-01-02)

- **The menu**: Download `Ctrl Enter` · Download to… · Rename `F2` · Permissions… `Alt Enter` · Copy path
  `Ctrl C` · New folder `Ctrl Shift N` · Delete… `Delete`. Enter opens a folder and downloads nothing. The keys
  hold only while the list has the focus; the terminal beside it gets every key when it has it. On a Mac they
  are ⌘⏎, F2, ⌥⏎, ⌘C, ⇧⌘N and ⌘⌫.
- **Deleting on a server asks** (against principle 8), because there is no Undo on a server. Cancel has the
  focus. Files are counted for two seconds at most, then it says "more than". Links go, never what they lead
  to, and the question says so.
- **Downloading a folder asks first**, with its number of files and size, and "Keep permissions", off
  (`docs/SSH.md` 9.3). Download has the focus: nothing is lost by it.
- **Hidden files are counted** at the foot of the list ("12 hidden"), with Show them (`Ctrl H`, ⇧⌘. on a Mac).
- **Renaming and permissions have Undo** instead of a question: both can be turned back.
- **Renaming is in the row**, as in the connection list. A name that is taken keeps the field open and says why
  at the foot of the list; nothing is ever replaced by a new name.
- **Permissions**: nine boxes and the number, each following the other; for folders the words are List, Change
  and Enter. Bits beyond the nine are kept and named in words. One file or folder at a time.
- **Names that can't be shown** carry the boxed signs of the paste review (`U+202E`).
- **A list that is cut, denied, empty or still being read says so in words.** After a loss the list stays, says
  from when it is, and can't be used.
- **Two transfers run, the others wait in order.** How one ended stays until the pane is closed: what was left
  out, a name that was changed, which files failed, with Try again for those only.
- **A file that could not be replaced is never lost silently.** When the old one lies under another name, the line gives
  that name and "Give it its name back"; when only the old one could not be deleted, "Delete it".
- **What isn't a file** (a pipe, a device) says "It isn't a file, so there is nothing to copy." **Too much open**: "Too many
  folders are being read at once", with Try again.

### The security key (decided 2027-01-02)

- **Order**: put it in (only when none is in) · touch the one you want (only with several) · PIN · touch. Adding
  takes two touches, one for the entry and one for its secret; unlocking takes one. The PIN comes first, as the
  key does nothing without it. This is the order of `crates/fido`.
- **The key's name is said only at the touch** ("Touch Blue key to unlock"). Before the PIN it is not known
  which key it is.
- **On Windows, Windows' own windows ask** for the PIN and the touch. Ours says "Follow Windows' window." and has
  Cancel. As Windows does not tell whether a key is in, unlocking begins with the button there.
- A PIN that is too short is refused here and costs no try.
- **In the Flatpak the key can't be seen** until the user allows it in a terminal. The card gives the command with Copy,
  which has the focus, says that it lets Asya Connect use every device, and keeps "Use the password".

### The vault's older copies, and saving (decided 2027-01-02)

- **They are a row on the page**, "Older copies", with their number and size; it is there only when there are
  some. Show lists them by date, with kind, size and a check box. It takes the place of the card "2 damaged
  copies of the vault are kept.": the user need not know two kinds.
- **Deleting asks**, as it can't be undone, and Asya Connect never deletes one by itself.
- **After a change of the password or the removal of a key**, a question says which copies still open the old way;
  Keep them has the focus. When that can't be seen (a damaged copy), it says "may".
- **Two sentences for two things.** *Not known whether it was saved* (`SaveUnknown`): a question that stays until
  it is saved, "It isn't clear whether your vault was saved", with Save again; after a change of the password it
  says to remember both. *Saved, but a power cut in the next seconds could undo it* (`Saved::Unconfirmed`): one
  sentence in the message, and only after a change of a password, a key or the keyring. On Windows that is every
  such change, so it is said calmly and no disk is blamed.

- **Each copy says what opens it** ("Opens with the password the vault had then or the security key Blue."), in the list
  itself, as that decides whether it is deleted. When nobody can know, it says "may".
- **"Save mine over it" is asked once more when the two versions open differently**, titled "The password and security keys of
  this version will count": a password changed or a key removed in the other version would count again. The other version is
  kept beside it.

### The vault's password (decided 2027-01-02)

- **Check…** beside Change… tells whether the user still knows it. While it wasn't typed since the vault was opened, the row
  says so. Nothing pops up.
- **"I forgot it…"** is in Check and Change. With a security key that opens the vault a new password is set by that key (its PIN
  and a touch). Without one it says plainly that a forgotten password can't be replaced, and what to do while the
  vault still opens here.
- **Turning on the keyring asks for the password**, and says that whoever can use the account can then open the vault.

### Changing, exporting and importing credentials (decided 2027-01-02)

- **A user name can be changed without typing the secret again.** The secret's row says "Stays as it is", with Replace….
- **An import adds a credential whose name is taken under a free name; replacing is always the user's choice.** What is the same is
  left out. Each row says how yours differs; what can't be imported says why.
- **The button after an import says "Put the replaced one back"** and not Undo: what was added stays.
- **When others may read an export, the message says that only its password protects it**, and to delete it when it isn't needed any
  more.
- An export asks for the vault's password and for one of its own; the import asks for the file's.

### Whether the screen's lock is heard (decided 2027-01-02)

**Sleep has a line of its own** under the same switch, only when it isn't heard or may not be: "This computer doesn't tell Asya
Connect when it goes to sleep, so the vault may stay open meanwhile. It still locks after its own time without use."
With the time limit on "Never": "…and there is no time limit. Lock the vault yourself before you leave."

Under the switch "When the screen locks or the computer sleeps", with an icon and in words, as it can change at any
time: *yes*, "This desktop tells Asya Connect when it locks."; *perhaps*, "Only if your desktop reports it. To find out,
lock the screen once and see whether the vault is locked."; *no*, "Nothing here tells when the screen locks. Only the time
limit locks the vault." With the time limit on "Never" the last one says that the vault stays open. The switch stays
usable, as sleep may still be heard. Reason: a promise that does not hold is worse than none.

### What can't be read now (decided 2027-01-02)

The rules are in `docs/source-format.md`, "Offline and read-only sources".

- **"can't be read"** at the row's end: the item can still be used as it was last read. The tooltip and the
  accessible description say since when: "Databases can't be read since 14:20. What was read before is used until it
  can."
- **"can't connect"** at the row's end: it is known to have changed, so nothing connects with the older version, which
  may name another host. Every connection that uses it has the mark (in its folder, or through it as a jump
  host), and opening it shows a card that says what is held and since when, when it was last looked at, and that
  this goes on by itself. Connect is unavailable until then. There is no "Connect anyway": whoever can hold a file
  in a share could otherwise keep everybody on the host that was just replaced.
- Of several marks a row shows the one that stops the connection: "can't connect", then "no jump host", then
  "can't be read", then "same name".

### The system's file window (decided 2027-01-02)

- It belongs to another program and can hang, or be lost behind ours. So our window says at once that it waits, with
  **Stop waiting**, and there is no time limit, as a person may look for a file for long.
- In a dialog this stands in the place of the button that opened it. A message at the window's foot would cover the
  dialog's own buttons. Elsewhere it is a message without a cross, until the file window is closed.
- A file chosen after Stop waiting is ignored.
- Windows switches our window off while its file window is open. When that has not answered for ten seconds ours can be
  used again, so Stop waiting works from then on.

## The terminal's colour schemes (decided 2027-01-02)

- **Ours are *Graphite dark* and *Graphite light***, the defaults. Every text colour is at least 4.5:1 on its background, except
  black in the dark one (2.5:1), which programs use as a background. Bright black is 4.5:1 or more in both, as programs
  write comments in it.
- ***High contrast dark* and *High contrast light***: every colour at least 7:1 (WCAG AAA), but black in the dark one,
  4.6:1. The selection is turned round, black on white or white on black. They take the place of the Graphite ones while the
  window is in high contrast (`docs/SSH.md` 8.3), and can be chosen at any time.
- **The others keep their makers' colours**, also where one is under 4.5:1: who chooses Solarized wants Solarized. The
  list shows each with its colours.
- **Names** are the same in the list and in the settings file. A name that is not known: "Not found: using Graphite.", and the
  name is kept.

Columns 0 to 7 are black, red, green, yellow, blue, magenta, cyan, white; 8 to 15 the same, bright.

| Scheme | Background | Text | Cursor | Selection, and text on it | 0 to 7 | 8 to 15 |
| --- | --- | --- | --- | --- | --- | --- |
| Graphite dark | `#0d0f12` | `#d7dce4` | `#d7dce4` | `#203f5f` `#e6e9ef` | `#4a5361` `#f15e5f` `#36c888` `#feca6e` `#62a9ef` `#c792ea` `#4fc1d6` `#c9cfd8` | `#7a8394` `#ff8080` `#5fe0a4` `#ffe08a` `#8cc4ff` `#dbb2f7` `#7fd8e8` `#ffffff` |
| Graphite light | `#f8f9fb` | `#232831` | `#232831` | `#bfd2e6` `#232831` | `#232831` `#a11620` `#146c43` `#84550b` `#005db9` `#8a3aa8` `#0b6c80` `#565d6a` | `#3a414c` `#c0262f` `#0e7f4d` `#9a6400` `#1a6fd1` `#9c45bd` `#087e94` `#6b7381` |
| High contrast light | `#ffffff` | `#000000` | `#000000` | `#000000` `#ffffff` | `#000000` `#a11620` `#0b5232` `#663f00` `#004a94` `#6f2a8a` `#07525f` `#4a5361` | `#3a414c` `#a91c28` `#0c6340` `#754900` `#0055aa` `#7f3399` `#085f6e` `#4f5763` |
| High contrast dark | `#000000` | `#ffffff` | `#ffffff` | `#ffffff` `#000000` | `#767676` `#ff8080` `#36c888` `#feca6e` `#62a9ef` `#c792ea` `#4fc1d6` `#d9d9d9` | `#a6a6a6` `#ffa8a8` `#7cf0b6` `#ffe7a8` `#a8d2ff` `#e3c4fb` `#9be8f5` `#ffffff` |
| Solarized dark | `#002b36` | `#839496` | `#839496` | `#073642` `#93a1a1` | `#073642` `#dc322f` `#859900` `#b58900` `#268bd2` `#d33682` `#2aa198` `#eee8d5` | `#002b36` `#cb4b16` `#586e75` `#657b83` `#839496` `#6c71c4` `#93a1a1` `#fdf6e3` |
| Solarized light | `#fdf6e3` | `#657b83` | `#657b83` | `#eee8d5` `#586e75` | as Solarized dark | as Solarized dark |
| Gruvbox dark | `#282828` | `#ebdbb2` | `#ebdbb2` | `#504945` `#ebdbb2` | `#282828` `#cc241d` `#98971a` `#d79921` `#458588` `#b16286` `#689d6a` `#a89984` | `#928374` `#fb4934` `#b8bb26` `#fabd2f` `#83a598` `#d3869b` `#8ec07c` `#ebdbb2` |
| Gruvbox light | `#fbf1c7` | `#3c3836` | `#3c3836` | `#ebdbb2` `#3c3836` | `#fbf1c7` `#cc241d` `#98971a` `#d79921` `#458588` `#b16286` `#689d6a` `#7c6f64` | `#928374` `#9d0006` `#79740e` `#b57614` `#076678` `#8f3f71` `#427b58` `#3c3836` |
| Nord | `#2e3440` | `#d8dee9` | `#d8dee9` | `#434c5e` `#d8dee9` | `#3b4252` `#bf616a` `#a3be8c` `#ebcb8b` `#81a1c1` `#b48ead` `#88c0d0` `#e5e9f0` | `#4c566a` `#bf616a` `#a3be8c` `#ebcb8b` `#81a1c1` `#b48ead` `#8fbcbb` `#eceff4` |
| Tango dark | `#2e3436` | `#d3d7cf` | `#d3d7cf` | `#555753` `#eeeeec` | `#2e3436` `#cc0000` `#4e9a06` `#c4a000` `#3465a4` `#75507b` `#06989a` `#d3d7cf` | `#555753` `#ef2929` `#8ae234` `#fce94f` `#729fcf` `#ad7fa8` `#34e2e2` `#eeeeec` |
| Tango light | `#eeeeec` | `#2e3436` | `#2e3436` | `#d3d7cf` `#2e3436` | as Tango dark | as Tango dark |

The contrasts of our four were worked out by hand; the test of the palettes has to confirm them.

**Where the values of the others come from**, each compared with the project's own file on 2027-01-02:

| Scheme | The project | Licence | Compared with |
| --- | --- | --- | --- |
| Solarized | Ethan Schoonover, <https://github.com/altercation/solarized> | MIT | the table in its README (the column "16/8"); the selection is ours, from its greys |
| Gruvbox | Pavel Pertsev, <https://github.com/morhetz/gruvbox> | MIT/X11, as its README says | the terminal colours of `colors/gruvbox.vim`, and the project's `gruvbox-contrib` for xresources (whose light background is an older one); the selection is ours |
| Nord | Sven Greb, <https://www.nordtheme.com> | MIT | `nordtheme/xresources`, `src/nord`. It has no light form |
| Tango | the Tango Desktop Project's palette | no licence of the palette itself was found; sixteen colour values | GNOME Terminal 3.38, `src/profile-editor.c`, background and text too; the selection is ours |

## Keyboard

The approved shortcuts (`shortcuts.png`):

| Group | Action | Keys |
| --- | --- | --- |
| Sessions | Quick connect or search | Ctrl+Shift+K |
| | Open a connection in a new tab | Ctrl+Shift+T |
| | Close the tab | Ctrl+Shift+W |
| | Next / previous tab | Ctrl+Page Down / Ctrl+Page Up |
| | Split beside | Ctrl+Shift+D |
| | Find in the output | Ctrl+Shift+F |
| | Copy / paste | Ctrl+Shift+C / Ctrl+Shift+V |
| | Reconnect | Ctrl+Shift+R |
| Remote screens | Full screen / leave it | F11 / Ctrl+Alt+Enter |
| | Send Ctrl+Alt+Del | Ctrl+Alt+End |
| | Let go of the keyboard | Right Ctrl |
| | Fit to the window | Ctrl+Shift+0 |
| Connection list | Open / edit | Enter / Alt+Enter |
| | New connection | Ctrl+N |
| | Rename / delete with undo / undo | F2 / Delete / Ctrl+Z |
| | Filter | Ctrl+F |
| | Lock the vault | Ctrl+Shift+L |
| | Settings / this list | Ctrl+, / Ctrl+Shift+? |
| Files (2027-01-02) | Download | Ctrl+Enter |
| | Upload | Ctrl+U |
| | New folder | Ctrl+Shift+N |
| | Rename / permissions / delete | F2 / Alt+Enter / Delete |
| | Copy the path / read again | Ctrl+C / F5 |
| | Show hidden files | Ctrl+H |

The connection-list keys without Shift work only while the list has the focus, never while a
session has it. The keys of Files work only while its list has the focus, never in the terminal beside it.

## Words

- English only, sentence case, no full stop on labels and buttons.
- Buttons say what they do ("Trust and connect", "Replace key and connect"), never "OK".
- Names of connections, hosts, files and users are shown as they are, in plain text.
- Times are relative when recent ("checked 8 s ago", "6 h left") and absolute otherwise.
