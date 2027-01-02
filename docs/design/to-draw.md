# Screens to draw for 1.0.0

How every screen that is not drawn yet works, so that all of them can be drawn at once and shown to the
owner (2027-01-02). **Approved by the owner on 2027-01-02, before the pictures were finished**: the design,
the recommendation of each of the ten choices below, and the two uses of the network ("Check for a new
version", Cisco's H.264 decoder). The owner is shown the pictures when they are done and may still change them.
Then the decisions go into `docs/DESIGN.md` and this file is deleted.

Contents: [the boards](#the-boards) · [for the owner](#for-the-owner) · [rules for every board](#rules-for-every-board) ·
[A import](#a-import) · [B permission and credentials](#b-permission-and-credentials-when-connecting) ·
[C HashiCorp Vault](#c-hashicorp-vault-and-the-credential-picker) · [D settings](#d-settings) ·
[E editors](#e-editors) · [F remote screens](#f-remote-screens) · [G Windows and macOS](#g-the-window-on-windows-and-macos) ·
[H security key](#h-the-security-key) · [I found on the way](#i-found-on-the-way) ·
[what is missing underneath](#what-is-missing-underneath)

## The boards

A **screen** is one 1280×800 picture of the window. A **sheet** shows several dialogs or menus at their real
size on `win`, 1280 wide and as high as needed, each with its name in `small` `muted` above it (the form of
`decisions.png`). Every board is drawn dark and light.

| | Board | Kind | Shows |
| --- | --- | --- | --- |
| A1 | `import-files` | screen | choosing files, a file that needs a password |
| A2 | `import-passwords` | screen | the passwords found and the names they are kept under |
| A3 | `import-notes` | screen | what was left out, changed and not carried |
| B1 | `approval` | screen | the question before a shared connection uses this computer |
| B2 | `approval-states` | sheet | the editor's card: off, allowed, changed since, cannot be allowed |
| B3 | `connect-questions` | sheet | credential for a new server, password, server's questions, key passphrase, locked vault |
| C1 | `vault-sign-in-methods` | sheet | signed-out card, LDAP, user name, token, refused address, failures |
| C2 | `credential-picker` | sheet | the "Sign in with" list and the HashiCorp Vault browser |
| D1 | `settings-sources-states` | sheet | naming, moving, reading, refused, the source's menu |
| D2 | `settings-sessions` | screen | connect timeout, reconnecting, files, remote screens, video decoder |
| D3 | `settings-terminal` | screen | the terminal's defaults with a preview |
| D4 | `settings-appearance` | screen | theme, contrast, size, movement |
| D5 | `settings-keyboard` | screen | the key that lets go, the system's shortcuts, the list |
| D6 | `settings-security` | screen | the vault, ways to open it, locking, isolation, what was allowed |
| D7 | `settings-allowed` | screen | everything allowed on this computer, with Withdraw |
| D8 | `settings-about` | screen | version, new version, licences |
| E1 | `editor-rdp-performance` | screen | RDP: picture and desktop effects |
| E2 | `editor-rdp-advanced` | screen | RDP: gateway sign-in, session, security |
| E3 | `editor-vnc` | screen | VNC: General |
| E4 | `editor-vnc-advanced` | screen | VNC: encryption, picture |
| E5 | `editor-pieces` | sheet | SSH key file choice, field errors, test results |
| F1 | `remote-menus` | sheet | Screen, Send keys, More menus of RDP and VNC; choosing monitors |
| F2 | `remote-full-screen` | screen | the bar with everything in it, and the keyboard's state |
| F3 | `remote-trust` | sheet | RDP and VNC certificates, VNC without encryption, video decoder |
| G1 | `window-windows` | screen | Windows 11 |
| G2 | `window-macos` | screen | macOS, menu bar and an open menu |
| G3 | `window-contrast` | sheet | high contrast, dark and light; a Windows contrast theme |
| G4 | `shortcuts-macos` | screen | the shortcut list on a Mac |
| H1 | `security-key` | sheet | adding a key, unlocking with it, every trouble |
| I1 | `session-questions` | sheet | paste review, file already there, closing with open sessions, a link |
| I2 | `session-panels` | sheet | tunnels, log, app menu, session menu, full tab strip |
| I3 | `session-stopped` | sheet | stopped by isolation, isolation missing, jump host missing, certificate limits |
| I4 | `credential-edit` | sheet | add, replace, encrypted export |
| I5 | `vault-trouble` | sheet | damaged, recovered, newer, open elsewhere |
| I6 | `folder-properties` | screen | a folder's name, notes and defaults |

35 boards, approved by the owner. These came afterwards (2027-01-02) and **the owner has not seen them yet**. How they
work and why is in `docs/DESIGN.md`, "Connecting, files and trust":

| | Board | Kind | Shows |
| --- | --- | --- | --- |
| J1 | `host-key-revoked` | screen | a withdrawn key |
| J2 | `known-hosts-damaged` | screen | our own file can't be read in places; Repair |
| J3 | `host-key-states` | sheet | the other forms of the host key's questions |
| J4 | `files-menu` | screen | the menu of a file beside the terminal |
| J5 | `files-states` | sheet | the Files pane's states, renaming, permissions, transfers |
| J6 | `delete-remote` | screen | deleting on a server |
| J7 | `ssh-states` | sheet | several hops, what a server said, a proxy command that can't run |
| J8 | `colour-schemes` | sheet | the terminal's colour schemes |
| J9 | `vault-copies` | sheet | older copies, a save nobody can confirm, the screen's lock |
| J10 | `tree-unreadable` | screen | what can't be read now |
| J11 | `file-dialog` | sheet | waiting for the system's file window |
| J12 | `host-key-announced` | screen | a new key that the server announced |
| J13 | `header-warnings` | sheet | the session header's warnings, wide and narrow |
| J14 | `isolation` | sheet | Check, what held, allowing weaker isolation |
| J15 | `vault-password` | sheet | checking the password, a forgotten one, turning on the keyring |

Changed with J12 to J15, for section 14 of `docs/SSH.md` and the vault: B1's `approval-questions`, B3, D2, D6, D7,
`settings-states`, H1, I3, I4, I5, J3, J5, J7, J9, `editor-advanced` and `editor-tunnels`. Where the descriptions below say
otherwise, `docs/DESIGN.md` holds.

Drawn again, with small changes: `host-key-new`, `host-key-changed`, `connecting`, `auth-failed`, `editor-tunnels`,
`editor-advanced`, `editor-terminal`, and of the 35 D3, D6 (with `settings-states`), H1 and I2. Names, keys and the focus
of all of them follow "What holds everywhere" below.

## For the owner

Each has a recommendation, which the boards draw. The alternative is one line.

1. **Settings gets one new page, Sessions** (D2), between HashiCorp Vault and Terminal. It holds the connect
   timeout, reconnecting, the Files defaults and remote screens, none of which has a place in the approved
   eight pages. *Alternative:* the connect timeout in Security, the rest spread over Terminal and Appearance.
2. **RDP and VNC picture quality is yours alone** (E1, E4), kept on this computer, because the line it depends
   on is where you sit. *Alternative:* saved in the connection for the whole team, as `.rdp` files do.
3. **A HashiCorp Vault address with `http://` is refused** unless the server is on this computer (C1), as the
   code and ARCHITECTURE 4.5 have it. *Alternative:* a warning with "Use it anyway"; the token would then
   cross the network readable.
4. **VNC without encryption asks once per server** (F3), with Cancel as the default. *Alternative:* connect at
   once and only say "not encrypted" in the header.
5. **A security key opens the vault alone, and must have a PIN** (H1), so a found key opens nothing.
   *Alternative:* a touch is enough, which is quicker.
6. **On a Mac, Asya Connect's keys are ⌘ alone** in terminals and everywhere outside a remote screen (G4).
   *Alternative:* ⌃⇧ as on the other systems, foreign to Mac users.
7. **On a Mac, Right ⌘ pressed alone lets go of the keyboard** (G4); everywhere the key can be changed (D5).
   *Alternative:* ⌃⌥ pressed together, as virtual machines do.
8. **On a Mac, ⌘C, ⌘V, ⌘X, ⌘A and ⌘Z act as Ctrl in a remote screen**, every other ⌘ as the Windows key; a switch
   in D5. *Alternative:* ⌘ is always the Windows key.
9. **Folders carry defaults** (user name, sign-in, jump host) that their connections take when they say nothing
   themselves (I6). ARCHITECTURE 3.1 plans it; the file format does not have it. *Alternative:* name and notes
   only.
10. **Every source except My connections counts as shared** in the words of the approval question (B1), also a folder on
    this disk, since it may be synced. Since 2027-01-02 the question itself is asked in every source for powers that the user
    did not type in the editor (DESIGN, "The approval card"). *Alternative:* only NFS and SMB shares count.

## Rules for every board

### Frames, taken from the approved pictures

| Frame | Measures |
| --- | --- |
| Settings | 1060×700, centred; header 56; page list 220 wide; page padding 28; page width 782 |
| Editor | 920×660, centred; header 56; page list 200; two columns 323 wide, 24 apart; footer 60 |
| Import | 960×680, centred; header 56; formats 240; content 674 wide; footer 60 |
| Question | 540 wide (560 with a list), padding 28×32, `title-m`, `body`, buttons at the end |
| Session card | 500 wide, `raised`, centred in the session area |

Fields are 30 high with the `faint` edge, a `small-strong` label 6 above and a `small` `muted` hint 6 below.
Groups are 16 apart. A card is `win` on `pane` with a `border` edge, radius 8, padding 16; a note card is
`seli` (`raised` on `term`) with a 16 px icon. All of these controls are on approved screens.

**Three small things are new**, drawn from existing tokens:

- **Field error** (E5): the edge becomes `neg`, and the hint is replaced by a sentence in `neg` with the warning
  triangle. Needed because no approved screen shows an invalid field.
- **Progress line** in dialogs: the transfer line of `sftp.png`, 3 px, `accent` on `border`.
- **Counted segment**: the segmented control of `editor-terminal.png` with a number in `muted` after the word
  ("Passwords 4").

Colours are new only for high contrast (G3), with the reason there.

### What holds everywhere, so it is not repeated

- **Narrow window.** The window is at least 640×400. A frame is never larger than the window less 24 on each
  side. Under 760 wide the page list becomes one list field above the page ("Page: Terminal"); under 820 two
  columns become one, left column first. What does not fit scrolls inside the frame; header and footer stay.
  A footer that does not fit puts its hint on a line above the buttons.
- **Long content.** Names are cut with "…" at the end, paths in the middle, and the whole text is in the tooltip
  and the accessible name. Fingerprints, commands and addresses that are being decided on are wrapped, never
  cut. Text from a server, a shared source or a file is plain (principle 7).
- **Keyboard.** Tab goes in reading order: page list, page from top to bottom and left to right, then the footer
  from left to right. A page list, a segmented control and a group of choices are one stop each; arrows move in
  them. Space turns a switch, Enter presses the default button, Escape is Cancel or Close. Focus starts on the
  first field, or where a board says so. When a dialog closes, the focus returns to what opened it.
- **A question about trust** puts the focus on the safe button, and ignores keys for the first 500 ms, so that
  Enter typed into a terminal never answers it.
- **Accessible names.** A field has its label; its hint and its error are the description. A switch is "label,
  switch, on". An icon button has the name given here. A status is said in words. A dialog has its title as
  name and its first paragraph as description.
- **Working.** A button that waits shows the ring of `vault-sign-in.png` before its words, keeps its width, and
  is unavailable; a screen reader hears the sentence beside it. Under 300 ms nothing is shown.
- **Settings apply at once**, with no Save button (as `vault-settings.png` says). A value that cannot be saved
  goes back, and the message says "The setting couldn't be saved. The disk may be full."
- **The system's store for keys** has its own name: "your desktop's keyring" on Linux, "Windows Credential
  Manager", "your Mac's Keychain". Written here as *the keyring*.

---

## A Import

Reached from the pane's import button, the empty window, Ctrl+I and quick connect. The frame and the format list
are `import.png`. Once a file is read, three segments appear above the list: **Connections 20 · Passwords 4 ·
Notes 11**. Connections is the approved table. Everything can be looked at before anything is written; one
button does it, and it can be undone.

Why segments and not steps: most imports need only the first page, and a wizard would put two empty pages
before the button.

### A1 `import-files`

**Purpose:** choose the file another program exported, and open it if it is protected.

**Layout.** Format "mRemoteNG" chosen. Content, from the top:

1. `title-s` "mRemoteNG", below it `small` the sentence of the format (table).
2. A drop area 674×132, radius 8, 1 px `faint` edge: the import icon 24, `ui` "Drop the file here", a button
   "Choose a file…".
3. After choosing: the area is replaced by a card, 56 high: file icon, `body-strong` `confCons.xml`, `small`
   "214 KB", a button "Choose another…".
4. Here the file is protected: below the card, label "File password", a password field 330 wide with a button
   "Open the file" beside it, hint "The password set in mRemoteNG for this file. It is used once and not kept."
5. "Import into", as approved, with its hint.

Footer: hint "Nothing is written until you press Import." · Cancel · Import (unavailable).

**Words by format**

| Format | Sentence | Chooser |
| --- | --- | --- |
| ~/.ssh/config | Read automatically, with the files it includes. | none; on Windows the list says `%USERPROFILE%\.ssh\config` |
| .rdp files | Choose one or more. Each file becomes one connection, named after it. | Choose files… |
| Remmina | Found in ~/.local/share/remmina. Its saved passwords open with remmina.pref from ~/.config/remmina. | Use this folder · Choose another folder… |
| mRemoteNG | Choose confCons.xml, or an export from mRemoteNG 1.75 or later. | Choose a file… |
| Remote Desktop Manager | Choose an .rdm or .json export, made without a master key. Passwords in it are usually encrypted and stay behind. | Choose a file… |
| CSV | The first line names the columns. Only "host" is required. **How a CSV file looks** (opens the guide) | Choose a file… |

On Windows and macOS Remmina's sentence is "Copy the remmina folder from your Linux computer and choose it."

**States**

- *Reading:* the card's second line is "Reading… 1,240 connections so far" with the progress line; the footer's
  Cancel stops it.
- *Wrong password:* the field error "This password doesn't open the file." The field is selected.
- *Cannot be read:* a note card with the warning triangle, and the choose button stays. The sentences are those
  of `ImportError`, each followed by what to do where there is something:
  "This is not an mRemoteNG connection file. Choose confCons.xml or an XML export." ·
  "The file is protected by a Windows account. Export it again from mRemoteNG with a password or without
  encryption." · "The file is larger than 16 MiB." · "The XML can't be read at line 41: the document is not well
  formed." · "The CSV has no "host" column. The first line names the columns."
- *Nothing in it:* "No connections in this file." and, if some were left out, "6 entries were left out." with a
  link to Notes.
- *`~/.ssh/config` missing:* "There is no ~/.ssh/config on this computer."
- *The helper stopped:* "Reading the file stopped unexpectedly. Nothing was imported." with Show log.

**Names.** Drop area: "Drop the file here, or choose a file". Card: "confCons.xml, 214 kilobytes".

### A2 `import-passwords`

**Purpose:** decide which passwords found in the file go into the vault, and under which names.

**Layout.** Segment Passwords chosen. Then:

1. Note card with the lock: "Passwords never go into a connection file. The ones you keep go into your vault, and
   the connections refer to them by name."
2. A table 674 wide, rows 44: check box 32 · **Keep as** (a field 220 wide, mono, in the row) · **For** (`ui`, with
   `small` under it) · **Used by**. Head row 32 with a check box for all.

| ✓ | Keep as | For | Used by |
| --- | --- | --- | --- |
| ✓ | `operator-imported` | Password · operator | 6 connections |
| ✓ | `gateway-imported` | Password · EXAMPLE\gw | 4 connections, gateway |
| ✓ | `id_ed25519` | Passphrase of ~/.ssh/id_ed25519 | 2 connections |
| ☐ | `kiosk-lobby` | Password, no user name | 1 connection |

3. `small`: "One you don't keep is forgotten, and its connections ask when they connect."
4. When the file was in clear text, a warning card: "This file holds passwords anyone can read. Delete it when the
   import is done."

Footer: hint "3 of 4 passwords will be kept." · Cancel · **Import 20 connections**.

All are ticked at first, since keeping them is why most people import. The password itself is never shown.

**States**

- *No passwords:* the segment is "Passwords 0" and the page says "No passwords were found in this file."
- *Vault locked:* the table stays; above it a card "Your vault is locked. Unlock it to keep passwords." with
  Unlock. Import with something ticked opens the unlock dialog first.
- *No vault yet:* "You have no vault yet." with Create a vault.
- *Name taken:* field error under the name: "You have a credential called "operator-imported"." Beside it the
  button "Use that one" (the connections then name the existing credential; the found password is forgotten).
- *Some could not be opened:* a line under the table: "3 more passwords couldn't be opened. Notes says why."
- *Long list:* the table scrolls, its head stays. At most 10 rows are visible.

**Names.** Check box: "Keep operator-imported". Field: "Name for the password of operator".

### A3 `import-notes`

**Purpose:** say plainly what did not come along.

**Layout.** Segment Notes chosen. A filter field and, at the right, a button "Copy all". Then three groups,
each with a `small-strong` heading and a count, rows with the item in `ui` and the reason in `small` `muted`;
a group shows five rows, then "Show 9 more".

- **Left out (4)**
  - `old-switch` · Telnet isn't supported.
  - `db-legacy` · It goes through "jump-old", which isn't in the file. A jump host is never skipped.
  - `printer` · It has no host.
  - `web-01` · You have it already, in Team › Production › Web. (link: Show)
- **Changed (3)**
  - `web (2)` · Called "web" in the file. The folder has one already.
  - `win-files` · Shared its drives. Asya Connect shares one folder, which you choose when connecting.
  - `build-01` · Runs a proxy command. It is switched off until you allow it in the connection.
- **Not carried (4)**
  - `win-jump` · Password: encrypted for one Windows account, which only that account can open.
  - `win-jump` · "alternate shell": commands are never imported.
  - 12 connections · "compression": Asya Connect has no such setting.
  - Whole file · Column "Cost centre" isn't read.

One setting missing from many connections is one row with a count, opened by its chevron.

**Empty:** "Everything in the file was taken."

**After the import.** The frame closes, the folder is opened and selected, and the message says
"20 connections were imported into Imported from mRemoteNG." with **Undo** and **Show notes**, for 8 seconds.
Undo removes the connections, the folders and the passwords kept with them. Show notes opens this page,
with "Close" alone in the footer; it stays available from the folder's menu as "Import notes…" until Asya Connect
closes. Names already taken in the target are numbered (DESIGN, Names), and say so here.

- *Writing:* the footer shows the progress line and "Writing 1,240 of 3,000…". Cancel removes what was written.
- *Failed half-way:* "The import stopped: the disk is full. Nothing was imported." What was written is removed.
- *Target offline or read-only:* not offered under "Import into", with the sentence of `move-to.png`.
- *Shared target:* under "Import into": "Everyone who can read the Team share will see these connections."

---

## B Permission and credentials when connecting

Order of the questions, each only when it applies: 1 may it use this computer (with the credential for this
server in the same dialog), 2 the vault is locked, 3 the server's key or certificate, 4 the password. Nothing
is sent to the server before 1, and no secret before 3. They appear over the connecting card, whose current
step says "Waiting for you".

### B1 `approval`

**Purpose:** let the user see what a shared connection would do with their computer, before it does it.

**Layout.** Question, 560 wide, over `connecting` for `web-02`:

- Circle 36 with the shield, `title-m` "**web-02 wants to use your computer**".
- `body`: "These settings come from the Team share, where others can change them. Allow them only if you know why
  they are there."
- A card listing one row per power: icon 16, `ui` sentence, `small` mono exact value, wrapped:
  - Runs a command on this computer · `nc -X connect -x proxy.example.internal:3128 %h %p`
  - Lets web-02 use the keys in your SSH agent while you are connected
  - Opens port 5432 on this computer, to `db-primary.example.internal:5432`
- Separator, then the credential when it is new for this server:
  "Sends your credential `team-deploy` to `web-02.example.internal`, port 22 (SSH)".
- `small`: "Asked again when one of these changes."
- Buttons: **Connect without them** (at the left, plain) · Cancel (focus) · **Allow and connect** (`accent`).

One dialog for powers and credential, because two in a row teach people to click through.

**The sentence of each power**

| Power | Sentence · value |
| --- | --- |
| jump | Goes through your connection *bastion-01* |
| proxy command | Runs a command on this computer · the command |
| key file | Reads a key file on this computer · `~/.ssh/id_ed25519` |
| agent | Lets *web-02* use the keys in your SSH agent while you are connected |
| X11 | Lets programs on *web-02* open windows here, and see what you type into them |
| local tunnel, loopback | Opens port 5432 on this computer, to `db…:5432` |
| local or SOCKS, other address | Opens port 1080 to **everyone on your network**, to anywhere *web-02* can reach |
| remote tunnel | Lets *web-02* reach `127.0.0.1:3000` on this computer |
| host-key alias | Takes the saved host key of `bastion` as proof for `web-02.example.internal` |
| known-hosts or revoked-keys file | Reads `~/team_known_hosts` to check the server |
| wider algorithms | Accepts older host key types · `ssh-rsa` |
| RDP folder | Shares a folder with *win-jump*: **Choose…** |
| RDP printers, smart cards, microphone | Shares your printers · Lets *win-jump* use your smart card · Lets *win-jump* hear your microphone |
| VNC clipboard | Shares your clipboard with *kiosk-lobby*, both ways |

Rows that reach into this computer (command, remote tunnel, everyone on your network) carry the warning triangle
in `warn` and come first.

**The folder row** has the chooser button; after it: `~/Shared/win-jump` and a segmented control *Read and change ·
Only read*. Without a folder, Allow is unavailable and its hint says "Choose the folder to share, or connect
without it." The folder is remembered on this computer only.

**States**

- *Connect without them* is there only when the connection can work without: not for a jump host, proxy command
  or key file, nor when a credential is part of the question. `small` then: "web-02 can't be reached without
  these."
- *Changed since allowed:* title "**What web-02 does on your computer has changed**"; changed rows carry the badge
  "New" or "Changed"; a changed value shows the old one under it, `small`: "Was: port 5432". Removed ones are not
  listed.
- *Only a credential:* title "**Send team-deploy to web-02?**", `body` "You haven't used this credential with
  web-02.example.internal, port 22. Whoever runs that server will receive it." For a key: "…will see its public
  key and can't copy the private one." Buttons Cancel (focus) · Send and connect.
- *From an import, in My connections:* "This command came with an import from ~/.ssh/config."
- *Many:* the card scrolls after eight rows; Allow is unavailable until its end was seen, and the hint says
  "Scroll down to see all 14."
- *From quick connect with `~/.ssh/config`:* "Your ~/.ssh/config runs a command for db."

**Keys.** Focus on Cancel. Tab: list (arrows scroll), Connect without them, Cancel, Allow. Accessible
description: the sentences, in order.

### B2 `approval-states`

**Purpose:** the editor's card after the decision. It sits where `editor-advanced.png` has it, and at the top of
RDP's and VNC's Advanced pages.

| State | Card |
| --- | --- |
| Off | as approved |
| Allowed | one line, 48 high, check mark `pos`: "Allowed on this computer on 22 December" · button **Withdraw**; `small`: "Runs the proxy command, forwards your SSH agent" |
| Changed since | warning triangle: "**Changed since you allowed it on 22 December**", the list with "New" and "Changed" badges, **Allow on this computer** |
| Edited, not saved | "Save first, then allow what you saved." Allow unavailable |
| In My connections | the same card (2027-01-02); what the user typed here is allowed by saving it, so the Off card shows only for what came otherwise, such as an import |
| Cannot be allowed | "Folder missing: ~/Shared/win-jump" · **Choose…** |

**Withdraw** acts at once: the card goes back to Off and the message says "web-02 may no longer use your computer."
with Undo. If a session is open: "The open session keeps what it has until it ends." Accessible name of the
button: "Withdraw what web-02 may do on this computer".

### B3 `connect-questions`

Questions 540 wide. Each has Cancel, which stops the connection and leaves the tab with "You stopped this
connection." and Try again.

**1 Password** (sign-in "Ask every time", or "Connect as someone else…")

- Title "**Sign in to win-jump**"; `body` "win-jump.example.internal, port 3389 · certificate checked".
- User name, Domain (RDP only), Password with the show button (eye, "Show the password").
- Check box "Keep it in my vault", off; on, it shows "Name" filled `win-jump` and, for a shared connection, the
  hint "Only you get it. The Team share keeps just the name."
- Cancel · **Connect**. Focus on the first empty field.
- *Refused:* the same dialog again with a note: "win-jump didn't accept this user name and password." Password
  emptied, focus there. After a third refusal nothing is asked again; the card of `auth-failed.png` is shown.
- *Expired (RDP):* "Your password has expired. Change it on a computer in the same domain, then sign in again."
- *VNC:* no user name unless the server asks; hint "Classic VNC uses only the first 8 characters."

**2 The server asks** (keyboard-interactive)

- Title "**web-01 asks you something**"; `small` "This text comes from the server."
- A card with the server's text, plain, mono, at most 8 lines, then scrolling.
- One field per question with the server's text as label: "Verification code:"; hidden unless the server says it
  may be seen. At most 8; then "web-01 asks too much at once." and the connection stops.
- Cancel · **Answer**. Answers are never kept.

**3 Key passphrase**

- Title "**Unlock your key**"; `body` "web-01 signs in with `~/.ssh/id_ed25519`, which has a passphrase."
- Passphrase; check box "Keep it in my vault".
- Cancel · **Unlock and connect**. *Wrong:* field error "This passphrase doesn't open the key."
- *Key missing:* no dialog but the failed step: "Your key ~/.ssh/id_ed25519 isn't there." with Edit connection.

**4 Vault locked** is `unlock.png` with the text "web-01 signs in with team-deploy, which is in your vault." and,
with a security key, the button "Use the security key" (H1).

**5 Signed out of HashiCorp Vault:** title "**Sign in to HashiCorp Vault first**"; `body` "web-01 takes its certificate
from vault.example.internal. Your sign-in there has ended." Cancel · **Sign in**. Then C1 or the browser, and the
connection goes on by itself.

**6 A credential name nobody set up** is `setup-name.png`, with Save and connect.

**7 The SSH agent is asked** (agent forwarding with "Ask each time"): "**web-01 wants to use your key**", "`ssh-ed25519
SHA256:7fQx…` · someone on web-01 is signing in somewhere else with it. If that isn't you, refuse." Refuse (focus)
· Use it once. Goes away after 30 s as a refusal.

---

## C HashiCorp Vault and the credential picker

### C1 `vault-sign-in-methods`

**Purpose:** sign in with something other than the browser, and say what is wrong when it fails.

**On the page** (`vault-settings.png`), 782 wide, the parts that change:

- *Signed out:* the card has the lock, "**Not signed in**", "Connections that use it ask you to sign in.",
  **Sign in** (`accent`).
- *Expiring:* `warn`: "Signed in as ops-user until 17:40", "Vault won't renew it again. Sign in before then to keep
  working." **Sign in again**
- *Cannot be reached:* triangle: "**vault.example.internal doesn't answer**", "You are still signed in. Trying again in
  30 seconds." **Try again**
- *Method fields:* OIDC: OIDC role · Sign-in path `oidc`. LDAP: User name · Sign-in path `ldap`. User name: User
  name · Sign-in path `userpass`. Token: no fields, "You paste the token when you sign in." The path's hint: "Where
  the method is mounted. Leave it if nobody told you otherwise."
- *Address:* field errors: "http:// would send your sign-in unencrypted. Use https://." · "The address must start with
  https://." · "Leave the user name and password out of the address."; for `http://localhost`: hint "Not encrypted,
  but it stays on this computer."
- *Server certificate* list: "Trusted by this system" · "Signed by a file I choose…". In the Flatpak the hint: "Your
  company's own authority may be unknown here. Then choose its file."
- *Check the connection*, beside the button: "Working: Vault answers and its certificate is trusted." or the reason.

**Sign-in dialog**, 500 wide:

- LDAP and user name: "**Sign in to HashiCorp Vault**", `small` mono the address; User name (filled), Password;
  `small` "The password is used once and not kept."; Cancel · **Sign in**.
- Token: field "Token", hidden; `small` "Kept only in *the keyring*. Sign out removes it and ends it at the
  server."; for a root token after the check, a warning card: "This is a root token. It can do everything. A
  token of your own is safer." **Use it** · Cancel (focus).
- OpenBao: the same words with "HashiCorp Vault" until the server was recognised; the name is not guessed.

**Failures**, as a note inside the dialog, what was typed stays except the password:

| What happened | Words |
| --- | --- |
| Wrong name or password | Vault didn't accept this user name and password. |
| Token refused | Vault doesn't know this token, or it has ended. |
| Second factor | Vault asks for a second factor, which Asya Connect can't give. Sign in with OIDC or a token. |
| Certificate unknown | This computer doesn't trust the server's certificate. If your company has its own authority, choose its file under Server certificate. |
| Certificate for another name, expired | The certificate is for another name. · The certificate expired on 2 December. |
| Sealed | Vault is sealed. Whoever runs it has to unseal it. |
| Redirected | The server sent us to another server, vault-2.example.internal. Use that address, or the load balancer's. |
| No answer | vault.example.internal didn't answer within 15 seconds. |
| No keyring | There is no *keyring* to keep the sign-in. It lasts until you close Asya Connect. |

**The browser way** (`vault-sign-in.png`) gains: *refused* "Your browser came back without a sign-in. The provider said:
access_denied."; *time ran out* "Nobody signed in within 5 minutes." Try again; *port taken* "Another program uses
port 8250, which the sign-in needs. Close it and try again."

Sign out acts at once. If Vault could not be told: "Signed out here. Vault didn't answer, so the token stays valid
there until 17:40."

### C2 `credential-picker`

**Purpose:** choose what a connection signs in with, by name.

**The list**, opened from a "Sign in with" field, as wide as the field (323), at most 360 high, `raised`:

- Search field "Find a credential" (focus).
- **My vault**: rows 44, name in mono, `small` "Password · operator".
- **HashiCorp Vault**: `prod-admin` · "Password · kv/ops/prod-admin".
- **Not set up here**: `db-readonly` · "Used in Team" with "Set it up".
- Separator; "Ask every time" · "New credential…" · "Choose in HashiCorp Vault…".

The current one has the selection and a check mark. *Locked vault:* "Your vault is locked" with Unlock; HashiCorp
Vault's rows stay. *No match:* `No credential matches "pro"` and "New credential "pro"…". *None yet:* "No credentials
yet". A kind that cannot be used (a key for RDP) is shown unavailable: "RDP needs a password".

**The browser**, question 620×520, "**Choose in HashiCorp Vault**":

- Path bar like `sftp.png`: `kv / ops /`; filter field.
- List: folders, then secrets, rows 30.
- At the right, 240 wide, for the chosen secret: "Password from" (list of field names, `password` chosen),
  "User name from" (`username`, or "None"), `small` "Version 7, saved 12 December". Values are never shown.
- "Name for it": `prod-admin`; hint "Connections use this name. It is yours and doesn't change Vault."
- Cancel · **Use this**.
- *Reading:* ring and "Reading kv/ops…". *May not list:* "You may not list this folder. If you know the path, type
  it." and the path bar becomes a field. *Deleted:* "The newest version was deleted." *Empty:* "Nothing here."
  *Signed out:* the signed-out card of C1.

**Keys.** List: type to search, Down to the rows, Enter takes, Escape closes. Browser: the keys of the Files list;
Backspace goes up. Names: "prod-admin, password, HashiCorp Vault".

---

## D Settings

The page list: Sources · Credentials · HashiCorp Vault · **Sessions** · Terminal · Appearance · Keyboard · Security ·
About. Ctrl+, opens the page that was open last.

### D1 `settings-sources-states`

**Purpose:** the source card's states that `settings.png` does not show. Cards 782 wide.

1. *Just added:* the name is a field, selected (`customer-b`); "Folder on this computer · 12 connections".
2. *Reading:* ring "Reading… 340 connections so far".
3. *Moving:* "Moving to ~/Documents/asya-connect… 31 of 46 files" with the progress line, **Cancel**; "You can open
   connections, not change them, until it is done."
4. *Move failed:* triangle "The move failed: the disk is full. Everything is still in the old folder." **Try again**
5. *Problems:* triangle "2 files couldn't be read" · **Show**: a list, path in mono and reason: "web-07.toml · Not
   valid at line 12", "db.toml · Written by a newer Asya Connect", "web-02 (copy).toml · Same id as web-02.toml".
6. *Refused,* a message: "That folder is inside Team, which is a source already."
7. *The menu:* Rename · Open folder · Use for new connections · Check now · — · Remove from Asya Connect.

**Remove** never deletes files: "Customer A was removed from the list. Its files are untouched." with Undo. With open
sessions they stay open. My connections cannot be removed while it is the only source: the item is unavailable,
"Asya Connect needs one source".

### D2 `settings-sessions`

**Purpose:** how every connection connects, and the defaults of files and remote screens.

Title "Sessions", `body` "For every connection. What you change in a connection goes before this." Two columns, 379
each.

Left:

- **Connecting**
  - "Wait for an answer": field 120 wide, `15`, suffix "seconds"; hint "From 5 to 120. Then the connection counts as
    failed." Error: "Choose 5 to 120 seconds."
  - Switch on "Reconnect when a connection is lost"; hint "Five tries, each after a longer pause."
  - Switch on "Ask before closing a window with open sessions".
- **Files**
  - "Save downloads in": Downloads (also "Ask every time", "Another folder…").
  - Switch off "Show hidden files"; hint "Names that start with a dot".
  - "When a file of that name is already there": Ask me · Keep both · Skip it (list).

Right:

- **Remote screens (RDP and VNC)**
  - "Picture": segmented *Automatic · Best · Least data*; hint "Automatic follows the speed of the line."
  - Switch on "Send the system's shortcuts to the remote screen"; hint "Alt+Tab, Super and others, while it has the
    keyboard. Right Ctrl lets go."
  - Switch on "Show the bar in full screen for two seconds".
- **Video decoder (H.264)**, a card: check mark "**Your graphics card decodes it**", "Intel · used for remote screens
  since it is there."

**The decoder card's states:** "**Cisco's decoder**, downloaded on 3 January" · **Remove**; "**Not installed**: screens use
another format, which needs more data." · **Get Cisco's decoder…** (F3); "Downloading… 0.6 of 1.1 MB"; "The download
failed: the file isn't the one Cisco signed. Nothing was installed."

Why the timeout is here: it is the first thing people look for after "didn't answer"; the card of
`unreachable.png` links to it in Show log.

### D3 `settings-terminal`

**Purpose:** the defaults the editor's "as in Settings" follows.

Title "Terminal", `body` "For every SSH connection that has no choice of its own." Top: a preview 782×132, `term`,
radius 8, five lines from `main.png` with prompt, colours, a selection and the cursor; it follows every change.
Then two columns with the fields of `editor-terminal.png`, same order and words, without "as in Settings":

Left: Font size (`13 px`) · Colours in light (`Graphite light`) · Colours in dark (`Graphite dark`) · Cursor with Blink ·
Scrollback `10,000 lines`.
Right: Bell · Copy text when I select it · Ask before pasting more than one line · a check list "Connections with
their own choice: 3" with **Show** (names, each with "Use these settings").

At the end: plain button "Back to the defaults" with Undo in the message.

- The hint under paste is the approved one. On Windows and macOS the hint under copy is "Off: Ctrl+Shift+C copies."
  (no middle-click), on macOS "Off: ⌘C copies."
- Switching the paste question off says at once in the message: "Pastes of several lines are no longer asked about."
  with Undo.
- *Scheme missing* (removed in an update): "Not found: using Graphite."
- Preview name: "Preview of the terminal", picture; not in the tab order.

### D4 `settings-appearance`

**Purpose:** light or dark, contrast, movement, size.

Title "Appearance".

- **Theme**: three choice cards 250×140, each with a small drawn window: *As the system · Light · Dark*. Under the
  first, `small`: "Now dark". Without a preference: "The system states none, so dark."
- **Contrast**: segmented *As the system · More*; hint "Stronger text and edges." On Windows with a contrast theme:
  "Windows uses the contrast theme Dusk. Asya Connect follows it." and both controls are unavailable.
- **Size**: list *As the system · 110 % · 125 % · 150 % · 175 % · 200 %*; hint "Terminal text has its own size, in
  Terminal." Applied after a 10-second message "Keep this size?" · Keep · Go back, as display settings do, since a
  wrong size can push the button out of reach.
- **Movement**: switch "Less movement", "as the system" until changed; hint "No sliding and no turning rings."
- **Connection list**: switch on "Show the protocol in front of each name".

### D5 `settings-keyboard`

**Purpose:** which keys Asya Connect keeps, and the one that gives the keyboard back.

Title "Keyboard", `body` "While a session has the focus, every key goes to it, except the ones below."

- Card **Remote screens**
  - "Let go of the keyboard with": list *Right Ctrl · Ctrl and Alt together · Scroll Lock · Pause*; macOS: *Right ⌘ ·
    ⌃ and ⌥ together*. Hint "Press and release it alone. Together with another key it goes to the remote side."
  - "Try it": a field 240 wide, "Press the key here" → check mark "That works" / "This keyboard sent Right Alt."
  - macOS only: switch on "⌘C, ⌘V, ⌘X, ⌘A and ⌘Z act as Ctrl"; hint "Every other ⌘ is the Windows key."
  - macOS, permission missing: warning card "macOS keeps ⌘Tab and ⌘Space until you allow Asya Connect under Privacy
    & Security › Accessibility." **Open System Settings**
  - Wayland desktop that refuses: "This desktop keeps its own shortcuts. They don't reach the remote screen."
  - Windows: `small` "Windows always keeps Ctrl+Alt+Del and Windows+L. Send keys has them."
- **Shortcuts**: the three groups of `shortcuts.png` as lists in two columns, scrolling; filter field "Find a
  shortcut". They are fixed in 1.0.0.

Why fixed: a shortcut of ours that is changed to Ctrl+W breaks every shell silently; the one key that hardware
may lack can be chosen.

### D6 `settings-security`

**Purpose:** how the vault opens and locks, and what protects the sessions.

Title "Security".

1. **Your vault** · `small` mono `~/.local/share/asya-connect/vault.asyc` · "23 credentials · saved today at 10:41".
   A card with rows of 56, separated:
   - *Password* · "Always works, and is the only way back if the others are lost." · **Change…**
   - *This computer* · "Opens by itself when you log in. The key is in *the keyring*." · switch
   - *Security key* · "None" or "Blue key, added on 3 January" with its menu (Rename, Remove) · **Add a key…**
   - *Older copies* · "3 copies, 412 KB. Each opens with the password it had then." · **Show** (`vault-copies`; only when
     there are some)
2. **Lock the vault**: list "After 15 minutes without use" (1, 5, 15, 30 minutes, 1 hour, Never) · switch on "When the
   screen locks or the computer sleeps", and under it whether that is heard (`vault-copies`). Hint "Open sessions keep
   running."
3. **Session isolation**: a card with the shield `pos`: "**Every session is locked in**", "A server that takes over its
   session can't reach your files, your vault or other sessions." · **Details**
4. **Allowed on this computer**: one card row: "3 connections, 7 credentials for servers, 41 server keys" · **Show**
   (D7)

**Change password**, 500 wide: Password now · New password with the strength of `welcome.png` · Repeat; note "Older
copies of the vault keep the old password. Afterwards you can see which, and delete them."; Cancel · **Change password**.
While it works (up to 3 s): "Encrypting again…". Done: "The vault password was changed."

**Turning "This computer" off or removing a key** asks for the vault password in the same small dialog: "Enter your
vault password to take this away", because the vault's key is replaced.

**States of isolation**

- *Cannot:* triangle `neg` "**Sessions can't start on this computer**", "The kernel has neither Landlock 4 nor user
  namespaces, so a session can't be locked in." · **Details** and a switch off "Allow weaker isolation"; turning it on
  asks: "**Allow weaker isolation?** A server that takes over its session could then reach your files. Every session
  will say so." Cancel (focus) · Allow it.
- *Weaker, allowed:* `warn` "**Sessions are only partly locked in**", "You allowed this on 3 January."
- *`ptrace_scope` 0:* an extra line, `warn`: "This system lets your programs look into each other. Set
  kernel.yama.ptrace_scope to 1 to stop that."
- *Details:* what is in force, as a list with check marks: "No files", "No connections of its own", "Only the system
  calls it needs", "No other processes", and the system's names in mono.
- macOS and Windows have no switch: there it always holds or nothing starts.

**Other states.** *Vault locked:* the rows are readable, their buttons unlock first. *No vault:* "You have no vault yet."
**Create a vault**. *No keyring:* the switch is unavailable, "This desktop has no keyring (Secret Service)." *The keyring
lost the key:* "The keyring no longer opens the vault." **Set it up again**.

### D7 `settings-allowed`

**Purpose:** see and take back every permission.

A page inside Security with a back button "Security". Segments **Connections 3 · Credentials 7 · Server keys 41 ·
Certificates 4**, a filter field, a table, rows 44:

- *Connections:* `web-02` · "Team › Production › Web" · "Runs a command, forwards your SSH agent" · 22 December ·
  Withdraw
- *Credentials:* `team-deploy` · "web-02.example.internal, port 22, SSH" · 22 December · Withdraw
- *Server keys:* `web-01.example.internal` · `ED25519 SHA256:7fQx…` · 2 December · Forget; above: "Keys in
  ~/.ssh/known_hosts are used too, and only read."
- *Certificates:* `win-jump.example.internal:3389` · `SHA256:4Lw9…` · 2 December · Forget

Withdraw and Forget act at once with Undo. Deleted connections show as "No longer there" in `muted`. Empty:
"Nothing allowed yet. Asya Connect asks when a shared connection needs it." Row buttons are named "Withdraw
team-deploy for web-02.example.internal". Several rows can be chosen with Shift and arrows; then "Withdraw 4".

### D8 `settings-about`

**Purpose:** which version this is, whether there is a newer one, and whose work is in it.

- The logo tile 56, `title-l` "Asya Connect", `ui` "Version 1.0.0", `small` "Free software under GPL-3.0-or-later.
  © The Asya Connect authors." The system line, mono: `Linux, Wayland · Qt 6.12 · Flatpak` with **Copy**.
- Card **New version**: `ui` "Asya Connect never looks by itself." · **Check for a new version**; `small` "Asks github.com,
  once, when you press it. GitHub sees your address on the internet, and nothing about you or your connections."
- Links as buttons: Guide · What changed · Report a problem · Source code (each with the "opens the browser" icon).
- **Made with**: list 260 wide with filter ("rustls 0.23", `small` "Apache-2.0, ISC, MIT") and beside it the whole
  licence text, mono `small`, scrolling, **Copy**. "Ubuntu Sans" and "Qt" first, then by name.

**States of the check:** *asking* ring "Asking GitHub…" · *newest* check mark "You have the newest version. Checked just
now." · *newer* "**Version 1.1.0 is out**, from 3 March." **What's new** · **Open the download page** (nothing is downloaded
or installed by Asya Connect; for Flatpak and packages `small`: "Install it the way you installed this one.") ·
*offline* "GitHub didn't answer. Are you online?" **Try again** · *refused* "GitHub takes no more questions from your
network for now. Try again in an hour." · *odd answer* "GitHub's answer couldn't be read." **Open the download page**

The result is not kept; after a restart the card is as at first.

---

## E Editors

### E1 `editor-rdp-performance`

**Purpose:** what the picture costs on a slow line.

Title "Performance", `small` "Yours alone: kept on this computer, not in the Team share."

Left:

- **Picture**, choice cards: *Automatic · as in Settings* "Follows the speed of the line" · *Best picture* "For a fast
  network" · *Least data* "For a slow or paid line: fewer colours, no effects".
- "Most pictures a second": list *As the server sends them · 30 · 15*.

Right:

- **What the remote desktop draws**, switches: Wallpaper on · Window contents while dragging on · Animations off ·
  Window shadows and see-through on. Hint "Smooth text is always on."
- "Changes take effect when you connect again."
- Info line: "Video: decoded by your graphics card" with the link "Settings › Sessions".

With *Least data* the four switches are off and unavailable: "Off with Least data". On the session's own menu the same
choices are made while connected (F1).

*Animations off:* movement costs the most data and adds nothing to see.

### E2 `editor-rdp-advanced`

**Purpose:** gateways, farms and servers that need something special.

Title "Advanced", `small` "For special cases. Saved in the connection."

Left:

- "Sign in to the gateway with": the picker; "The same as the connection". Without a gateway unavailable: "No gateway
  on General".
- "Gateway port" `443`.
- "Load balancing info": mono field, empty; hint "From the .rdp file of a Remote Desktop farm."
- "Keyboard layout": *As on this computer* or a layout.
- Switch off "Administrative session"; hint "For a server whose sessions are all taken. Needs administrator rights."
- Switch off "Insist on Network Level Authentication"; hint "Without it, a server that has none shows its own sign-in
  screen. The certificate is checked either way."

Right: the approval card (B2) · "**Also share**": switch off "Microphone", hint "win-jump hears this computer" · "The
folder it shares": `~/Shared/win-jump` **Choose…** and *Read and change · Only read*, `small` "Yours alone" ·
"Settings this version does not know".

### E3 `editor-vnc`

**Purpose:** a VNC connection's basic page; VNC selected in Protocol.

Page list: General · Advanced.

Left: Protocol · Name `kiosk-lobby` · Host and Port `5901` · User name (placeholder "Only if the server asks") · Sign
in with `kiosk-vnc · My vault` · Through a jump host `bastion-01`, hint "You → bastion-01 → kiosk-lobby. The SSH
connection encrypts it."

Right:

- **Screen**: segmented *Scale to window · Actual size*; switch off "View only", hint "You see it, and your keys and
  mouse stay here"; switch on "Let others stay connected", hint "Off: whoever is connected is sent away".
- **Share with the remote computer**: check box off "Clipboard", hint "Text only, both ways".
- **Encryption**, a card, one of:
  - shield `pos` "**Inside an SSH tunnel**", "Through bastion-01"
  - shield `pos` "**TLS, certificate pinned**", `SHA256:9Kd2…`, "On 2 December" · Forget
  - triangle `warn` "**Not encrypted**", "Anyone on the way can read the screen and your keys. A jump host encrypts it."
  - `muted` "**Not known yet**", "Asya Connect finds out when it connects."

A port under 100 typed by hand gets the hint "Did you mean display 1? That is port 5901." with "Use 5901".

### E4 `editor-vnc-advanced`

Title "Advanced".

Left, *saved in the connection*: switch off "Only connect when encrypted", hint "Stops instead of asking" ·
"Certificate authority": *Trusted by this system · A file I choose…* · "Settings this version does not know".

Right: the approval card when the clipboard is shared · **Yours alone**: "Picture" *Automatic · as in Settings · Best ·
Least data* · "Colours" *All · 256* · switch on "Draw the mouse pointer here", hint "Quicker to follow on a slow line".

### E5 `editor-pieces`

1. **The fifth way to sign in** on SSH's General page (the model has it, `editor.png` does not): a choice card after
   "Keys in my SSH agent": "**A key file on this computer**", `~/.ssh/id_ed25519`. Chosen, it opens a field and
   **Choose…**; hint "Only the path is saved. In a shared source, everyone needs a key at this path." A passphrase in
   the vault: "Its passphrase is in your vault".
2. **Field errors:** Name "Production has a connection called web-01." · Host "A host is a name like
   web-01.example.internal or an address like 192.0.2.7." · Port "1 to 65535." · Jump host "web-01 already goes
   through this one." A page with an error has the triangle at the end of its row in the page list, named "has a
   mistake". Save goes to the first error.
3. **Test connection**, beside the button: ring "Connecting…" · `pos` "Works: signed in as deploy in 0.8 s" · `neg`
   "Sign-in refused" with **Show** (the card of `auth-failed.png`) · "Not signed in: it asks every time". It uses what
   is on the screen, saves nothing and asks B1 first, without remembering the answer.
4. **Closing with changes:** no question; the message "Your changes to web-01 weren't saved." with **Go back to them**.
5. **Read-only source:** title "web-01", fields readable and not editable, note "Customer A is read-only. Duplicate it to
   another source to change it." Close alone in the footer.

---

## F Remote screens

The approved headers keep their buttons. Changes: "Fit to window" and "Scale to window" open a menu (chevron), and
"View only" says its state, "View only: off", like the clipboard beside it. Everything rare is in "…", so the
header stays as calm as it is.

### F1 `remote-menus`

Menus 270 or wider, rows 32, a check mark for what is on.

**Screen (RDP):** ✓ Fit to window, `small` "The remote desktop changes its size" · Scale to window · Actual size ·
Fixed size… · — · One monitor, this one ✓ · All monitors (3) · Choose monitors… · — · Full screen `F11`.
The button shows the choice: "Fit to window", "Scaled 75 %", "Actual size", "1920×1080".

**Screen (VNC):** ✓ Scale to window · Actual size · 50 % · 200 % · — · Full screen `F11`. Actual size larger than the
window scrolls when the pointer nears an edge; the scroll bars show meanwhile.

**Send keys:** Ctrl+Alt+Del `Ctrl Alt End` · Windows key · Windows+L (locks it) · Alt+Tab · Ctrl+Esc · Print Screen ·
Alt+F4 · — · Type the clipboard… With "Type the clipboard" long text asks first: "Type 2,140 characters into
win-jump?"; a password field there can't be pasted into otherwise.

**More (RDP):** Sound: here ✓ · Microphone: off · Shared folder: win-jump… · Printers: off · Smart cards: off · — ·
Picture ▸ (Automatic, Best, Least data) · — · Reconnect `Ctrl Shift R` · Show log · Edit connection… `Alt Enter` ·
Disconnect. A device that needs a new connection says so, `small`: "After reconnecting". Turning one on that is a
power asks B1 for that one.

**More (VNC):** View only · Picture ▸ · Refresh the screen · — · the same end.

**Choose monitors**, question 560: "**Which monitors does win-jump use?**" a drawing 496×200 of the monitors as they
stand, each a tile with its number, "2560×1440" and "Main"; a click turns it `sel` with a check mark. Under it "All" ·
Cancel · **Use 2 monitors**. They must touch: "Monitors 1 and 3 don't touch. Add 2." Kept on this computer. Monitor
unplugged later: message "A monitor is gone. win-jump now uses 2." Tiles are check boxes: "Monitor 2, 1920 by 1080,
right of monitor 1".

### F2 `remote-full-screen`

**Purpose:** the bar of `rdp-fullscreen.png` with what was missing, and where the keys go.

Bar 38 high, as approved: badge and name · **Monitors: 2 of 3** (only with several) · View only: off (VNC) · Send keys ·
Clipboard: on · More · pin · minimise (icon, "Back to the desktop") · Leave full screen `Ctrl Alt Enter`. Under 900
wide only name, Send keys, More, pin and Leave stay, the rest moves into More.

With several monitors the bar is on the monitor where the pointer touched the top; the others are bare.

**Where the keyboard is**, on the right of the status bar before the size:

- "Keyboard: win-jump · `Right Ctrl` lets go"
- "Keyboard: here · click the screen to send it"
- "View only · keys stay here"
- "Keyboard: win-jump, without the system's shortcuts"

In full screen the same sentence is a small `raised` label under the bar for 2 seconds when it changes. The first time
a remote screen takes the keyboard, the message says: "Keys now go to win-jump. Press Right Ctrl alone to get them
back." · **Got it**, and stays until pressed or until the key was used once. A screen reader says every change.

**When the session is lost in full screen:** full screen ends after the last picture was kept 2 seconds, and the banner of
`disconnected.png` is shown over it. Reconnecting does not go back to full screen by itself.

### F3 `remote-trust`

1. **A new certificate** (RDP, VNC with TLS, gateway), the form of `host-key-new.png`:
   "**First connection to win-jump**", "No authority this computer trusts vouches for `win-jump.example.internal`. That is
   usual inside a company. Compare this fingerprint with the one your administrator gave you."
   Card: "Certificate · SHA-256" the fingerprint, Copy; rows Issued to · Issued by · Valid until. `small` "On the server
   itself: certlm.msc › Remote Desktop › Certificates". Trust once, don't save · Cancel · **Trust and connect**.
   Extra lines in `warn`: "The certificate is for WIN-7F3, not for win-jump.example.internal." · "It expired on 2 December."
   A certificate an authority vouches for, with the right name, asks nothing.
2. **A changed certificate**, the form of `host-key-changed.png`: "**The certificate of win-jump has changed**", "Someone may be
   intercepting the connection, or the server made a new one. Asya Connect stopped before sending your password."
   Saved and offered side by side; Close (focus); the name typed to replace. If the new one is vouched for by a trusted
   authority: the line "The new one is signed by Example CA, which this computer trusts.", and still asked.
3. **VNC without encryption:** triangle, "**kiosk-lobby isn't encrypted**", "Anyone between you and
   kiosk-lobby.example.internal can see the screen and read what you type, your password there included." Buttons **Send it
   through SSH…** (opens the editor at the jump host) · Cancel (focus) · Connect anyway. `small` "Asked once for this
   server." The header then always says "not encrypted" with the open-shield in `warn`.
4. **The video decoder:** "**Get Cisco's video decoder?**", "win-jump can send its screen as H.264 video, which needs less
   data. Your graphics card can't decode it here. Cisco offers a decoder free of charge; it pays the patent fees.
   Without it everything works, with more data." Card: "OpenH264 Video Codec provided by Cisco Systems, Inc. · 1.1 MB ·
   from ciscobinary.openh264.org" · **Licence**. Not now (focus) · **Download**. Asked once; then only in D2. The size
   shown is the real file's; 1.1 MB is an example.
5. **The smart card's PIN**: asked by the remote screen itself; no dialog of ours.

---

## G The window on Windows and macOS

### G1 `window-windows`

**Purpose:** `main.png` on Windows 11.

- The tab strip is the title bar, 44 high. **The system's own buttons** stand at the right edge, flush with the top,
  each 46 wide, drawn by Windows; the strip keeps the space the system reports (Qt's
  `ExpandedClientAreaHint`, `safeAreaMargins`). Holding the pointer over Maximise shows Windows' snap layouts.
  Close turns red as everywhere on Windows.
- Corner radius, shadow and 1 px edge are the system's. Right click on the strip opens the window's system menu, as
  does Alt+Space.
- The rest is `main.png`: pane button, tabs, +, quick connect, lock, ≡. A 12 px gap separates ≡ from the system's
  buttons instead of the line.
- Status bar: "HashiCorp Vault: signed in, 6 h left" as before. Paths are written the Windows way:
  `C:\Users\me\AppData\Local\Asya Connect\connections`.
- Keys: as on Linux.
- *Not maximised and narrow:* tabs shrink first (I2), then the quick connect field becomes its icon.

Why the system's buttons and not ours: snap layouts, touch and contrast themes come with them, and the owner asked for
them.

### G2 `window-macos`

**Purpose:** `main.png` on a Mac, with the menu bar above it and the Session menu open.

- The system's three buttons at the left, centred in the 44 px strip, at the system's distance. The pane button follows
  16 after them (x 84), then the tabs. At the right end: quick connect with `⌘K` and the lock. **No ≡ and no buttons at
  the right**: the menu bar has all of it. In full screen the three buttons go and the strip starts at the left edge.
- Double-click on the strip does what System Settings says (fill or minimise). Corner radius and shadow are the
  system's.
- Closing the window quits Asya Connect, after the question of I1 when sessions are open: it has one window, and a
  program left running without one would hide open sessions.

**Menus** (sentence case as everywhere in the app; the items macOS adds keep their own words):

| Menu | Items |
| --- | --- |
| Asya Connect | About Asya Connect · Check for a new version… · — · Settings… ⌘, · Lock the vault ⌘L · — · Services, Hide ⌘H, Hide others ⌥⌘H, Show all (the system's) · — · Quit Asya Connect ⌘Q |
| File | New connection… ⌘N · New folder ⇧⌘N · Open a connection… ⌘T · Quick connect… ⌘K · — · Import connections… ⌘I · — · Close tab ⌘W |
| Edit | Undo ⌘Z · — · Cut ⌘X · Copy ⌘C · Paste ⌘V · Select all ⌘A · — · Find ⌘F · — · Rename F2 · Duplicate ⌘D · Edit connection… ⌥⏎ · Delete ⌘⌫ |
| View | Hide connection list ⌥⌘S · Files ⇧⌘E · Tunnels ⇧⌘U · Split beside ⇧⌘D · — · Fit to window ⌘0 · Bigger text ⌘+ · Smaller text ⌘− · — · Enter full screen ⌃⌘F |
| Session | Reconnect ⌘R · Disconnect · — · Send Ctrl+Alt+Del ⌃⌥⌘⌫ · Send keys ▸ · — · ✓ Share the clipboard · View only · Sound · Shared folder… · Monitors ▸ · — · Show log |
| Window | Minimise ⌘M · Zoom · — · Previous tab ⇧⌘[ · Next tab ⇧⌘] · — · the open tabs, with their state in words |
| Help | Search · Guide · Keyboard shortcuts ⌘/ · Report a problem |

Items that do not apply are unavailable, never missing. While a remote screen has the keyboard the menu bar works with
the mouse; its keys go to the remote side.

### G3 `window-contrast`

**Purpose:** the app for people who asked their system for more contrast.

Three windows 600×380 (the left half of `main.png` with a dialog): more contrast dark, more contrast light, Windows'
theme "Night sky".

**New colours, and why:** the approved palette meets AA; people who ask for more contrast expect AAA (7:1 for text, 4.5:1
for edges and marks), which these tokens miss. Most of the new values are existing tokens moved one step; only the
values in bold are new.

| Token | More contrast, dark | More contrast, light |
| --- | --- | --- |
| `win` `pane` `raised` `term` | **`#000000`** | `#ffffff` |
| `text` `tfg` | `#ffffff` | **`#000000`** |
| `soft` | `#ffffff` | `#232831` |
| `muted` | `#c9cfd8` | `#3a414c` |
| `faint` `border` `bstrong` | `#9aa3b2` | `#565d6a` |
| `accent` · `on` | `#62a9ef` · `#000000` | **`#004a94`** · `#ffffff` |
| `sel` `seli` | `#203f5f` | `#bfd2e6` |
| `pos` `warn` `neg` | `#36c888` · `#feca6e` · **`#ff8080`** | **`#0b5232`** · **`#663f00`** · `#a11620` |

By hand calculation the lowest text pair is `neg` in light, 7.9:1; the token test has to confirm all of them.
Besides: every selection gets a 1 px `accent` edge, the focus ring is 3 px, dialogs have a 2 px `bstrong` edge and the
scrim is one layer of 60 % black, panes are told apart by lines, not by shade.

**A Windows contrast theme** replaces every colour: surfaces `Window`, text `WindowText`, edges `WindowText`, selection and
primary button `Highlight` with `HighlightText`, other buttons `ButtonFace` and `ButtonText`, unavailable `GrayText`,
links `Hotlight`. `pos`, `warn` and `neg` become `WindowText`; the marks' shapes and the words carry the meaning
(principle 2). The terminal has schemes of its own for it, "High contrast dark" and "High contrast light".
Followed live.

Used when Linux' portal says high contrast, macOS "Increase contrast", Windows a contrast theme, or D4 "More".

### G4 `shortcuts-macos`

`shortcuts.png` with the Mac's keys. Info card: "In a terminal, ⌘ belongs to Asya Connect and every other key goes to the
server. In a remote screen every key goes there, ⌘ too. Press Right ⌘ alone to get the keyboard back."

| Action | Linux, Windows | macOS |
| --- | --- | --- |
| Quick connect or search | Ctrl Shift K | ⌘K |
| Open a connection in a new tab | Ctrl Shift T | ⌘T |
| Close the tab | Ctrl Shift W | ⌘W |
| Next · previous tab | Ctrl Page Down · Up | ⇧⌘] · ⇧⌘[ |
| Split beside | Ctrl Shift D | ⇧⌘D |
| Find in the output | Ctrl Shift F | ⌘F |
| Copy · paste | Ctrl Shift C · V | ⌘C · ⌘V |
| Reconnect | Ctrl Shift R | ⌘R |
| Full screen · leave it | F11 · Ctrl Alt Enter | ⌃⌘F for both |
| Send Ctrl+Alt+Del | Ctrl Alt End | ⌃⌥⌘⌫ |
| Let go of the keyboard | Right Ctrl | Right ⌘ |
| Fit to the window | Ctrl Shift 0 | ⌘0 |
| Open · edit | Enter · Alt Enter | ⏎ · ⌥⏎ |
| New connection | Ctrl N | ⌘N |
| Rename · delete · undo | F2 · Delete · Ctrl Z | F2 · ⌘⌫ · ⌘Z |
| Duplicate | Ctrl D | ⌘D |
| Filter | Ctrl F | ⌘F |
| Lock the vault | Ctrl Shift L | ⌘L |
| Settings · this list | Ctrl , · Ctrl Shift ? | ⌘, · ⌘/ |

Reasons: ⌘ never reaches a terminal program, so the app can have it without taking anything from bash or vim, as
Terminal and iTerm do. Ctrl stays whole for the server. Split is ⇧⌘D because ⌘D is the Mac's Duplicate. F11 is Show
Desktop on a Mac. In a remote screen only three keys are kept: Right ⌘ alone, ⌃⌘F and ⌃⌥⌘⌫. ⌘K clears the screen in
Terminal; here it is quick connect, as in most newer Mac apps.

---

## H The security key

### H1 `security-key`

**Purpose:** add a FIDO2 key that opens the vault, and use it. Questions 500 wide, each with the key drawing 24 in the
circle of `unlock.png`.

**Adding** (D6, Add a key…):

1. "**Add a security key**", "It opens the vault instead of the password. The password keeps working, so a lost key locks
   nobody out." Vault password · Name `Blue key` · Cancel · **Continue**
2. Only while no key is in: "**Put in your security key**" ring "Waiting for the key · 60 seconds" · Cancel. Only with several
   in: "**Touch the key you want**", "Several keys are in this computer."
3. "**Enter the key's PIN**" field PIN (hidden) · `small` "The PIN of the key itself. Asya Connect doesn't keep it." ·
   Cancel · **Continue**
4. "**Touch your key**", "It makes an entry for this vault. One more touch follows."
5. "**Touch it once more**", "So the key can make the secret that opens the vault."
6. Message: "Blue key now opens the vault. Keep a second key somewhere safe." · **Add another**

**Unlocking:** `unlock.png` with, under the password, a separator and the row "Use the security key" (button). If a key is
already in the computer, its PIN is asked at once ("**Enter the key's PIN**"), then "**Touch Blue key to unlock**", both with
"Use the password" as the plain button. Not on Windows, which doesn't say whether a key is in: there the button begins. Enter in the password field always unlocks with the password.

**SSH keys on a security key** (`sk-…`), in the connecting card, the current step: "**Touch your key to sign in to web-01**" ring
`small` "Only if you started this connection." With a PIN: the PIN question above. Out of front, a desktop notification:
"A connection waits for your security key."

| Trouble | Words |
| --- | --- |
| None found | No key found. Put it in, or try another port. |
| Another key | This is not a key that opens this vault. |
| Not capable | This key can't open a vault: it lacks "hmac-secret". Keys made for FIDO2 usually have it. |
| No PIN | This key has no PIN. Set one first, then add it. **How** |
| PIN must be changed | This key wants a new PIN before it does anything else. **How** |
| PIN too short | This PIN is too short. It has at least 4 characters. No try was lost. |
| Wrong PIN | The PIN is wrong. 5 tries left, then the key locks itself. |
| Three wrong in a row | Take the key out and put it in again before the next try. |
| Key locked | The key has locked itself. Only a reset opens it, which erases what is on it. Use your password. |
| No touch | Nobody touched the key. **Try again** |
| Taken out | The key was taken out. Put it in again. |
| No right to use it (Linux) | This computer doesn't let you use the key. The guide says which udev rule is missing. **Open the guide** |
| Refused on the key | You refused on the key. **Try again** |
| In use | Another program is using the key. Close it and try again. |
| Full | The key has no room left. Remove something from it with its maker's program. |
| An old Windows | This Windows can't get a secret from a security key. Windows 11 with its updates can. |
| Added already | Blue key opens this vault already. On Windows, which doesn't say which: This key opens this vault already. |

**Windows:** Windows shows its own windows for PIN and touch. Ours stays behind them with "Follow Windows' window." and
Cancel; the steps 2 to 5 are then one. **macOS and Linux:** ours, as drawn.

Names: the waiting line is announced once, then every 15 seconds; "Touch" steps have the focus on Cancel. The PIN
field has the tries left in its description.

---

## I Found on the way

Needed by 1.0.0, drawn nowhere. All are specified below and have a board.

| What | Board |
| --- | --- |
| Paste review (ARCHITECTURE 4.4 always shows it) | I1 |
| The question when a file is already there (DESIGN, Files page) | I1 |
| Closing the window or a tab with sessions or transfers running | I1 |
| `ssh://`, `rdp://`, `vnc://` links: the connect dialog | I1 |
| The Tunnels panel of a session | I2 |
| Show log | I2 |
| The ≡ menu, the session's "…" menu, a tab's menu | I2 |
| More tabs than fit, a bell on a tab | I2 |
| A session stopped by its isolation, weaker isolation in the header | I3 |
| Missing jump host, a certificate with limits | I3 |
| Add, replace and export a credential | I4 |
| A damaged, newer or already open vault | I5 |
| A folder's properties | I6 |
| Notifications' words | below |

### I1 `session-questions`

**Paste review**, 640 wide: "**Paste 14 lines into web-01?**" `body` the reason, one of: "Each line runs as soon as it is
pasted." · "It is longer than 5 KiB." · "It holds characters you can't see. They are marked." · "Part of it was hidden where
you copied it. It is marked." · "Control characters were taken out." A card, mono, at most 12 lines then scrolling, marks
as boxed names (`U+202E`) in `warn`. Check box "Join into one line" (off). Left: link "Don't ask about several lines again",
only when that is the only reason. Cancel (focus) · **Paste**.

**A file is already there**, 560: "**report.pdf is already in Downloads**" two cards side by side: *There now* and *From web-01*,
each with size and date, "Newer" on the newer one. Check box "Do the same for the other 11". Skip it · **Keep both** (focus)
· Replace (`neg`). The same for uploads, with "Already on web-01".

**Closing with sessions**, 500: "**Close Asya Connect?**" "3 sessions are open and 1 file is being sent." list of up to five,
"and 2 more". Check box "Don't ask again". Cancel (focus) · **Close all**. Closing one tab asks only while a file is being
sent or a tunnel is in use: "**Stop sending release-2026.12.tar.gz?**" Keep sending · Stop and close.

**A link**, 540: "**A link wants to open a connection**" "Something outside Asya Connect asked for this. Connect only if you
expected it." Protocol, Host, Port, User as editable fields. If known: "You have web-01 for this address." · **Open web-01**.
Left "Save as a connection…" · Cancel (focus) · Connect. A password in the link is thrown away: "The link held a password.
It was ignored." Bad link: message "That link isn't a connection Asya Connect understands." Another link while one is open
waits; at most three, the rest are dropped with a message.

### I2 `session-panels`

**Tunnels**, a panel under its header button, 420 wide: rows 48 with mark, `127.0.0.1:5432 → db-primary…:5432`,
description, "2 connections · 1.4 MB", and a switch. States: `pos` "Open" · `muted` "Off" · `warn` "Port 5432 is taken by
another program." **Use 5433** · `neg` "web-01 refused to open port 9000." Not allowed: "Off until you allow it" · **Allow…**
End: "Add a tunnel…" · "Edit in the connection…". Empty: "No tunnels. A tunnel lets a program here reach something web-01
can reach." On the header: "Tunnels 2". An added tunnel lasts for the session; its row has "Save in the connection".

**Log**, 820×560: "**Log of web-01**" mono `small` lines `10:41:07  Host key matches the saved one`, the failing one with the
triangle; segment *Plain · Everything*; filter. `small` "No passwords, keys or session content are in it. Host and user names
are." Copy · Save as… · **Close**. New lines follow while the end is in view.

**≡ menu:** New connection… `Ctrl N` · New folder · Import connections… `Ctrl I` · — · Connection list ✓ · — · Settings…
`Ctrl ,` · Keyboard shortcuts `Ctrl Shift ?` · Guide · About Asya Connect · — · Quit.

**SSH "…" menu:** Copy everything · Save the output… · Clear scrollback · — · Duplicate session · Connect as someone else… ·
Reconnect · — · Show log · Edit connection… · Disconnect. **Tab menu:** Duplicate session · Move to a split · Reconnect · — ·
Close · Close the others · Close the lost ones.

**Many tabs:** they shrink from 176 to 110, then the strip scrolls with the wheel, arrows at both ends, and a button
"All tabs (14)" lists them with their state. A bell is a small bell before the name, named "rang"; a lost session keeps its
triangle. Ctrl+Page Down goes past the edge.

**Folder and source in the pane:** a folder's menu gains New connection here…, New folder, Open all (12) (over 10 asks),
Properties…, Import notes….

### I3 `session-stopped`

Session cards, 500 wide, with Show log, Edit connection, and the main button last.

- "**Asya Connect stopped web-01**" triangle `neg`. "Its process tried something a session may never do. The server may have
  been trying to break in, or there is a mistake in Asya Connect. Your other sessions are not affected." Show log · Report a
  problem · Close tab (focus). It does not reconnect by itself.
- "**web-01 ended unexpectedly**" "Its process stopped. Your other sessions go on." · **Reconnect**
- "**Sessions can't start on this computer**" "Asya Connect can't lock a session in here, so it doesn't open one." · **Why, and
  what to do** (D6)
- Weaker isolation in the header: `warn` shield and "· partly isolated", with the tooltip "You allowed weaker isolation in
  Settings › Security."
- "**web-02's jump host is missing**" "bastion-02 is in no source now." · **Choose another**
- "**The certificate comes with limits**", a question: "Vault signed it, and the server will apply these: Runs only `backup.sh` ·
  Only from 192.0.2.0/24." Cancel · **Connect**. Shown once per set of limits.
- "**web-01 asks for another sign-in**": "It takes a key or a certificate, no password." · **Edit connection**

### I4 `credential-edit`

Questions 560 wide over Settings › Credentials.

- "**Add a credential**": Kind, segmented *Password · SSH key · Key passphrase · Token*; Name (mono); User name, hint "Used when
  a connection gives none"; then by kind: Password with show and **Make one** (20 characters, shown once in the field) · Key:
  **Choose a file…** or **Paste**, then "ED25519 `SHA256:7fQx…`", Passphrase · Key file and Passphrase · Token. Notes. Cancel ·
  **Save**. Errors: "You have a credential called team-deploy." · "This isn't a private key. Did you choose the .pub file?" ·
  "This passphrase doesn't open the key."
- "**Replace the key of team-deploy**": the same key part; note "14 connections use it. Put the new public key on their servers
  first." Cancel · **Replace**.
- "**Export credentials**": chosen ones with check boxes; Password for the file, Repeat, strength; note "Whoever has the file and
  this password has these credentials."; Cancel · **Save the file…**. Import of such a file is a row in the import list:
  "Asya Connect credentials".
- **Delete** acts at once with Undo; "14 connections now ask when they connect."
- **HashiCorp Vault kinds** have "Path" with **Choose…** (C2) in place of the secret.
- **Show** on a private key asks for the vault password first, once in 5 minutes.

### I5 `vault-trouble`

In place of `unlock.png`, 540 wide:

- *Recovered:* "**Your vault was damaged and has been restored**" "The copy from today, 10:12, was opened. Changes after that are
  lost: look at what you added last. The damaged file is kept." **Show the file** · **Go on**
- *Damaged, no copy:* `neg` "**Your vault can't be read**" "The file is damaged, and so is its copy. If you have a backup, put it
  back at `~/.local/share/asya-connect/vault.asyc`. Your connections are not affected." Open folder · **Go on without the
  vault** · Start a new vault… (keeps the old files)
- *Newer:* "**This vault was saved by a newer Asya Connect**" "Update Asya Connect to open it. Nothing was changed." About ·
  **Go on without the vault**
- *In use:* "**Your vault is open elsewhere**" "Another Asya Connect of yours has it open, perhaps in another session." **Try again**
- *Changed on disk*, when saving: "**The vault file was changed by something else**" "Your last change isn't saved. A sync program
  may have put an older file there." **Open what is there** · Save mine over it (`neg`) · Cancel (focus)
- *Folder not private:* "Others can write to the vault's folder. Make it yours alone." mono `chmod 700 …` **Copy** · Try again
- *Too little memory:* "Opening the vault needs 256 MB of free memory; 140 MB are free. Close something and try again."
- *Local notes lost*, a message once: "What was kept about recent connections was damaged and starts anew. Shared connections
  will ask again before they use your computer."

### I6 `folder-properties`

**Purpose:** a folder's name, note and what its connections take from it. Frame of the editor, without a page list, 560 wide.

"**Properties of Production**" · `small` "Team › Production". Name · Notes (3 lines) · separator · **For connections that don't say
otherwise**: User name `deploy` · Sign in with `team-deploy` · Through a jump host `bastion-01`; each with "as in Team" as its
first entry. `small` "38 connections in this folder; 31 take something from it." Footer: "Saved as folder.toml in the Team
share." Cancel · **Save**.

In the connection editor such a field is empty with the placeholder "deploy, from Production". A change that reaches
connections with powers makes them ask again (B1), and the footer says "4 connections will ask before they use your
computer." Read-only source: as E5. Someone else changed it: `conflict.png`.

### Notifications

Only while Asya Connect is not in front; names, never server text. A press opens the tab.

- "web-01: connection lost" · "Trying again." / "Gave up after 5 tries."
- "release-2026.12.tar.gz was sent" · "To web-01." / "3 files arrived" · "In Downloads."
- "HashiCorp Vault: sign-in ends in 10 minutes" · "Sign in again to keep working."
- "A connection waits for you" (any question while not in front)

---

## What is missing underneath

What these screens need and the code or the documents do not have (read 2027-01-02; other agents may be adding some).

**Documents that say otherwise**

1. ARCHITECTURE 9 says "no update checks", and no network besides the user's servers; D8 asks GitHub when pressed, F3
   downloads Cisco's decoder after consent. The sentence, the threat model and CLAUDE.md's "never phones home" need the
   two named exceptions, and each needs a confined helper that speaks HTTPS (the `vault-client` role only speaks Vault).
2. `vault-settings.png` and `connecting.png` show certificates valid for 1 hour; ARCHITECTURE 4.5 has 10 minutes as the
   default. The field is then "10 minutes" at first.
3. `editor-advanced.png` and DESIGN have SSH's host-key and keep-alive fields; the model does not (next list).

**Model and source format**

4. SSH: `terminal_type`, `start_folder`, `keep_alive` and its count, `host_key_alias`, known-hosts files, `revoked_host_keys`,
   host-key and CA algorithm lists; the last four as powers in the digest.
5. RDP: `load_balance_info`, `admin_session`, `require_nla`, `keyboard_layout`, `share_microphone` (a power).
6. VNC: `shared_session`, `require_encryption`, certificate authority file.
7. Folder defaults (user, credential or sign-in, jump) and where a value came from.
8. What makes a source "shared" for the approval, and where an imported proxy command in My connections is remembered as not
   typed by the user.

**Local state** (`crates/state`)

9. Overrides for RDP and VNC: picture, frame limit, desktop effects, colours, pointer, monitors, shared folder with read-only.
10. Listing all approvals and all allowed credentials (today one connection, or one credential name, at a time); what the approved powers were, to show
    "Changed" and "Was": only the digest is kept.
11. VNC servers allowed without encryption; certificate limits already seen; "asked once" marks (decoder, keyboard message).

**Settings and credentials**

12. There is no settings store yet for `settings.toml`, which D2 to D6 need.
13. `crates/credentials` does not exist: a name that points to a HashiCorp Vault path with its fields, or to "ask every time".
14. The encrypted export of credentials has no format, and the vault no function for it.

**Vault**

15. (Answered 2027-01-02: format 1 has the slots, `docs/VAULT-FORMAT.md` 3.4; the client is our own, `crates/fido`. The PIN is
    asked before the touch, and the drawing has it so.) FIDO2 was "a later version" in `docs/VAULT-FORMAT.md`: format 2 with a third kind of slot (several keys, each with name,
    credential id, salt), its vectors, and removal with a new vault key as 8.2 does. ARCHITECTURE names no crate for CTAP2;
    on Windows it must go through the system's WebAuthn service, whose use of `hmac-secret` is to be verified.
16. Entries carry `hosts` in the vault while allowed servers are in local state, keyed with service and port: one of the two
    has to go, or D7 shows half.

**Import**

17. Undo of an import as one step (connections, folders, vault entries), and taking only ticked items when a ticked one goes
    through an unticked jump host: the jump host is then ticked with it, and the row says so.
  - A connection whose route may be missing (an `Include` that was not read, a gateway kept in the
    system's own settings; `ImportedConnection::route_may_be_missing`) starts unticked, and its row says why
    (2027-01-02).
18. `NotCarried` per connection is grouped by setting for A3; nothing does that yet.

**Sessions**

19. Messages for the questions of B3, tunnels' live state, the session log, monitors and the keyboard's state.
20. macOS' permission for system shortcuts, and Windows' way to take them, are not in ARCHITECTURE 1.1's table.
21. Qt's system buttons inside our strip on Windows and macOS are found in Qt 6.12's headers only; not tried.
22. (Answered 2027-01-02: `docs/DESIGN.md`, "The terminal's colour schemes". The values of Solarized, Gruvbox, Nord and
    Tango are still to be compared with the projects' own files; three colours are open.)
