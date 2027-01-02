# What macOS's desktop gives a bundle with an ad-hoc signature

**Not measured yet.** The program is written and has not been built (2027-01-02). It answers PORT.md's M6 with the
calls of `crates/platform/src/desktop/macos.rs`, `session_lock/macos.rs` and `raw/macos.rs`. `./run.sh` opens no
window. Everything that appears on the screen is a part of its own (`./run.sh --ask …`, the list is at the head of
`run.sh`), which says first what will appear.

**What stays behind:** after `--ask notify`, an entry "Asya Connect Desktop Probe" in System Settings, Notifications,
which no program can remove. A second run is not asked again: macOS answers as the person did the first time.

| Part | Question | Answer | What it means for the product |
| --- | --- | --- | --- |
| (none) | Does Notification Center answer an ad-hoc bundle at all? | | No: every notification is an error, which Asya Connect says once |
| (none), `finder` | `SSH_AUTH_SOCK`: there, and a socket, when the program is started by `open` and from the Finder? | | Not there from the Finder: the agent has to be found through `launchctl getenv`, or the user names it with `IdentityAgent` |
| `panel` | Who draws the panels: is there a process `com.apple.appkit.xpc.openAndSavePanelService`, and a remote view in our window? | | **No: thumbnails and other makers' extensions run where the vault is open. The panel moves to a helper, as on Windows** (`m6_show_panel`) |
| `panel` | Are libraries of other makers loaded into us while one is open? | | As above, whoever draws it |
| `panel` | Does the main queue run while a panel or a sheet is open? | | No: `main_loop_pulse` would give up on a panel that is open, after 30 s, and no session would be drawn |
| `panel` | Does the sheet belong to our main window? Does `cancel` close each, with an answer? | | No: a panel of a call that nobody waits for stays open |
| `notify` | May it notify after Allow? Is it asked only once? | | Refused from `/tmp` but not from Applications (`notify-applications`): the guide says to install it first. Refused in both: as the first row |
| `notify` | Does a second one with the same name replace the first? Is one taken back? | | No: old news stays there after it was dealt with |
| `notify` | Does the click come to us? | | No: a click only brings the program to the front |
| `lock` | Does `com.apple.screenIsLocked` come, at once (within 2 s) and while another program is in front? And `screenIsUnlocked`? | | **No: the screen's lock does not lock the vault.** The session's dictionary (`CGSSessionScreenIsLocked`) is the other way, and it has to be asked again and again |
| `lock` | And to somebody who did not ask for `DeliverImmediately`? | | Written down: late or never is why the product asks for it |
| `switch` | Do the two notifications of `NSWorkspace` come? Do the other two as well? | | No: another user's turn does not lock the vault |

- The lock is taken from what the window server says of the session, asked five times a second; the
  notifications are compared with that. So an answer is right to about 200 ms.
- The program never sends `screenIsLocked` itself, although any program can: others on that Mac would believe it.

**Not covered:** other versions of macOS than the one of that Mac; what the panels do in folders that macOS guards;
a screen that locks itself after a while, which sends the same notifications as far as anybody has
written down; notifications while a Focus is on.
