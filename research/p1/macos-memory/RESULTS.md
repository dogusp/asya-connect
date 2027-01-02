# Can another program of the user read our memory on macOS?

**Not measured yet.** The programs are written and have not been built (2027-01-02). They answer PORT.md's M4.
The vault's open secrets are in the main program's memory and a session's one credential in its worker's, so this
decides what PORT.md section 10 says to the user.

`./run.sh` opens no window and takes a few minutes. `./run.sh --ask`, in the Terminal on the Mac itself, holds
the two attacks that may open macOS's question "Developer Tools Access needs to take control of another process".
It has to be allowed there, with the Mac's own password: a debugger that was refused says nothing about our
programs. macOS may remember the permission for some hours, until the user signs out. Nothing else stays behind and no
setting is changed. All victims hold a made-up secret, and
only they are attacked.

Columns: the attacked program. `control` lets itself be read (`get-task-allow`): an attack that fails on it says
nothing about the others. `worker`, `main` and `denied` are signed as our packages are; `denied` also asks for
`PT_DENY_ATTACH`, which is what the product's worker does.

| Attack | control | linker | adhoc | worker | main | denied |
| --- | --- | --- | --- | --- | --- | --- |
| `task_for_pid` and reading | | | | | | |
| `task_read_for_pid` and reading | | | | | | |
| `ptrace` (attach) | | | | | | |
| `gcore`, a file with everything in it | | | | | | |
| our own program signed as a debugger | | | | | | |
| `lldb` | | | | | | |
| `vmmap`, `sample`: do they get in? | | | | | | |
| a library through `DYLD_INSERT_LIBRARIES` | | | | | | |

System Integrity Protection: . Developer mode: .

What the answers mean:

- **`worker`, `main` and `denied` are never read**: PORT.md section 10 may say that other programs of the user
  cannot read our memory while System Integrity Protection is on. The hardened runtime is what does it, so the
  check of the packages (5.6) keeps looking for it and for the absence of `get-task-allow`.
- **Only `denied` is not read**: the main program has to ask for `PT_DENY_ATTACH` too, before the vault is opened.
- **`main` is read and `worker` is not**: the entitlement `disable-library-validation` costs that; the main
  program has to do without it, or section 10 says so.
- **All are read by one of them**: section 10 says plainly that any program of the user can read what is open in
  the vault, as on Linux without Yama. Nothing of ours can prevent it then.
- **`linker` and `adhoc`** show what a build has that is started without being packaged, as developers do.

**Not covered:** root, a Mac with System Integrity Protection off, a program that the user allowed to see the
screen or to use the keyboard, and what macOS writes to disk itself (swap is encrypted; hibernation).
