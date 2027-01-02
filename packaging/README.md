# Packages

How Asya Connect's packages for Linux, Windows and macOS are built and tried, and how a release is made. Why each is made as it
is, and its permissions, are in `docs/ARCHITECTURE.md`; the rules are in `CLAUDE.md`.

| File of a release | For | What is in it |
| --- | --- | --- |
| `io.github.dogusp.AsyaConnect-<v>-x86_64.flatpak` | every Linux with Flatpak | the programs; Qt comes from `org.kde.Platform` 6.12 |
| `Asya-Connect-<v>-x86_64.AppImage`, `.zsync` | Linux with glibc 2.34 or later | the programs and Qt in one file, nothing to install |
| `asya-connect-<v>-1.fc45.x86_64.rpm` | Fedora 45 | the programs; Qt is Fedora's |
| `asya-connect_<v>-1_amd64.deb` | Debian 12, Ubuntu 22.04, and later | the programs and Qt, in `/opt/asya-connect` |
| `asya-connect-<v>-x86_64-setup.exe` | Windows 10 (1809) and 11 | the programs and Qt, for one user, without administrator rights |
| `asya-connect-<v>-universal.dmg` | macOS 14.4 and later, both kinds of Mac | the programs and Qt |
| `asya-connect-<v>.tar.xz`, `-vendor.tar.xz` | | the source, and that of every crate |
| `qtbase-*`, `qtdeclarative-*`, `icu4c-*`, `appimage-*` | | the source of what the packages carry (LGPL) |
| `SHA256SUMS` | | the checksum of every file above |

## What is where

| Path | What it does |
| --- | --- |
| `package.py` | the version in every form, `check` that everything agrees, the text of a release's page, the source archives |
| `release-notes.md` | what that text says for every version: the first start, and how to check a download |
| `licences.py`, `licences/` | makes `THIRD-PARTY-LICENSES` and Qt's texts while a package is built; texts that a part does not bring |
| `fetch.sh`, `qt/`, `*/tools.txt` | downloads, each pinned by its SHA-256 |
| `rust.sh` | Rust for the packages, from the archives in `*/tools.txt` |
| `keep.sh` | keeps all these archives ("What is kept of a release") |
| `collect.py` | one folder and one list of checksums for a release |
| `linux/run.sh` | builds and tries the Linux packages in containers |
| `windows/build.sh`, `test.sh` | the installer (`asya-connect.iss`), and its trial |
| `macos/build.sh`, `check.sh`, `test.sh` | the disk image, what must be in it, and its trial |
| `flatpak/` | the manifest; every permission has its reason there. `runtimes.txt` has the commits it is built with |
| `icons/` | makes the `.ico` and `.icns` from the drawing in `data/icons` |
| `tests/` | tests of these tools: `python3 -I -m unittest discover -s packaging/tests -p 'test_*.py'` |

The version is written once, in `Cargo.toml`. Qt's version is in `qt/programs.txt`, `qt/sources.txt`, the Flatpak's
`runtime-version` and the name of its source in the three build scripts; they move together. What the Flatpak is built with is in
`flatpak/runtimes.txt`, which also says what of it is not pinned.

### Raising Rust's version

One commit, with the other pinned tools once a month, and when a repair of Rust's is needed:

1. `https://static.rust-lang.org/dist/channel-rust-<version>.toml` names every archive (`xz_url`) and its SHA-256 (`xz_hash`).
   Put those of `rustc`, `cargo` and `rust-std` into `linux/tools.txt`, `windows/tools.txt` and `macos/tools.txt`.
2. Write the same version into `rust-toolchain.toml`. `rust-version` in `Cargo.toml` is the oldest Rust that builds the code, and
   is raised only when the code needs it.
3. `python3 -I -m unittest discover -s packaging/tests -p 'test_*.py'` compares them; each build refuses another compiler.

The `.rpm` and the Flatpak are built by Fedora's Rust and the Flatpak SDK's, whichever version they have.

## Building and trying

**Linux**, on any computer with podman, without root. What is not committed is not packaged:

```bash
packaging/linux/run.sh /path/of/a/new/folder fedora bundle flatpak
```

`ASYA_CONNECT_ON_SCREEN=1` shows the windows of the trials on this desktop.

**Windows**, in Git's bash, with Visual Studio's C++ tools, Python and 7-Zip, and **macOS**, on Apple silicon with Xcode's command
line tools. Start in a new terminal:

```bash
packaging/rust.sh ~/rust       # the line it prints puts it on the path
packaging/qt/get.sh ~/qt
export QT=... QMAKE=...        # get.sh says where: the folder, and bin/qmake in it
packaging/windows/build.sh /path/of/a/new/folder      # or packaging/macos/build.sh
```

Every trial runs `asya-connect --check-isolation`, which starts a session's process without a connection and prints how it is locked in,
one fact in each line. It ends with 0 (fully), 3 (a wall is missing, each with its reason as `gap:`) or 1 (no session can start), and the
trials want 0. In the Flatpak the namespaces are missing, as Flatpak's own filter refuses them: Landlock is both walls there, and the
trial wants exactly that reason. In the `.rpm`, the `.deb` and the AppImage they have to be there, so the computer that runs the
containers must allow user namespaces (`kernel.apparmor_restrict_unprivileged_userns=0` on Ubuntu).

`test.sh` beside each installs, updates and removes Asya Connect **for the user who runs it**. It starts only with
`ASYA_CONNECT_THROWAWAY_MACHINE=yes`, and refuses where Asya Connect is already. It is for machines that are thrown away and for the
project's Windows virtual machine with a snapshot, never for somebody's own Mac.

## The workflows

- `packages.yml` and `installers.yml` build and try everything. `ci.yml` calls them for every push to `main`, `release.yml` for a
  release. They have no secret and publish nothing.
- `release.yml` makes the draft of a release. It is started by hand only.

### The owner's Mac

The job `macos` of `installers.yml` builds the disk image, and for a release it does so on a Mac of the owner's, so that no release
waits for a free Mac at GitHub. Every other run, each push to `main` too, uses GitHub's own: the build scripts of all dependencies
run in that job. Its trials, and everything that may write, are always GitHub's.

**What keeps others out is a setting, not our files.** None of our workflows starts for a pull request, but a fork can bring one of
its own that does, with the Mac's label in it. GitHub runs it only after the owner approved it, because the repository asks for
that **for all external contributors** (Settings, Actions, General). Somebody else's pull request is read, its workflow files
first, before "Approve and run" is pressed, and never while the agent runs.

Once:

1. On the Mac, a user of its own for the agent: a standard one, no administrator, with a name that may be read by everybody, as
   it is in the public logs. Close the owner's home folder to others (`chmod 700 ~`). No agent of another project runs as this user.
2. Signed in as that user, unpack [the agent](https://github.com/actions/runner/releases) into a folder, and compare its SHA-256
   with the one on that page.

For each release, one after the other:

1. Ask for the setting. Anything but `all_external_contributors` is mended first:

   ```bash
   gh api repos/dogusp/asya-connect/actions/permissions/fork-pr-contributor-approval --jq .approval_policy
   ```

2. Look that nothing of somebody else's waits for a machine. This prints nothing:

   ```bash
   gh api 'repos/dogusp/asya-connect/actions/runs?status=queued' \
     --jq '.workflow_runs[] | select(.head_repository.full_name != "dogusp/asya-connect") | .html_url'
   ```

3. Name the Mac, and start the release ("A release", below):

   ```bash
   gh variable set OWN_MACHINES --repo dogusp/asya-connect --body '{"macos-26": "<the label>"}'
   ```

4. When its job "The .dmg" waits, start the agent as its user. The token is on the page Settings, Actions, Runners, New self-hosted
   runner, and is good for an hour. With `--ephemeral` it takes one job and then is no longer known to GitHub. Without `--name` the
   Mac's own name would be in the public logs.

   ```bash
   ./config.sh --unattended --ephemeral --url https://github.com/dogusp/asya-connect --token <the token> \
     --name asya-connect --labels <the label> --no-default-labels
   ./run.sh
   ```

5. When it has ended, delete the variable and the agent's folder `_work`. The second command says 0:

   ```bash
   gh variable delete OWN_MACHINES --repo dogusp/asya-connect
   gh api repos/dogusp/asya-connect/actions/runners --jq .total_count
   ```

The job has no secret. For its attestation it may ask GitHub for a short-lived proof of which job it is, and so may everything that
runs in it; nothing else trusts that proof. Cargo's and Rust's folders are in the job's own temporary folder, which the agent empties.

### What the owner sets up once for releases

- Settings, Environments: `release`, for the tags `v*` only, with the owner as required reviewer.
- Settings, Actions: "Require approval for all external contributors", which alone keeps others' code from the Mac; the workflow
  token only reads.
- Settings, Rules: only the owner makes, moves or deletes tags `v*`.
- The variable `RELEASES_ENABLED` = `true`, only when a release is due, and deleted afterwards.

## A release

Only the owner decides it, after testing the build.

1. Move `[Unreleased]` in `CHANGELOG.md` under `## [X.Y.Z] - YYYY-MM-DD`; write the same version and date as a `<release>` into
   `data/io.github.dogusp.AsyaConnect.metainfo.xml`; set `version` in `Cargo.toml`, and let Cargo write `Cargo.lock`.
   `python3 -I packaging/package.py check --tag vX.Y.Z` must agree.
2. Commit "Release X.Y.Z: <headline>", push, and wait until CI and Ports are green for that commit.
3. With the owner's word: steps 1 to 3 of "For each release" above, tag `vX.Y.Z`, push the tag,
   `gh workflow run release.yml --ref vX.Y.Z`, then step 4.
4. Try the draft's files on the three systems (below). What could not be tried is named in the notes.
5. The owner publishes the draft. Then the same once more with what the release page gives.
6. Keep what it was made from (below).
7. Set the next version, `X.Y.Z-dev`.

A draft that fails is deleted with its tag, and the next one has a new number if anybody could have seen it.

### What is kept of a release

On its page, for as long as the packages are there, as the GPL and the LGPL ask: our source with every crate's, and the source of
Qt, ICU and the AppImage's start program.

So that it can be built again, the owner keeps the programs it was built with, which nobody else promises to keep: Qt deletes its
programs of older versions. On the tag, into a folder that is backed up and holds those of all versions:

```bash
packaging/keep.sh /path/of/the/kept/archives
images=$(sed -n 's/^ *\[[a-z0-9]*\]=//p' packaging/linux/run.sh)
podman pull $images
podman save --multi-image-archive --output /path/of/the/kept/archives/images-X.Y.Z.tar $images
```

`ASYA_CONNECT_KEPT=<that folder>` makes every build take them from there, with the same look at the checksums. Not kept, as they have no
fixed form here: the packages that Fedora, Rocky Linux, Debian and Ubuntu add to those images, Flathub's runtime and SDK (their
commits are in `flatpak/runtimes.txt`), Visual Studio and Xcode. The log of the release's run names their versions; GitHub deletes
it after 90 days, so it is kept there too: `gh run view <number> --log > release-X.Y.Z.log`.

## Trying a release by hand

On Linux, Windows and macOS at the same time, with the very files of the draft, made-up data and the test servers. Check the
checksums first, `sha256sum --check --ignore-missing SHA256SUMS`, and who built them:
`gh attestation verify <file> --repo dogusp/asya-connect --source-ref refs/tags/vX.Y.Z`. Only the `.dmg` fails with
`--deny-self-hosted-runners`, as it is built on the owner's Mac.

On every system, for every package:

1. Install it as a user does, by double click, with the version before already there (from the second release on).
2. Start it from the menu: icon and name are right, in the menu, the task bar or the Dock, and in the window list.
3. `asya-connect --check-isolation` in a terminal says `isolation: full` (Flatpak: `flatpak run io.github.dogusp.AsyaConnect
   --check-isolation`; Windows: by the program's whole path, in Git's bash, or in PowerShell with `| Out-Host`, which waits for it).
   Make a vault and a folder with one connection each for SSH, RDP and VNC. Connect to a test server by each.
4. Look at every screen in light and dark, with the mouse and with the keyboard alone.
5. Lock the screen: the vault locks. A notification comes while another program is in front, with our name and icon.
6. Click an `ssh://`, an `rdp://` and a `vnc://` link in a browser. Before Asya Connect was chosen, the program from before
   opens; after choosing it in the system's settings, Asya Connect does, also while it is running.
7. Update while it runs with an open session. Vault, connections and settings are as they were.
8. Remove it. The menu entry and the links are gone, and the vault and connections are still there. Install it again: they open.

And on each system alone:

| | |
| --- | --- |
| **Flatpak** | On GNOME and on Plasma, Wayland and X11. A source folder chosen in the file dialog is still there after a restart. The ssh-agent signs. A security key works after `flatpak override --user --device=all io.github.dogusp.AsyaConnect`, and before it the app says what to do |
| **AppImage** | On a system without `fusermount3` it says so and does not start; unpacked as below, it does. AppImageUpdate finds the next version, and `gh attestation verify` knows the file it made |
| **.rpm**, **.deb** | By the desktop's software program too, where it asks for an administrator. On Ubuntu 24.04 and later, with its restriction of user namespaces on, `asya-connect --check-isolation` says `namespaces: yes`: the .deb's AppArmor profile is loaded, which no container shows |
| **Windows** | On 11, and once per release on 10. With the file from a browser: what SmartScreen says, and that "More info", "Run anyway" goes on. As a user who is no administrator. Narrator reads the window |
| **macOS** | On both kinds of Mac. With the file from a browser: what Gatekeeper says, and that "Open Anyway" in the settings works. The question about the local network has our words. The keychain asks again after an update, or not. VoiceOver reads the window |

### An AppImage without FUSE

It needs `fusermount3` (Debian and Ubuntu: the package `fuse3`). Who can't have that takes the Flatpak, the `.rpm` or the `.deb`, or
unpacks it once, in a folder of their own that nobody else may write to, and starts what is in it:

```bash
mkdir -p ~/Applications/asya-connect && cd ~/Applications/asya-connect
../Asya-Connect-X.Y.Z-x86_64.AppImage --appimage-extract
squashfs-root/AppRun
```

**Never** with `--appimage-extract-and-run` (or `APPIMAGE_EXTRACT_AND_RUN=1`), in no guide, trial or message.
The start program of the AppImage project (20251108) then unpacks into `/tmp/appimage_extracted_<MD5 of the file>`. It takes a folder
that is there already, whoever made it, and leaves every file as it is that has the right size: another user of the computer
can put their own program there, and it runs as you.

An AppImage is updated by AppImageUpdate, which trusts this project's page at GitHub: the new file and the checksum it is compared
with both come from there. `gh attestation verify` asks more, and is for whoever wants it before the new file is started.

## The first start

What `release-notes.md` says of it is in the notes of every release. Nothing is signed with a paid certificate, so Windows and macOS
ask once. The disk image has the steps for macOS as a text too.
