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
| `package.py` | the version in every form, `check` that everything agrees, the notes of a version, the source archives |
| `licences.py`, `licences/` | makes `THIRD-PARTY-LICENSES` and Qt's texts while a package is built; texts that a part does not bring |
| `fetch.sh`, `qt/`, `*/tools.txt` | downloads, each pinned by its SHA-256 |
| `collect.py` | one folder and one list of checksums for a release |
| `linux/run.sh` | builds and tries the Linux packages in containers |
| `windows/build.sh`, `test.sh` | the installer (`asya-connect.iss`), and its trial |
| `macos/build.sh`, `check.sh`, `test.sh` | the disk image, what must be in it, and its trial |
| `flatpak/` | the manifest; every permission has its reason there |
| `icons/` | makes the `.ico` and `.icns` from the drawing in `data/icons` |
| `tests/` | tests of these tools: `python3 -I -m unittest discover -s packaging/tests -p 'test_*.py'` |

The version is written once, in `Cargo.toml`. Qt's version is in `qt/programs.txt`, `qt/sources.txt`, the Flatpak's
`runtime-version` and the name of its source in the three build scripts; they move together.

## Building and trying

**Linux**, on any computer with podman, without root. What is not committed is not packaged:

```bash
packaging/linux/run.sh /path/of/a/new/folder fedora bundle flatpak
```

`ASYA_CONNECT_ON_SCREEN=1` shows the windows of the trials on this desktop.

**Windows**, in Git's bash, with Visual Studio's C++ tools, Rust, Python and 7-Zip, and **macOS**, with Xcode and Rust. Start
in a new terminal:

```bash
packaging/qt/get.sh ~/qt
export QT=... QMAKE=...        # get.sh says where: the folder, and bin/qmake in it
packaging/windows/build.sh /path/of/a/new/folder      # or packaging/macos/build.sh
```

`test.sh` beside each installs, updates and removes Asya Connect **for the user who runs it**. It starts only with
`ASYA_CONNECT_THROWAWAY_MACHINE=yes`, and refuses where Asya Connect is already. It is for machines that are thrown away and for the
project's Windows virtual machine with a snapshot, never for somebody's own Mac.

## The workflows

- `packages.yml` and `installers.yml` build and try everything. `ci.yml` calls them for every push to `main`, `release.yml` for a
  release. They have no secret and publish nothing.
- `release.yml` makes the draft of a release. It is started by hand only.

### The owner's Mac

Only the job `macos` of `installers.yml` may run on a machine of the owner's: it builds the disk image. Its trials, and everything
that may write, are GitHub's. Nobody else's code gets there, as no workflow starts for a pull request.

1. In the repository's settings, Actions, Runners: add a self-hosted runner for macOS. Give it one label of its own and, with
   `--no-default-labels`, none of GitHub's.
2. Let it run as a user of its own on the Mac, with no access to the owner's files, with Xcode's command line tools and rustup.
3. Start it (`./run.sh`) only while a package is built.
4. Set the repository's variable `OWN_MACHINES` to `{"macos-26": "<the label>"}`. Delete the variable when the agent stops, or
   jobs wait for it for a day.

### What the owner sets up once for releases

- Settings, Environments: `release`, for the tags `v*` only, with the owner as required reviewer.
- Settings, Actions: approval for every outside contributor; the workflow token only reads.
- Settings, Rules: only the owner makes, moves or deletes tags `v*`.
- The variable `RELEASES_ENABLED` = `true`, only when a release is due, and deleted afterwards.

## A release

Only the owner decides it, after testing the build.

1. Move `[Unreleased]` in `CHANGELOG.md` under `## [X.Y.Z] - YYYY-MM-DD`; write the same version and date as a `<release>` into
   `data/io.github.dogusp.AsyaConnect.metainfo.xml`; set `version` in `Cargo.toml`, and let Cargo write `Cargo.lock`.
   `python3 -I packaging/package.py check --tag vX.Y.Z` must agree.
2. Commit "Release X.Y.Z: <headline>", push, and wait until CI and Ports are green for that commit.
3. With the owner's word: tag `vX.Y.Z`, push the tag, `gh workflow run release.yml --ref vX.Y.Z`.
4. Try the draft's files on the three systems (below). What could not be tried is named in the notes.
5. The owner publishes the draft. Then the same once more with what the release page gives.
6. Set the next version, `X.Y.Z-dev`.

A draft that fails is deleted with its tag, and the next one has a new number if anybody could have seen it.

## Trying a release by hand

On Linux, Windows and macOS at the same time, with the very files of the draft, made-up data and the test servers. Check the
checksums first: `sha256sum --check --ignore-missing SHA256SUMS`.

On every system, for every package:

1. Install it as a user does, by double click, with the version before already there (from the second release on).
2. Start it from the menu: icon and name are right, in the menu, the task bar or the Dock, and in the window list.
3. Make a vault and a folder with one connection each for SSH, RDP and VNC. Connect to a test server by each.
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
| **AppImage** | On a system without `fusermount3` it says so, and starts with `--appimage-extract-and-run`. AppImageUpdate finds the next version |
| **.rpm**, **.deb** | By the desktop's software program too. On Ubuntu 24.04 and later the worker's lock is complete (the AppArmor profile is loaded) |
| **Windows** | On 11, and once per release on 10. With the file from a browser: what SmartScreen says, and that "More info", "Run anyway" goes on. As a user who is no administrator. Narrator reads the window |
| **macOS** | On both kinds of Mac. With the file from a browser: what Gatekeeper says, and that "Open Anyway" in the settings works. The question about the local network has our words. The keychain asks again after an update, or not. VoiceOver reads the window |

## The first start

Nothing is signed with a paid certificate, so Windows and macOS ask once. For the release notes:

- **Windows**: "Windows protected your PC": press More info, then Run anyway.
- **macOS**: drag Asya Connect onto Applications and open it. Press Done, then open System Settings, Privacy & Security, and
  press Open Anyway at the end of the page. The disk image has these steps as a text too.
