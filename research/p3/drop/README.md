# S9: what a file manager hands over

**Not measured yet** (written 2027-01-02). docs/SSH.md sections 9.5 and 13.

```bash
./run.sh            # Linux, macOS, and Windows in Git's bash; QML=/path/of/qml if Qt's qml is elsewhere
./run.sh flatpak    # Linux, in a sandbox that sees no files
```

A small window opens. Drop two made-up files and a folder on it, one of them with a space and a `ü` in its name, and
write down what it says. It reads the files only to see whether it may. Nothing is moved.

| From | System | formats | addresses | can be read |
| --- | --- | --- | --- | --- |
| Files (GNOME), Wayland and X11 | Linux | | | |
| Dolphin, Wayland and X11 | Linux | | | |
| Files | Linux, Flatpak | | | |
| Dolphin | Linux, Flatpak | | | |
| Explorer | Windows | | | |
| Explorer, a file in a `.zip` | Windows | expected: no address | | |
| Finder | macOS | | | |
| Finder, a file in iCloud that is not here yet | macOS | | | |

In the Flatpak the line "the portal gives" is the answer: paths under `/run/…/doc/` that the product could open. The
sandbox of this trial is KDE's SDK started by itself, whose name for the portal is not the product's; if the portal
refuses it for that reason, the trial is made once more with the product's own Flatpak:
`flatpak run --command=qml io.github.dogusp.AsyaConnect`, with the same permissions as in run.sh.

**What the answer decides.** If the portal gives paths that can be read, the surface asks it when that format is there and
9.5's message goes. If not, the message stays. A drop without an address says "Only files from this computer can
be dropped here."
