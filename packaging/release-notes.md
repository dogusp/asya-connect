## The first start

Nothing here is signed with a paid certificate, so Windows and macOS ask once.

- **Windows**: at "Windows protected your PC" press **More info**, then **Run anyway**.
- **macOS**: drag Asya Connect onto Applications and open it. Press **Done**, open System Settings, Privacy & Security, and press **Open Anyway** at the end of the page.
- **AppImage**: it needs FUSE (`fusermount3`, in the package `fuse3`). Without it, take the Flatpak, the `.rpm` or the `.deb`.

## Checking what you downloaded

`SHA256SUMS` shows that a file arrived whole. It lies beside the files, so it does not show who made them. For that, with [GitHub's command line tool](https://cli.github.com):

```
gh attestation verify <file> --repo dogusp/asya-connect --source-ref refs/tags/v@VERSION@
```

It says that the file was built by this project's workflow from the source of this version, and by which job, which made the statement itself. Every package and `asya-connect-*.tar.xz` has one. The `.dmg` was built on a Mac of the developer's, which the statement calls `self-hosted`; everything else on GitHub's machines. It does not say that the program has no faults, nor what the compilers and libraries it was built with did. The sources of others (`qtbase-*`, `qtdeclarative-*`, `icu4c-*`, `appimage-*`) have none: they are as their makers publish them.

An AppImage that AppImageUpdate brought up to date comes from this page too, with a checksum from this page: ask the same question of the new file before you start it.
