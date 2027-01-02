---
name: release
description: How Asya Connect is versioned, built in CI and released: GitHub Actions, packages for Linux, Windows and macOS, changelog, tags, third-party licences. Read before changing CI or cutting a release.
---

# CI and releases

The pipelines follow Asya Mail's and Asya Drive's (the owner, 2027-01-02); the files are written again
here, for this project. What exists today is under "CI"; what is still to be written says so.

## CI (`.github/workflows/ci.yml`, `ports.yml`)
- Every push to `main`, **never a pull request** (the owner, 2027-01-02; `.github/scripts/test_triggers.py`
  keeps it so), daily (new advisories against an unchanged
  `Cargo.lock`) and by hand; a newer run on the same ref cancels the older one.
  `permissions: contents: read`, checkout without persisted credentials. Runners are numbered
  (`ubuntu-26.04`), never `-latest`.
- `fedora`: the whole workspace in a `fedora:45` container pinned by digest, because the app
  needs Qt 6.12 and among numbered releases only Fedora 45 packages it (checked 2026-12-22:
  Fedora 44 has 6.11.3, Ubuntu 26.04 6.10.2). Fedora 45 is both the oldest and the current
  supported release; when Fedora 46 is out it joins the matrix and 45 stays as the oldest.
  Packages are installed as root, everything else runs as the unprivileged `builder` (the job's
  default shell is `setpriv`). The `stable` leg, with the version in `rust-toolchain.toml`, runs `cargo fmt --all --check`,
  `cargo clippy --locked --workspace --all-targets -- -D warnings`,
  `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps` and
  `cargo test --locked --workspace`; the `msrv` leg `cargo check --locked --workspace --all-targets`
  with the `rust-version` of `Cargo.toml`. The container runs without Docker's seccomp and AppArmor
  profiles (they refuse `clone3` and `mount` and would test Docker, not the kernel); no capability
  is added. The host keeps Ubuntu's AppArmor restriction, so here the sandbox runs its
  Landlock-and-seccomp path.
- `sandbox`: every crate but the interface (`--exclude asya-connect`) on the Ubuntu 26.04 host with
  `kernel.apparmor_restrict_unprivileged_userns=0`, so the sandbox runs its full path with user
  namespaces. Both jobs first run `.github/scripts/sandbox-environment.sh`, which prints the kernel,
  the Landlock ABI and the namespace switches and fails when the job is not the environment it
  claims (Landlock ABI below 4, or namespaces usable or not against the job's name): a sandbox
  test never passes silently somewhere else.
- `deny`: `cargo deny --locked check` on the workspace and on `fuzz/` (`deny.toml`: advisories
  incl. unmaintained, unsound and yanked; licences all GPL-3.0-or-later compatible; duplicates as
  warnings; crates.io only). cargo-audit is not run as well: it reads the same RustSec database,
  and two tools would need two lists of accepted advisories kept in step.
- `fuzz`: every target of `cargo fuzz list` for 60 s on a dated nightly; crashing inputs are kept
  as an artifact for 30 days.
- `ports.yml`: Windows (`windows-2025`) and both kinds of Mac (`macos-26`, `macos-15-intel`): clippy and
  tests of the whole workspace, named in `PORTED`; `.github/scripts/test_ported.py` keeps it whole.
- `checks`: the tests of `.claude/hooks` and `.github/scripts`, `desktop-file-validate data/*.desktop`, `actionlint` and
  `shellcheck` on the workflows and `.github/scripts/`.
- `live` (to come with `tools/`): the containerised test servers where the runner allows it (the
  `testing` skill).
- Every third-party action pinned to a full commit SHA with its version in a comment; Dependabot
  proposes their updates monthly. Tools a step downloads (cargo-deny, cargo-fuzz, actionlint) are
  pinned by version and SHA-256 in `ci.yml`; they, the Fedora image digest and the nightly date are
  moved on by hand, in a commit of their own.
- From the build round on CI must be green; a red CI is fixed before anything else. Before it, code is
  pushed "not built" and may be red (CLAUDE.md "Write first, build once"). Check workflow changes locally with
  `actionlint` and `shellcheck` before pushing.

## Packages
Flatpak, AppImage (with `.zsync`), `.rpm`, `.deb`, `.exe` and `.dmg`, offered on the GitHub releases only
(CLAUDE.md "Packages"). `packaging/README.md` says what each package is, how it is built and tried, how the
owner's Mac is connected, the steps of a release and the list of trials by hand. Qt's version moves in
`qt/programs.txt`, `qt/sources.txt`, the Flatpak's `runtime-version` and the three build scripts together.
Container digests, the Flatpak's commits and checksums in `packaging/` are moved on by hand with those of `ci.yml`. Rust's exact
version is in `rust-toolchain.toml` and the three `tools.txt` (`packaging/README.md`, "Raising Rust's version").

- `packages.yml`: the Linux packages, each built offline from one set of sources, linted, installed,
  updated and removed in a container of its own distribution.
- `installers.yml`: the `.exe` and the `.dmg`, built, installed, updated and removed on their systems. Both
  are called by `ci.yml` on every push to `main`, and by `release.yml` with `release: true`, which alone keeps the packages,
  has them attested and uses the owner's Mac.
- `release.yml`: builds the packages of a tagged version and puts them with their checksums and the
  changelog's notes into a **draft**. Each job that builds attests what it built, so the attestation says where that was; they are
  compared before the draft is made. It starts by hand only, on a tag `vX.Y.Z`, by the repository's owner,
  with the variable `RELEASES_ENABLED` set to `true` and CI green for that commit. Jobs with a secret or the
  right to write are in the environment `release`, which only a tag `v*` can use.

### The owner's Mac
A release's `.dmg` is built by [GitHub's agent](https://github.com/actions/runner) on the owner's Mac, so that no
release waits for a free machine at GitHub:

- only for a release: the job's `runs-on` takes the machine from the repository variable `OWN_MACHINES` when `release.yml` calls
  it, and `release.yml` does not begin without the variable. Every other run uses GitHub's Mac;
- only the job that builds goes there. The trials of the package on clean machines, a signature and the
  draft stay at GitHub, and no secret ever reaches the Mac;
- the agent runs as a macOS user of its own, without administrator rights, with one label of its own and none of the default
  ones. It is started with `--ephemeral` for one job, when that job waits; afterwards the variable goes too;
- what keeps others' code away is the repository's setting **"Require approval for all external contributors"**, not that our
  workflows start for no pull request: a fork can bring a workflow file of its own. The setting is asked for before each start of
  the agent (`gh api repos/dogusp/asya-connect/actions/permissions/fork-pr-contributor-approval`); the steps, in their order, are in
  `packaging/README.md`, "The owner's Mac". Nobody's pull request is approved to run before its workflow files were read, nor while
  the agent runs.

## Trying a release (the owner's permanent rule, 2027-01-02)
With the very files of the draft, and again with what the release page gives, on Linux, Windows and macOS at
the same time: install as a user does, start, add a made-up connection, connect to a test server by each
protocol, quit, start again, update over the version before, remove. Every screen, light and dark. The
vault and the connections must still be there after an update and after the removal. What was seen goes
into the release's task; what could not be tried is named in the release notes.

## Who releases
Only the owner decides when a release goes out, after testing the build. Without their word: no
`vX.Y.Z` tag, no GitHub release, nothing published. Everything else can be prepared in advance.

## Versions
- The first release is **v1.0.0**, with every feature on all three systems (the owner, 2027-01-02). Until then
  the workspace's version is `1.0.0-dev`.
- Semantic Versioning, one version for the workspace. `CHANGELOG.md` in Keep a Changelog form:
  user-facing words, `Unreleased` on top.
- Release: move `Unreleased` under the new version and date, bump `Cargo.toml`, commit
  "Release X.Y.Z: <headline>", tag `vX.Y.Z`, push, create the GitHub release with that changelog
  section as notes (`packaging/release-notes.md` comes after it), attach the packages and their SHA-256 checksums.
- Afterwards keep what it was built from: `packaging/keep.sh` (`packaging/README.md`, "What is kept of a release").

## Third-party licences
`packaging/licences.py` makes `THIRD-PARTY-LICENSES` for each package from `Cargo.lock`, with the notices of
every bundled font and icon set; it is not committed. A linked crate without a licence text stops the build;
its text then goes into `packaging/licences`. `cargo deny` decides which licences are allowed. Every package installs `LICENSE` and
`THIRD-PARTY-LICENSES` together.
