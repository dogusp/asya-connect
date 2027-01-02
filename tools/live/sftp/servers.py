#!/usr/bin/python3 -I
"""The servers of crates/sftp's live tests: OpenSSH's sftp-server in six releases, each in an idle
rootless podman container without a network.

    python3 -I tools/live/sftp/servers.py start   # build, start, write the state file
    ASYA_CONNECT_LIVE=1 cargo test -p asya-connect-sftp --test live -- --ignored --test-threads=1
    python3 -I tools/live/sftp/servers.py stop    # remove the containers and the state

There is no SSH here, so no keys and no passwords: the tests run `podman exec -i <container>
/usr/lib/ssh/sftp-server`. They find the containers in `servers.txt` under
`$XDG_RUNTIME_DIR/asya-connect-sftp-live` (mode 0700), a line for each: container, major, minor. The
base images are pinned by digest; the package comes from the signed repository of that Alpine release,
and `start` checks which release of OpenSSH it was. `start` removes leftovers of an earlier run first; `stop` removes only what `start` made, and leaves
the images, which the next run uses again. Building needs the network, running does not.
"""

import os
import shutil
import subprocess
import sys

# OpenSSH's release, Alpine's, and the digest of the multi-architecture index of that image (read with
# `skopeo inspect --raw`, 2027-01-02). For "edge" the release is the least that is accepted: its
# repository moves on.
RELEASES = [
    ("7.4", "3.5", "66952b313e51c3bd1987d7c4ddf5dba9bc0fb6e524eed2448fa660246b3e76ec"),
    ("7.9", "3.9", "414e0518bb9228d35e4cd5165567fb91d26c6a214e9c95899e1e056fcd349011"),
    ("8.3", "3.12", "c75ac27b49326926b803b9ed43bf088bc220d22556de1bc5f72d742c91398f69"),
    ("8.8", "3.15", "19b4bcc4f60e99dd5ebdca0cbce22c503bbcff197549d7e19dab4f22254dc864"),
    ("10.2", "3.23", "469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2"),
    ("10.6", "edge", "2dea97a48e36f00d50cb2bb9dda99384da355affd1e2041e85dcf20321d9cc83"),
]

PREFIX = "asya-connect-sftp-"
PACKAGE = "openssh-sftp-server-"
HERE = os.path.dirname(os.path.abspath(__file__))


def run_dir():
    base = os.environ.get("XDG_RUNTIME_DIR")
    if not base or not os.path.isdir(base):
        raise SystemExit("XDG_RUNTIME_DIR is not set: the state file needs a folder of this user's own")
    return os.path.join(base, "asya-connect-sftp-live")


def podman(*args):
    """Runs podman; its output, or the end of this script with it."""
    done = subprocess.run(
        ["podman", *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if done.returncode != 0:
        raise SystemExit(f"podman {args[0]} failed:\n{done.stdout}{done.stderr}")
    return done.stdout


def release_of(container):
    """The release of OpenSSH in a container, as two numbers."""
    for line in podman("exec", container, "apk", "info", "-v").splitlines():
        if line.startswith(PACKAGE):
            major, minor = line.removeprefix(PACKAGE).split("_")[0].split(".")[:2]
            return int(major), int(minor)
    raise SystemExit(f"{container} has no {PACKAGE.rstrip('-')}")


def stop():
    for release, _, _ in RELEASES:
        podman("rm", "--force", "--ignore", "--time", "0", PREFIX + release)
    shutil.rmtree(run_dir(), ignore_errors=True)


def start():
    stop()
    servers = []
    for release, alpine, digest in RELEASES:
        name = PREFIX + release
        image = f"localhost/{name}"
        print(f"OpenSSH {release} (Alpine {alpine})", flush=True)
        base = f"docker.io/library/alpine:{alpine}@sha256:{digest}"
        podman("build", "--build-arg", f"BASE={base}", "--tag", image, HERE)
        podman(
            "run", "--detach", "--name", name, "--network", "none",
            "--cap-drop", "all", "--security-opt", "no-new-privileges",
            # A disk that is soon full.
            "--tmpfs", "/small:rw,size=1m,mode=1777",
            image,
        )  # fmt: skip
        found = release_of(name)
        wanted = tuple(int(part) for part in release.split("."))
        if found < wanted or (alpine != "edge" and found != wanted):
            raise SystemExit(f"{name} has OpenSSH {found[0]}.{found[1]}")
        servers.append(f"{name} {found[0]} {found[1]}\n")
    folder = run_dir()
    os.mkdir(folder, 0o700)
    with open(os.path.join(folder, "servers.txt"), "x", encoding="utf-8") as file:
        file.writelines(servers)


def main():
    commands = {"start": start, "stop": stop}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        raise SystemExit(__doc__)
    commands[sys.argv[1]]()


if __name__ == "__main__":
    main()
