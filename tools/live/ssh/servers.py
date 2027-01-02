#!/usr/bin/python3 -I
"""SSH servers for the live tests: OpenSSH of six releases, Dropbear, accounts with PAM, and three in a row,
each in a network of its own. Rootless podman; every key, password and certificate is made when they start.

    python3 -I tools/live/ssh/servers.py start     # build the images, make the keys, start the servers
    ASYA_CONNECT_LIVE=1 cargo test -p asya-connect-ssh --test live -- --ignored --test-threads=1
    python3 -I tools/live/ssh/servers.py stop      # remove containers, networks, keys and passwords

    servers.py forwards                 the words for `ssh` that let another computer reach the servers
    servers.py freeze|thaw|end|back NAME   one server stops answering, answers again, is gone, comes back
    servers.py trust < KEY              every server also takes certificates signed by this public key

Everything lies in `$XDG_RUNTIME_DIR/asya-connect-ssh-live` (mode 0700; without `XDG_RUNTIME_DIR` nothing
starts). The tests read only its folder `client`, or the one `ASYA_CONNECT_LIVE_SSH` names:

    servers.txt        one server a line: its name, address, port and release
    known_hosts        the host keys of all of them, also of `middle` and `inner`, which have no port here
    known_hosts_ca     the authority that signed every server's Ed25519 key
    password           of every account; `passphrase`: of `id_ed25519_locked` and `id_rsa_locked`
    code_secret        what the codes of `twofactor` are made from (RFC 6238: SHA-1, 30 s, 6 digits; Base32)
    id_*               keys every server takes: Ed25519, ECDSA, RSA, ML-DSA (where OpenSSH is 10.6 or later)
    id_certified       no server knows the key, only its certificate for `tester`; `id_expired` and
                       `id_stranger` are the same with one that is over and one for somebody else
    id_unknown         no server takes it

`current` is the newest OpenSSH, built from its release. The accounts of `accounts`:

    tester      password or key                    partial     key, then password
    twofactor   password, then a code              tries       two attempts for each connection
    expired     a new password is asked for while signing in, with keyboard-interactive
    outdated    the same after signing in, in the terminal, with `password`
    single      one session for each connection    noforward   no tunnels
    sftponly    SFTP below /srv/sftponly and nothing else

`alice`, on every OpenSSH here, has no key and waits for a certificate that HashiCorp Vault or OpenBao signed
(tools/hashivault-live.py makes them for that name): give their key to `trust` first, from
`/v1/ssh-client-signer/public_key`. `expired` and `outdated` keep the password a test gave them until `back accounts`. On every server port 7777
of its own 127.0.0.1 sends back what it gets, and 7778 says 64 KiB and is the first to end.

`bastion` leads to `middle`, and only `middle` to `inner`. To make one go away or fall silent from any
system, a test ends or stops the process of its own session there (`pkill -o -u tester sshd`, `-STOP`);
`freeze` and `end` do it to the whole server, from this computer.

From Windows and macOS the servers are reached through SSH: nothing but this computer's 127.0.0.1 ever
listens, and on the other machine too only its own 127.0.0.1 does.

    ssh -o BatchMode=yes -o ExitOnForwardFailure=yes -N $(python3 -I tools/live/ssh/servers.py forwards) MAC
    scp -o BatchMode=yes -r "$XDG_RUNTIME_DIR/asya-connect-ssh-live/client" MAC:FOLDER    # delete it there after
    ASYA_CONNECT_LIVE=1 ASYA_CONNECT_LIVE_SSH=FOLDER/client cargo test ...                # on the Mac

What has to go over a real network (the systems' questions about local networks, a cable that is pulled)
needs `start --listen ADDRESS`: one address of this computer in the test machines' network. An address that
is not private, and one that means all of them, is refused. `client-network` is then the folder to copy.
No firewall is changed by this script. Nothing about a real server is used anywhere.

The bases are pinned by digest and OpenSSH's source by the checksum of its release notes. Packages are not,
as Alpine keeps only the newest build of each: `start` ends if a server is not the release it stands for.
"""

import base64
import contextlib
import ipaddress
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PREFIX = "asya-connect-live-ssh-"

# The digests of the multi-architecture indexes, as in ../sftp/servers.py (read with skopeo, 2027-01-02).
ALPINE = {
    "3.5": "66952b313e51c3bd1987d7c4ddf5dba9bc0fb6e524eed2448fa660246b3e76ec",
    "3.9": "414e0518bb9228d35e4cd5165567fb91d26c6a214e9c95899e1e056fcd349011",
    "3.12": "c75ac27b49326926b803b9ed43bf088bc220d22556de1bc5f72d742c91398f69",
    "3.15": "19b4bcc4f60e99dd5ebdca0cbce22c503bbcff197549d7e19dab4f22254dc864",
    "3.23": "469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2",
    "edge": "2dea97a48e36f00d50cb2bb9dda99384da355affd1e2041e85dcf20321d9cc83",
}
# https://www.openssh.org/txt/release-10.7 has it in Base64; read and compared with the file, 2027-01-02.
SOURCE_VERSION = "10.7p2"
SOURCE_SHA256 = "16f91007ae0b9730bafaa2d5f2ecf085e03e815d2c4283c325b4bfbb20d12460"

ACCOUNTS = """
Match User twofactor
    AuthenticationMethods keyboard-interactive
Match User partial
    AuthenticationMethods publickey,password
Match User expired
    AuthenticationMethods keyboard-interactive
Match User outdated
    AuthenticationMethods password
Match User tries
    MaxAuthTries 2
Match User single
    MaxSessions 1
Match User noforward
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
Match User sftponly
    ChrootDirectory /srv/sftponly
    ForceCommand internal-sftp
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
"""

OPENSSH_KEYS = ("ed25519", "ecdsa", "rsa")
NEWEST_KEYS = (*OPENSSH_KEYS, "mldsa44-ed25519")


class Server:
    """One container: which image, which release it has to be, and what its sshd_config says on top."""

    def __init__(self, name, image, release, *, keys=OPENSSH_KEYS, extra="", networks=(), port=True):
        self.name = name
        self.container = PREFIX + name
        self.image = image
        self.release = release
        self.keys = keys
        self.extra = extra
        self.networks = networks
        # Whether this computer reaches it, or only the server before it.
        self.port = port

    @property
    def dropbear(self):
        return self.image.startswith("dropbear")


def alpine(version):
    return f"docker.io/library/alpine:{version}@sha256:{ALPINE[version]}"


# The name of an image: its Containerfile and the arguments.
IMAGES = {
    "openssh-source": (
        "openssh-source",
        {"BASE": alpine("3.23"), "VERSION": SOURCE_VERSION, "SHA256": SOURCE_SHA256},
    ),
    "openssh-edge": ("openssh-alpine", {"BASE": alpine("edge"), "SERVER": "openssh-server-pam"}),
    "openssh-8.8": ("openssh-alpine", {"BASE": alpine("3.15"), "SERVER": "openssh-server-pam"}),
    "openssh-8.3": ("openssh-alpine", {"BASE": alpine("3.12"), "SERVER": "openssh-server-pam"}),
    "openssh-7.9": ("openssh-alpine", {"BASE": alpine("3.9"), "SERVER": "openssh-server-pam"}),
    # Alpine had no build with PAM then.
    "openssh-7.4": ("openssh-alpine", {"BASE": alpine("3.5"), "SERVER": "openssh"}),
    "dropbear": ("dropbear", {"BASE": alpine("edge"), "SFTP": "openssh-sftp-server"}),
    "dropbear-no-sftp": ("dropbear", {"BASE": alpine("edge"), "SFTP": ""}),
}

# Networks between two servers; `outside` is the one this computer's port leads into.
OUTSIDE = PREFIX + "outside"
INSIDE = (PREFIX + "bastion-middle", PREFIX + "middle-inner")

SERVERS = [
    Server("current", "openssh-source", (10, 7), keys=NEWEST_KEYS),
    Server("10.6", "openssh-edge", (10, 6), keys=NEWEST_KEYS),
    Server("8.8", "openssh-8.8", (8, 8)),
    Server("8.3", "openssh-8.3", (8, 3)),
    Server("7.9", "openssh-7.9", (7, 9)),
    Server("7.4", "openssh-7.4", (7, 4)),
    # SHA-1 and nothing else, as of a device nobody updates.
    Server("7.4-ssh-rsa", "openssh-7.4", (7, 4), keys=("rsa",), extra="HostKeyAlgorithms ssh-rsa\n"),
    Server("dropbear", "dropbear", (2026, 95)),
    Server("dropbear-no-sftp", "dropbear-no-sftp", (2026, 95)),
    Server("accounts", "openssh-source", (10, 7), keys=NEWEST_KEYS, extra=ACCOUNTS),
    Server("bastion", "openssh-source", (10, 7), networks=(OUTSIDE, INSIDE[0])),
    Server("middle", "openssh-source", (10, 7), networks=INSIDE, port=False),
    Server("inner", "openssh-source", (10, 7), networks=INSIDE[1:], port=False),
]


def run_dir():
    base = os.environ.get("XDG_RUNTIME_DIR")
    if not base or not os.path.isdir(base):
        raise SystemExit("XDG_RUNTIME_DIR is not set: the keys and passwords need a private folder")
    return os.path.join(base, "asya-connect-ssh-live")


def run(*command, **more):
    """A command's output. It ends the script if the command fails, and says what it said."""
    done = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False, **more
    )
    if done.returncode != 0:
        raise SystemExit(f"{' '.join(command[:3])} failed:\n{done.stdout}")
    return done.stdout


def podman(*args):
    return run("podman", *args)


def write(path, text, mode=0o600):
    """A new file, with its mode from the first moment on."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "w", encoding="utf-8") as file:
        file.write(text)


def read(path):
    with open(path, encoding="utf-8") as file:
        return file.read()


# Keys


def keygen(path, kind, comment, locked=False):
    """A new key pair. A passphrase reaches ssh-keygen through a program, never on its command line."""
    size = {"rsa": ["-b", "3072"], "ecdsa": ["-b", "256"]}.get(kind, [])
    command = ["ssh-keygen", "-q", "-t", kind, *size, "-C", comment, "-f", path]
    if not locked:
        run(*command, "-N", "")
        return
    asked = {
        **os.environ,
        "SSH_ASKPASS": os.path.join(run_dir(), "askpass"),
        "SSH_ASKPASS_REQUIRE": "force",
    }
    run(*command, stdin=subprocess.DEVNULL, env=asked)


def certify(ca, key, principals, valid, *host):
    """Signs the public key `key`; the certificate lies beside it."""
    run("ssh-keygen", "-q", "-s", ca, *host, "-I", "live-test", "-n", principals, "-V", valid, f"{key}.pub")


def client_files(folder, ca):
    """What the tests sign in with. Gives the public keys that the servers take."""
    client = os.path.join(folder, "client")
    os.mkdir(client, 0o700)
    write(os.path.join(client, "password"), secrets.token_urlsafe(18))
    write(os.path.join(client, "passphrase"), secrets.token_urlsafe(18))
    write(os.path.join(client, "code_secret"), base64.b32encode(secrets.token_bytes(20)).decode())
    write(
        os.path.join(folder, "askpass"),
        '#!/bin/sh\nexec cat "$(dirname "$0")/client/passphrase"\n',
        0o700,
    )
    taken = []
    for name, kind, locked in (
        ("id_ed25519", "ed25519", False),
        ("id_ecdsa", "ecdsa", False),
        ("id_rsa", "rsa", False),
        ("id_mldsa", "mldsa44-ed25519", False),
        ("id_ed25519_locked", "ed25519", True),
        ("id_rsa_locked", "rsa", True),
    ):
        keygen(os.path.join(client, name), kind, name, locked)
        taken.append(read(os.path.join(client, f"{name}.pub")))
    for name, principals, valid in (
        ("id_certified", "tester", "-5m:+7d"),
        ("id_expired", "tester", "-2d:-1d"),
        ("id_stranger", "somebody-else", "-5m:+7d"),
    ):
        keygen(os.path.join(client, name), "ed25519", name)
        certify(ca, os.path.join(client, name), principals, valid)
    keygen(os.path.join(client, "id_unknown"), "ed25519", "id_unknown")
    return taken


def sshd_config(server):
    """Everything that is not said here is what the release does by itself."""
    lines = ["Port 22"]
    lines += [f"HostKey /etc/ssh/live/ssh_host_{kind}_key" for kind in server.keys]
    if "ed25519" in server.keys:
        lines.append("HostCertificate /etc/ssh/live/ssh_host_ed25519_key-cert.pub")
    lines += [
        # Read anew for every sign-in, so that `trust` works while the servers run.
        "TrustedUserCAKeys /run/live/user_ca.pub",
        "PermitRootLogin no",
        "PasswordAuthentication yes",
        "PubkeyAuthentication yes",
        "AllowTcpForwarding yes",
        "AllowStreamLocalForwarding yes",
        "AllowAgentForwarding yes",
        "GatewayPorts clientspecified",
        "X11Forwarding yes",
        "AcceptEnv LANG LC_*",
        "Banner /run/live/banner",
        "Subsystem sftp internal-sftp",
        # The tests are one address with many connections.
        "MaxStartups 100",
        "LogLevel VERBOSE",
    ]
    if server.release >= (7, 9):
        lines.append("UsePAM yes")
        # Its name until 8.6.
        old = "ChallengeResponseAuthentication yes"
        lines.append("KbdInteractiveAuthentication yes" if server.release >= (8, 7) else old)
    if server.release >= (9, 8):
        # Otherwise a refused sign-in of one test shuts out the next one.
        lines.append("PerSourcePenalties no")
    return "\n".join(lines) + "\n" + server.extra


def server_files(server, folder, taken, cas, addresses):
    """The folder that is mounted into the container. Gives the lines its host keys have in known_hosts."""
    place = os.path.join(folder, "servers", server.name)
    hosts = os.path.join(place, "host")
    os.makedirs(hosts, 0o755)
    for kind in server.keys:
        keygen(os.path.join(hosts, f"ssh_host_{kind}_key"), kind, server.name)
    if "ed25519" in server.keys and not server.dropbear:
        names = ",".join(["localhost", server.name, *addresses])
        certify(cas["host"], os.path.join(hosts, "ssh_host_ed25519_key"), names, "-5m:+7d", "-h")
    write(os.path.join(place, "sshd_config"), sshd_config(server), 0o644)
    write(os.path.join(place, "authorized_keys"), "".join(taken), 0o644)
    write(os.path.join(place, "user_ca.pub"), read(cas["user"] + ".pub"), 0o644)
    write(os.path.join(place, "banner"), "A server of the live tests: made up, and gone when they are.\n", 0o644)
    write(os.path.join(place, "password"), read(os.path.join(folder, "client", "password")))
    code = read(os.path.join(folder, "client", "code_secret"))
    write(os.path.join(place, "google_authenticator"), f'{code}\n" TOTP_AUTH\n')
    return [
        " ".join(read(os.path.join(hosts, f"ssh_host_{kind}_key.pub")).split()[:2]) for kind in server.keys
    ]


# Containers


def build():
    for name, (file, arguments) in IMAGES.items():
        print(f"image {name}", flush=True)
        given = [word for key, value in arguments.items() for word in ("--build-arg", f"{key}={value}")]
        containerfile = os.path.join(HERE, f"{file}.Containerfile")
        podman("build", *given, "--file", containerfile, "--tag", f"localhost/{PREFIX}{name}", HERE)


def start_container(server, folder, addresses):
    networks = []
    for network in server.networks:
        # Only a network between two servers gives names, so that `inner` means nothing to `bastion`.
        named = f":alias={server.name}" if network in INSIDE else ""
        networks += ["--network", network + named]
    ports = [word for address in addresses if server.port for word in ("--publish", f"{published(address)}::22")]
    podman(
        "run", "--detach", "--name", server.container, "--hostname", server.name.replace(".", "-"),
        # What sshd needs to change to the user who signed in, and nothing else.
        "--cap-drop", "all",
        "--cap-add", "CHOWN,DAC_OVERRIDE,FOWNER,KILL,NET_BIND_SERVICE,SETGID,SETUID,SYS_CHROOT",
        "--security-opt", "no-new-privileges", "--pids-limit", "512",
        "--volume", f"{os.path.join(folder, 'servers', server.name)}:/run/live:ro,z",
        *networks, *ports, f"localhost/{PREFIX}{server.image}",
    )  # fmt: skip


def published(address):
    return f"[{address}]" if ":" in address else address


def port_of(server, address):
    """The port podman chose for this address."""
    for line in podman("port", server.container, "22/tcp").splitlines():
        host, _, port = line.strip().rpartition(":")
        if host.strip("[]") == address:
            return int(port)
    raise SystemExit(f"{server.container} has no port at {address}")


def wait_for(what, check):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.2)
    raise SystemExit(f"{what} did not answer within 60 s: see `podman logs`")


def greets(address, port):
    """Whether an SSH server says its name there."""
    try:
        with socket.create_connection((address, port), timeout=2) as connection:
            return connection.recv(4) == b"SSH-"
    except OSError:
        return False


def reaches(container, name):
    """Whether one server sees the next one. `ssh-keyscan` ends well even when it found nothing."""
    command = ["podman", "exec", container, "ssh-keyscan", "-T", "2", "-t", "ed25519", name]
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, check=False)
    return "ssh-ed25519" in done.stdout


def release_of(server):
    """The release that runs in the container, as two numbers."""
    if server.dropbear:
        said = podman("exec", server.container, "dropbear", "-V")
        found = re.search(r"v(\d+)\.(\d+)", said)
    else:
        said = podman("exec", server.container, "ssh", "-V")
        found = re.search(r"OpenSSH_(\d+)\.(\d+)", said)
    if not found:
        raise SystemExit(f"{server.container} does not say which release it is: {said!r}")
    return int(found[1]), int(found[2])


# The commands


def stop():
    for server in SERVERS:
        podman("rm", "--force", "--ignore", "--time", "0", server.container)
    for network in (OUTSIDE, *INSIDE):
        if subprocess.run(["podman", "network", "exists", network], check=False).returncode == 0:
            podman("network", "rm", network)
    shutil.rmtree(run_dir(), ignore_errors=True)


def checked(address):
    """An address the servers may be reached at: this computer's own, and in no public network."""
    try:
        wanted = ipaddress.ip_address(address)
    except ValueError:
        raise SystemExit(f"{address} is no address") from None
    if wanted.is_unspecified or wanted.is_multicast or wanted.is_loopback or not wanted.is_private:
        raise SystemExit(f"{address}: only an address in a private network is taken")
    family = socket.AF_INET6 if wanted.version == 6 else socket.AF_INET
    with contextlib.closing(socket.socket(family, socket.SOCK_STREAM)) as probe:
        try:
            probe.bind((str(wanted), 0))
        except OSError as error:
            raise SystemExit(f"{address} is not an address of this computer: {error.strerror}") from None
    return str(wanted)


def start(*options):
    addresses = ["127.0.0.1"]
    if options:
        if len(options) != 2 or options[0] != "--listen":
            raise SystemExit(__doc__)
        addresses.append(checked(options[1]))
    stop()
    build()
    folder = run_dir()
    os.mkdir(folder, 0o700)
    cas = {kind: os.path.join(folder, f"{kind}_ca") for kind in ("host", "user")}
    for kind, path in cas.items():
        keygen(path, "ed25519", f"{kind}-ca")
    taken = client_files(folder, cas["user"])
    host_keys = {server.name: server_files(server, folder, taken, cas, addresses) for server in SERVERS}

    podman("network", "create", OUTSIDE)
    for network in INSIDE:
        podman("network", "create", "--internal", network)
    for server in SERVERS:
        print(f"server {server.name}", flush=True)
        start_container(server, folder, addresses)
    for server in SERVERS:
        if server.port:
            wait_for(server.name, lambda at=server: greets("127.0.0.1", port_of(at, "127.0.0.1")))
    wait_for("middle", lambda: reaches(PREFIX + "bastion", "middle"))
    wait_for("inner", lambda: reaches(PREFIX + "middle", "inner"))
    for server in SERVERS:
        found = release_of(server)
        # Alpine's edge moves on; what it has then is named in servers.txt.
        moves = server.image in ("openssh-edge", "dropbear", "dropbear-no-sftp")
        if found < server.release or (not moves and found != server.release):
            raise SystemExit(f"{server.name} is {found[0]}.{found[1]}")
        server.release = found

    if len(addresses) > 1:
        shutil.copytree(os.path.join(folder, "client"), os.path.join(folder, "client-network"))
    for address, name in zip(addresses, ("client", "client-network")):
        tell(os.path.join(folder, name), address, host_keys, read(cas["host"] + ".pub"))
    print(f"ready: {folder}")


def tell(client, address, host_keys, host_ca):
    """Writes down for the tests where the servers are and which keys they have."""
    servers, known = [], []
    for server in SERVERS:
        pattern = server.name
        if server.port:
            port = port_of(server, address)
            servers.append(f"{server.name} {address} {port} {server.release[0]}.{server.release[1]}\n")
            pattern = f"[{address}]:{port}"
        known += [f"{pattern} {key}\n" for key in host_keys[server.name]]
    write(os.path.join(client, "servers.txt"), "".join(servers))
    write(os.path.join(client, "known_hosts"), "".join(known))
    write(os.path.join(client, "known_hosts_ca"), f"@cert-authority * {host_ca}")


def forwards():
    words = []
    for line in read(os.path.join(run_dir(), "client", "servers.txt")).splitlines():
        port = line.split()[2]
        words.append(f"-R 127.0.0.1:{port}:127.0.0.1:{port}")
    print(" ".join(words))


def one(what, name):
    if name not in [server.name for server in SERVERS]:
        raise SystemExit(f"no server is called {name}")
    container = PREFIX + name
    if what == "back":
        # Its port stays: podman chose it when the container was made.
        podman("restart", "--time", "0", container)
    else:
        podman({"freeze": "pause", "thaw": "unpause", "end": "kill"}[what], container)


def trust():
    """One more authority for users' certificates: its public key comes on standard input."""
    words = sys.stdin.read().split()
    if len(words) < 2 or not re.fullmatch(r"(ssh|ecdsa)-[a-z0-9-]+", words[0]):
        raise SystemExit("standard input is not an OpenSSH public key")
    for server in SERVERS:
        path = os.path.join(run_dir(), "servers", server.name, "user_ca.pub")
        with open(path, "a", encoding="utf-8") as file:
            file.write(f"{words[0]} {words[1]}\n")


def main():
    match sys.argv[1:]:
        case ["start", *options]:
            start(*options)
        case ["stop"]:
            stop()
        case ["forwards"]:
            forwards()
        case ["trust"]:
            trust()
        case [("freeze" | "thaw" | "end" | "back") as what, name]:
            one(what, name)
        case _:
            raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
