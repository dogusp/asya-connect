#!/bin/sh
# Starts sshd in a container of servers.py, in the foreground. What it is made of is mounted read-only at
# /run/live; the keys are copied because sshd wants them to belong to root and to nobody else. Running it
# again in the same container (`servers.py back`) gives every account its password and settings back.
set -eu
LIVE=/run/live
install -d -m 0755 /etc/ssh/live
for key in "$LIVE"/host/*; do
    case "$key" in
        *.pub) install -m 0644 "$key" /etc/ssh/live/ ;;
        *) install -m 0600 "$key" /etc/ssh/live/ ;;
    esac
done
install -m 0600 "$LIVE/sshd_config" /etc/ssh/sshd_config

has() { grep -q "^$1:" /etc/passwd; }
for name in tester alice twofactor partial expired outdated tries single noforward sftponly; do
    has "$name" || continue
    # Through a file and a pipe, never on a command line or in the environment.
    { printf '%s:' "$name"; cat "$LIVE/password"; echo; } | chpasswd
    install -d -o "$name" -g "$name" -m 0700 "/home/$name/.ssh"
    install -o "$name" -g "$name" -m 0600 "$LIVE/authorized_keys" "/home/$name/.ssh/authorized_keys"
done
# alice signs in with a certificate of HashiCorp Vault or OpenBao and with nothing else.
rm -f /home/alice/.ssh/authorized_keys
if has twofactor; then
    install -o twofactor -g twofactor -m 0400 "$LIVE/google_authenticator" \
        /home/twofactor/.google_authenticator
fi
# A last change on day 0 is what `chage -d 0` writes: the password has to be changed at the next sign-in.
for name in expired outdated; do
    if has "$name"; then sed -i "s/^\($name:[^:]*\):[^:]*:/\1:0:/" /etc/shadow; fi
done

# For tunnels: 7777 sends back what it gets, and 7778 speaks 64 KiB and is the first to end.
socat TCP-LISTEN:7777,bind=127.0.0.1,fork,reuseaddr EXEC:cat >/dev/null 2>&1 &
socat TCP-LISTEN:7778,bind=127.0.0.1,fork,reuseaddr SYSTEM:'head -c 65536 /dev/zero' >/dev/null 2>&1 &

mkdir -p /run/sshd /var/empty
# Alpine ships the build with PAM as sshd.pam from 3.13 on, and as sshd before.
SSHD=/usr/sbin/sshd.pam
[ -x "$SSHD" ] || SSHD=/usr/sbin/sshd
exec "$SSHD" -D -e
