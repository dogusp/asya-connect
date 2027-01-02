#!/bin/sh
# Starts Dropbear in a container of servers.py, in the foreground, with the keys mounted at /run/live in
# Dropbear's own format.
set -eu
LIVE=/run/live
install -d -m 0700 /etc/dropbear
set --
for kind in ed25519 ecdsa rsa; do
    rm -f "/etc/dropbear/$kind"
    dropbearconvert openssh dropbear "$LIVE/host/ssh_host_${kind}_key" "/etc/dropbear/$kind"
    set -- "$@" -r "/etc/dropbear/$kind"
done
{ printf 'tester:'; cat "$LIVE/password"; echo; } | chpasswd
install -d -o tester -g tester -m 0700 /home/tester/.ssh
install -o tester -g tester -m 0600 "$LIVE/authorized_keys" /home/tester/.ssh/authorized_keys
socat TCP-LISTEN:7777,bind=127.0.0.1,fork,reuseaddr EXEC:cat >/dev/null 2>&1 &
socat TCP-LISTEN:7778,bind=127.0.0.1,fork,reuseaddr SYSTEM:'head -c 65536 /dev/zero' >/dev/null 2>&1 &
exec dropbear -F -E -p 22 "$@"
