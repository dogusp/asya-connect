# The newest OpenSSH with PAM, built from its release, as no Alpine release carries it yet. Used for every
# server of servers.py that is not about an older release: `current`, `accounts` and the three in a row.
# Nothing secret is in the image: what the servers are made of is mounted when they start.
ARG BASE
FROM ${BASE} AS build
ARG VERSION
ARG SHA256
RUN apk add --no-cache build-base linux-headers linux-pam-dev openssl-dev zlib-dev
WORKDIR /build
RUN wget -q "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${VERSION}.tar.gz" \
    && echo "${SHA256}  openssh-${VERSION}.tar.gz" | sha256sum -c - \
    && tar -xzf "openssh-${VERSION}.tar.gz" --strip-components=1
RUN ./configure --prefix=/usr --sysconfdir=/etc/ssh --libexecdir=/usr/lib/ssh \
        --with-pam --with-pam-service=sshd --with-pid-dir=/run \
        --with-privsep-path=/var/empty --with-privsep-user=sshd --with-xauth=/usr/bin/xauth \
        --disable-lastlog --disable-utmp --disable-utmpx --disable-wtmp --disable-wtmpx \
    && make -j"$(nproc)" \
    && make install-nokeys DESTDIR=/out \
    && rm -rf /out/usr/share

FROM ${BASE}
# bash, tmux, vim and htop are for the checks on the screen, the X programs for a forwarded display,
# procps for its `pkill`, with which a test ends or stops its own session's process on the server.
RUN apk add --no-cache bash google-authenticator htop libcrypto3 linux-pam procps-ng socat tmux vim \
        xauth xclock xdpyinfo zlib \
    && { grep -q '^sshd:' /etc/passwd || adduser -S -D -H -h /var/empty -s /sbin/nologin sshd; } \
    && for name in tester alice twofactor partial expired outdated tries single noforward sftponly; do \
           adduser -D -s /bin/bash "$name" || exit 1; \
       done \
    && install -d -m 0755 /srv/sftponly \
    && install -d -m 0755 -o sftponly -g sftponly /srv/sftponly/files
# The code is asked for after the password, and only of accounts that have a secret for it (`nullok`).
RUN printf '%s\n' \
        'auth     required pam_unix.so' \
        'auth     required pam_google_authenticator.so nullok' \
        'account  required pam_unix.so' \
        'password required pam_unix.so sha512' \
        'session  required pam_unix.so' > /etc/pam.d/sshd
COPY --from=build /out/ /
COPY openssh-entrypoint.sh /usr/local/bin/live-entrypoint
RUN chmod 0755 /usr/local/bin/live-entrypoint
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/live-entrypoint"]
