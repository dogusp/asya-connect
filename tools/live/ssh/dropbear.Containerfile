# Dropbear, with OpenSSH's sftp-server or without one (SFTP is then empty): a server without SFTP.
ARG BASE
FROM ${BASE}
ARG SFTP
RUN apk add --no-cache dropbear dropbear-convert ${SFTP} bash procps-ng socat \
    && adduser -D -s /bin/bash tester
COPY dropbear-entrypoint.sh /usr/local/bin/live-entrypoint
RUN chmod 0755 /usr/local/bin/live-entrypoint
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/live-entrypoint"]
