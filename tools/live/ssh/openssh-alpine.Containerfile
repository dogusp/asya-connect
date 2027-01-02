# An older OpenSSH: each Alpine release carries one (servers.py names them). Nothing secret is in the image:
# what the servers are made of is mounted when they start.
ARG BASE
FROM ${BASE}
ARG SERVER
RUN apk add --no-cache ${SERVER} openssh-client openssh-sftp-server bash procps socat xauth \
    && for name in tester alice; do adduser -D -s /bin/bash "$name" || exit 1; done
COPY openssh-entrypoint.sh /usr/local/bin/live-entrypoint
RUN chmod 0755 /usr/local/bin/live-entrypoint
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/live-entrypoint"]
