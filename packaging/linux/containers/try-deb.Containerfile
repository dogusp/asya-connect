# A Debian or Ubuntu as it is without a desktop, and nothing of Qt: what the .deb needs it must bring or ask for.
ARG BASE
FROM ${BASE}
ENV DEBIAN_FRONTEND=noninteractive
# Ubuntu's image leaves documents out of packages, and then `dpkg --verify` misses them.
RUN rm -f /etc/dpkg/dpkg.cfg.d/excludes \
    && apt-get update \
    && apt-get install --yes --no-install-recommends dbus util-linux procps \
    && apt-get clean \
    && useradd --create-home --uid 1001 --user-group --shell /bin/bash tester
