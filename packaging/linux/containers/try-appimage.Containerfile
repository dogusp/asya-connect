# A Debian or Ubuntu with what every desktop has, and nothing of Qt: the libraries that lay_out.py leaves to the system.
ARG BASE
FROM ${BASE}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
        dbus util-linux procps fuse3 xkb-data fonts-dejavu-core \
        libegl1 libgl1 libx11-6 libx11-xcb1 libxcb1 libxcb-glx0 libxcb-randr0 libxcb-shm0 libxcb-sync1 libxcb-xfixes0 \
        libwayland-client0 libdbus-1-3 libfontconfig1 libfreetype6 libgssapi-krb5-2 libbrotli1 libzstd1 zlib1g libstdc++6 \
    && (apt-get install --yes --no-install-recommends libglib2.0-0t64 || apt-get install --yes --no-install-recommends libglib2.0-0) \
    && apt-get clean \
    && useradd --create-home --uid 1001 --user-group --shell /bin/bash tester
