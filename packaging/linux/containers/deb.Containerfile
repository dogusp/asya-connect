# Wraps the prepared folder into the .deb.
ARG BASE
FROM ${BASE}
RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
        dpkg-dev lintian python3 desktop-file-utils appstream \
    && apt-get clean
