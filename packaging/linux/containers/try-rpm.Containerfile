# A Fedora without a desktop and without Qt.
ARG BASE
FROM ${BASE}
RUN dnf install --assumeyes --setopt=install_weak_deps=False dbus-daemon util-linux procps-ng \
    && dnf clean all \
    && useradd --create-home --uid 1001 --user-group tester
