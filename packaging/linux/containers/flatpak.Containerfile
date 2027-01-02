# Builds and tries the Flatpak: flatpak-builder on Fedora. The runtime and its SDK come from Flathub when it runs.
ARG BASE
FROM ${BASE}
RUN dnf install --assumeyes --setopt=install_weak_deps=False \
        flatpak flatpak-builder appstream appstream-compose desktop-file-utils librsvg2 dbus-daemon python3 util-linux \
        procps-ng binutils mesa-dri-drivers \
    && dnf clean all \
    && useradd --create-home --uid 1001 --user-group tester
