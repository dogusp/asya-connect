# Builds the folder that the AppImage and the .deb share, and the AppImage: on Rocky Linux 9, whose glibc (2.34) is the oldest
# that Qt's own build for Linux runs with. Everything from elsewhere is fetched here and checked; the build has no network.
# Its context is packaging/ (run.sh).
ARG BASE
FROM ${BASE}
ENV LC_ALL=C.UTF-8
# crb has the -devel packages.
RUN dnf install --assumeyes --setopt=install_weak_deps=False 'dnf-command(config-manager)' \
    && dnf config-manager --set-enabled crb \
    && dnf install --assumeyes --setopt=install_weak_deps=False \
        gcc-c++ lld make binutils python3 bsdtar xz findutils util-linux file desktop-file-utils \
        wayland-devel libxcb-devel libxkbcommon-devel libxkbcommon-x11-devel libglvnd-devel \
        mesa-libGL-devel mesa-libEGL-devel fontconfig freetype dbus-libs glib2 krb5-libs libbrotli \
        libwayland-cursor libwayland-egl \
        xcb-util xcb-util-cursor xcb-util-image xcb-util-keysyms xcb-util-renderutil xcb-util-wm \
    && dnf clean all
# Where run.sh shows the archives that keep.sh kept, if there are any.
ARG ASYA_CONNECT_KEPT=
COPY fetch.sh /packaging/
COPY qt /packaging/qt
COPY linux/tools.txt /packaging/linux/
RUN /packaging/qt/get.sh /opt/qt \
    && /packaging/fetch.sh /packaging/qt/sources.txt /opt/qt-sources \
    && /packaging/fetch.sh /packaging/linux/tools.txt /opt/tools \
    && chmod 0755 /opt/tools/appimagetool \
    && cd /opt && tools/appimagetool --appimage-extract > /dev/null && mv squashfs-root appimagetool \
    && mkdir /opt/unpacked \
    && for part in rustc cargo rust-std; do \
           mkdir "/opt/unpacked/$part" \
           && bsdtar -xf "/opt/tools/$part.tar.xz" -C "/opt/unpacked/$part" --strip-components=1 \
           && bash "/opt/unpacked/$part/install.sh" --prefix=/opt/rust --disable-ldconfig || exit 1; \
       done \
    && rm -rf /opt/unpacked /opt/tools/*.tar.xz \
    && chmod -R a+rX /opt
# ldconfig is in sbin.
ENV PATH=/opt/rust/bin:/usr/bin:/bin:/usr/sbin:/sbin
RUN useradd --create-home builder && rustc --version && cargo --version
