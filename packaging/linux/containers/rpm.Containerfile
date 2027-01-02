# Builds the .rpm: Fedora with what the .spec asks for. Its context is packaging/ (run.sh).
ARG BASE
FROM ${BASE}
COPY linux/asya-connect.spec /tmp/asya-connect.spec
RUN dnf install --assumeyes --setopt=install_weak_deps=False \
        rpm-build rpmlint util-linux glibc-langpack-en 'dnf-command(builddep)' \
    && dnf builddep --assumeyes --setopt=install_weak_deps=False \
        --define 'native_version 0' --define 'full_version 0' /tmp/asya-connect.spec \
    && dnf clean all \
    && useradd --create-home builder
