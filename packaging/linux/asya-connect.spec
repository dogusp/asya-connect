# Asya Connect for Fedora. build-rpm.sh gives the version:
#   --define "full_version 1.0.0-dev" --define "native_version 1.0.0~dev"
# Fedora's own Qt is used, so its security updates reach Asya Connect without a new package. Asya Connect uses private parts
# of Qt, which change between minor versions (app/build.rs takes 6.12 only): rpm writes that into the package by itself, as
# libQt6Core.so.6(Qt_6.12_PRIVATE_API), so Fedora does not update Qt to the next minor version under it.

# lld, which cxx-qt links with, can't read GCC's LTO objects. Rust has its own (Cargo.toml).
%global _lto_cflags %{nil}
%{!?build_rustflags:%global build_rustflags -Cdebuginfo=2 -Cstrip=none -Cforce-frame-pointers=yes}
%global app_id io.github.dogusp.AsyaConnect

Name:           asya-connect
Version:        %{native_version}
# 0 is for the trial of an update (build-rpm.sh).
Release:        %{?trial_release}%{!?trial_release:1}%{?dist}
Summary:        Connection manager for SSH, RDP and VNC
# Its own, and those of the crates and fonts inside; each is in THIRD-PARTY-LICENSES.
License:        GPL-3.0-or-later AND Apache-2.0 AND BSD-3-Clause AND ISC AND MIT AND Unicode-3.0 AND Zlib AND Ubuntu-font-1.0
URL:            https://github.com/dogusp/asya-connect
Source0:        %{url}/releases/download/v%{full_version}/%{name}-%{full_version}.tar.xz
# Every crate of Cargo.lock: the build has no network.
Source1:        %{url}/releases/download/v%{full_version}/%{name}-%{full_version}-vendor.tar.xz
ExclusiveArch:  x86_64

BuildRequires:  appstream
BuildRequires:  cargo >= 1.100
BuildRequires:  desktop-file-utils
BuildRequires:  gcc-c++
BuildRequires:  libxcb-devel
BuildRequires:  lld
BuildRequires:  python3
BuildRequires:  qt6-qtbase-devel >= 6.12
BuildRequires:  qt6-qtbase-private-devel
BuildRequires:  qt6-qtdeclarative-devel
BuildRequires:  rust >= 1.100

Requires:       hicolor-icon-theme
# The QML modules, which no library shows.
Requires:       qt6-qtdeclarative%{?_isa} >= 6.12
# Automatic unlock keeps its key in the Secret Service, whichever one the desktop brings; files are chosen through the portal.
Recommends:     (gnome-keyring or kf6-kwallet or keepassxc)
Recommends:     xdg-desktop-portal
Recommends:     ca-certificates

%description
Asya Connect keeps your remote connections in folders and opens them in tabs of
one window: terminals, files and tunnels over SSH, and remote desktops over RDP
and VNC. Passwords and keys stay in an encrypted vault on this computer, or in
your HashiCorp Vault or OpenBao. Every session runs in a process of its own
that can't reach your files, your vault or the other sessions.

%prep
%setup -q -n %{name}-%{full_version} -a 1
mv %{name}-%{full_version}-vendor/vendor vendor
mkdir -p .cargo
mv %{name}-%{full_version}-vendor/cargo-vendor.toml .cargo/config.toml

%build
export CFLAGS="%{?build_cflags}" CXXFLAGS="%{?build_cxxflags}"
export RUSTFLAGS="%{build_rustflags} --remap-path-prefix=$PWD=."
export CARGO_BUILD_JOBS="%{_smp_build_ncpus}"
sh packaging/linux/build-programs.sh
# A second build in the same folder finds the one before.
rm -rf licences
python3 packaging/licences.py licences --target x86_64-unknown-linux-gnu

%install
sh packaging/linux/install.sh %{buildroot} %{_prefix} libexec/asya-connect

%check
# The project's own tests run in its CI for the same commit; here only what the package adds.
desktop-file-validate %{buildroot}%{_datadir}/applications/%{app_id}.desktop
appstreamcli validate --no-net %{buildroot}%{_datadir}/metainfo/%{app_id}.metainfo.xml
test "$(%{buildroot}%{_bindir}/asya-connect --version)" = 'Asya Connect %{full_version}'

%files
%license licences/LICENSE licences/THIRD-PARTY-LICENSES
%doc CHANGELOG.md
%{_bindir}/asya-connect
%dir %{_libexecdir}/asya-connect
%{_libexecdir}/asya-connect/asya-connect-worker
%{_datadir}/applications/%{app_id}.desktop
%{_datadir}/icons/hicolor/scalable/apps/%{app_id}.svg
%{_datadir}/icons/hicolor/symbolic/apps/%{app_id}-symbolic.svg
%{_datadir}/metainfo/%{app_id}.metainfo.xml
