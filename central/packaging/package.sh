#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
bin=$(realpath "$1")
out=$(realpath -m "$2")
here=$(cd "$(dirname "$0")" && pwd)
run=${CENTRAL_DEV_NUMBER:-${GITHUB_RUN_NUMBER:?}}
[[ "$run" =~ ^[0-9]+$ ]]
expected="v3.0-central.3-dev.$run"
for name in edge supernode ctl keygen; do
    "$bin/n2n-central-$name" --version | grep -Fx "Version: $expected"
done
mkdir -p "$out"
# Do not mix artifacts from different builds.
if compgen -G "$out/n2n-central*" >/dev/null; then echo "Output directory contains existing packages" >&2; exit 1; fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$bin" && sha256sum -c SHA256SUMS)
bundle="$work/n2n-central"
mkdir "$bundle"
cp -a "$bin"/. "$bundle/"
cp "$here"/{setup,stop,install}.sh "$bundle/"
mkdir -p "$bundle/management"
cp "$here/../management/"{*.py,dashboard.html,icon.svg,README.md,*.example} "$bundle/management/"
(cd "$bundle" && sha256sum management/* >> SHA256SUMS)
# Public trust defaults are supplied by the repository maintainer, never by
# the signing private key. Unconfigured builds remain lab-only and cannot
# activate native upgrades or enter the signed release job.
if [[ -n "${N2N_RELEASE_PUBLIC_KEY:-}" || -n "${N2N_RELEASE_KEY_SHA256:-}" ]]; then
    [[ -n "${N2N_RELEASE_PUBLIC_KEY:-}" && "${N2N_RELEASE_KEY_SHA256:-}" =~ ^[0-9a-f]{64}$ ]]
    printf '%s\n' "$N2N_RELEASE_PUBLIC_KEY" > "$bundle/native-release.pem"
    openssl pkey -pubin -in "$bundle/native-release.pem" -pubout -outform DER > "$work/trust.der"
    echo "$N2N_RELEASE_KEY_SHA256  $work/trust.der" | sha256sum -c -
    (cd "$bundle" && sha256sum native-release.pem >> SHA256SUMS)
fi
chmod 755 "$bundle"/*.sh
(cd "$bundle" && sha256sum -c SHA256SUMS && sha256sum setup.sh stop.sh install.sh >> SHA256SUMS)
tar -C "$work" -czf "$out/n2n-central-3.0.3-dev.$run-linux-amd64.tar.gz" n2n-central
root="$work/root"
mkdir -p "$root"/{usr/local/sbin,usr/lib/systemd/system,usr/share/doc/n2n-central,DEBIAN}
for name in edge supernode ctl keygen; do install -m 755 "$bin/n2n-central-$name" "$root/usr/local/sbin/"; done
install -d "$root/usr/local/lib/n2n-central/management"
install -m 644 "$bundle"/management/* "$root/usr/local/lib/n2n-central/management/"
install -m 644 "$bin"/*.service "$bin"/*.path "$root/usr/lib/systemd/system/"
install -m 644 "$bin"/*.example "$bin"/*.md "$bin"/{COPYING,OPENSSL-LICENSE.txt,BUILD-INFO.txt} "$root/usr/share/doc/n2n-central/"
cat > "$root/DEBIAN/control" <<DEB
Package: n2n-central
Version: 3.0.3~dev.$run
Architecture: amd64
Maintainer: n2n-central project
Depends: libc6 (>= 2.17), systemd, passwd
Description: n2n Central isolated Linux development test package
DEB
if [[ -f "$bundle/native-release.pem" ]]; then
    install -m 644 "$bundle/native-release.pem" "$root/usr/share/doc/n2n-central/"
fi
cp "$here/setup.sh" "$root/DEBIAN/postinst"
{ echo '#!/bin/sh'; echo 'set -eu'; echo 'if [ "$1" = remove ]; then'; tail -n +3 "$here/stop.sh"; echo 'fi'; } > "$root/DEBIAN/prerm"
cat > "$root/DEBIAN/postrm" <<'POST'
#!/bin/sh
set -eu
if [ -d /run/systemd/system ]; then systemctl daemon-reload || echo "Warning: daemon-reload failed; retry on running systemd" >&2; fi
POST
chmod 755 "$root/DEBIAN/"{postinst,prerm,postrm}
dpkg-deb -Zgzip --root-owner-group --build "$root" "$out/n2n-central_3.0.3-dev.$run"_amd64.deb
rm -rf "$root/DEBIAN"
top="$work/rpm"
mkdir -p "$top"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
cat > "$top/SPECS/central.spec" <<RPM
Name: n2n-central
Version: 3.0.3
Release: 0.dev.$run
Summary: n2n Central isolated Linux development test package
License: GPL-3.0-or-later AND Apache-2.0
BuildArch: x86_64
Requires: glibc >= 2.17
Requires: systemd, shadow-utils
%description
Central development package with static OpenSSL and glibc 2.17 baseline.
%install
mkdir -p "%{buildroot}"
cp -a "$root"/. "%{buildroot}/"
%post
$(cat "$here/setup.sh")
%preun
if [ "\$1" -eq 0 ]; then
$(cat "$here/stop.sh")
fi
%postun
if [ -d /run/systemd/system ]; then systemctl daemon-reload || echo "Warning: daemon-reload failed; retry on running systemd" >&2; fi
%files
/usr/local/sbin/n2n-central-*
/usr/lib/systemd/system/n2n-central-*.service
/usr/lib/systemd/system/n2n-central-*.path
/usr/share/doc/n2n-central
/usr/local/lib/n2n-central/management
RPM
# Assembly only; prevent RPM strip/debug hooks from changing audited bytes.
rpmbuild -bb --define "_topdir $top" --define '__os_install_post %{nil}' --define 'debug_package %{nil}' --define '_binary_payload w9.gzdio' --define '_binary_filedigest_algorithm 8' "$top/SPECS/central.spec"
cp "$top"/RPMS/x86_64/*.rpm "$out/"
# Optional management source bundle: no automatic service installation.
mkdir -p "$work/management"
cp "$bundle/management/"* "$work/management/"
install -m 0755 "$here/../management/install-upgrade.sh" "$work/management/"
(cd "$work/management" && sha256sum * > SHA256SUMS)
tar -C "$work" -czf "$out/n2n-central-management-3.0.3-dev.$run.tar.gz" management
(cd "$out" && sha256sum *.rpm *.deb *.tar.gz > SHA256SUMS)

