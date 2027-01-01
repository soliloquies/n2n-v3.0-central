#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Disposable container only. Full systemd boot is tested separately.
set -eu
format=$1
packages=$2
bin=$3
(cd "$packages" && sha256sum -c SHA256SUMS)
case "$format" in
 rpm)
    set -- "$packages"/*.rpm
    install_pkg() { rpm -Uvh --replacepkgs "$1"; }
    remove_pkg() { rpm -e n2n-central; }
    ;;
 deb)
    set -- "$packages"/*.deb
    install_pkg() { dpkg -i "$1"; }
    remove_pkg() { dpkg -r n2n-central; }
    ;;
 tar)
    set -- "$packages"/n2n-central-*-linux-amd64.tar.gz
    tar -xzf "$1" -C /tmp
    install_pkg() { sh /tmp/n2n-central/install.sh install; }
    remove_pkg() { sh /tmp/n2n-central/install.sh uninstall; }
    ;;
 *) exit 2 ;;
esac
pkg=$1
# No placeholder configuration or private credentials should be installed.
install_pkg "$pkg"
for name in edge supernode ctl keygen; do
    cmp "$bin/n2n-central-$name" "/usr/local/sbin/n2n-central-$name"
    "/usr/local/sbin/n2n-central-$name" --version
done
test -f /usr/local/lib/n2n-central/management/dashboard.html
test -f /usr/local/lib/n2n-central/management/web.py
test ! -e /usr/lib/systemd/system/n2n-central-web.service
test ! -e /etc/n2n-central/server.key
test ! -e /etc/n2n-central/edge.conf
test ! -e /etc/n2n-central/edges.conf
test ! -e /etc/n2n-central/supernode.conf
umask 077
runuser -u n2n-central -- /usr/local/sbin/n2n-central-keygen --init-server /tmp/test-server.key
install -m 0600 -o n2n-central -g n2n-central /tmp/test-server.key /etc/n2n-central/server.key
rm -f /tmp/test-server.key
printf 'retained test config\n' > /etc/n2n-central/edge.conf
printf 'retained instance config\n' > /etc/n2n-central/edges/management.conf
(cd /etc/n2n-central && sha256sum server.key edge.conf edges/management.conf > /tmp/config-checksums)
stat -c "%a %u %g %n" /etc/n2n-central/server.key /etc/n2n-central/edge.conf /etc/n2n-central/edges/management.conf > /tmp/config-modes
install_pkg "$pkg"
(cd /etc/n2n-central && sha256sum -c /tmp/config-checksums)
stat -c "%a %u %g %n" /etc/n2n-central/server.key /etc/n2n-central/edge.conf /etc/n2n-central/edges/management.conf | cmp /tmp/config-modes -
for name in edge supernode ctl keygen; do cmp "$bin/n2n-central-$name" "/usr/local/sbin/n2n-central-$name"; done
dir=/usr/lib/systemd/system
systemctl --version
test -f "$dir/n2n-central-edge@.service"
cp "$dir/n2n-central-edge@.service" /tmp/n2n-central-edge@verify.service
if ! systemd-analyze verify "$dir/n2n-central-supernode.service" "$dir/n2n-central-edge.service" /tmp/n2n-central-edge@verify.service > /tmp/unit-verify.log 2>&1; then
    cat /tmp/unit-verify.log; exit 1
fi
cat /tmp/unit-verify.log
if grep -Ei "Unknown (lvalue|key|section)|Failed to parse" /tmp/unit-verify.log; then exit 1; fi
rm -f /tmp/n2n-central-edge@verify.service
remove_pkg
test ! -e "$dir/n2n-central-edge@.service"
(cd /etc/n2n-central && sha256sum -c /tmp/config-checksums)
stat -c "%a %u %g %n" /etc/n2n-central/server.key /etc/n2n-central/edge.conf /etc/n2n-central/edges/management.conf | cmp /tmp/config-modes -
for name in edge supernode ctl keygen; do test ! -e "/usr/local/sbin/n2n-central-$name"; done
echo "$format lifecycle, binary identity, configuration retention and unit verification PASS"

