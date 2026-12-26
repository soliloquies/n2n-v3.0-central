#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Root-only disposable systemd CI runner. Use the actual packaged units.
set -eu
pkg=$(realpath "$1")
case "$pkg" in
    *.rpm) install_pkg() { rpm -Uvh --replacepkgs "$pkg"; }; remove_pkg() { rpm -e n2n-central; } ;;
    *.deb) install_pkg() { dpkg -i "$pkg"; }; remove_pkg() { dpkg -r n2n-central; } ;;
    *) exit 2 ;;
esac
test "$(id -u)" = 0
test -d /run/systemd/system
test -c /dev/net/tun
test ! -e /etc/n2n-central
if ip link show n2nc0; then echo "Unexpected TAP n2nc0" >&2; exit 1; fi
cleanup() {
    systemctl stop n2n-central-edge n2n-central-supernode || :
    journalctl -u n2n-central-edge -u n2n-central-supernode --no-pager -n 60 || :
    remove_pkg || :
    rm -rf /etc/n2n-central
}
trap cleanup EXIT
install_pkg
cd /etc/n2n-central
umask 077
/usr/local/sbin/n2n-central-keygen --init-server server.key
/usr/local/sbin/n2n-central-keygen --edge server.key one.grant one.key
{
    printf '[community:CI]\nsubnet=10.77.12.0/24\n[edge:one]\ncommunity=CI\nip=10.77.12.11\nkey='
    cat one.grant; printf '\nenabled=true\n'
} > edges.conf
printf 'listen=127.0.0.1\nport=57654\nedge-config=/etc/n2n-central/edges.conf\nserver-key-file=/etc/n2n-central/server.key\nsession-timeout=15\n' > supernode.conf
{ printf 'server=127.0.0.1:57654\ntransport=tcp\nkey='; cat one.key; printf '\n'; } > edge.conf
chown n2n-central:n2n-central server.key edges.conf supernode.conf
systemctl start n2n-central-supernode
systemctl start n2n-central-edge
for i in $(seq 1 30); do
    if /usr/local/sbin/n2n-central-ctl status | grep -q 'online=1 tcp=1' && ip -4 addr show dev n2nc0 | grep -q '10.77.12.11/24'; then break; fi
    sleep 1
done
systemctl is-active n2n-central-supernode
systemctl is-active n2n-central-edge
/usr/local/sbin/n2n-central-ctl status | grep 'online=1 tcp=1'
ip -4 addr show dev n2nc0 | grep '10.77.12.11/24'
systemctl reload n2n-central-supernode
/usr/local/sbin/n2n-central-ctl status | grep 'online=1 tcp=1'
systemctl stop n2n-central-edge
if ip link show n2nc0; then echo "Unexpected TAP n2nc0" >&2; exit 1; fi
# Test actual forced UDP with services, including legacy kernels in the VM.
sed -i 's/transport=tcp/transport=udp/' edge.conf
systemctl start n2n-central-edge
for i in $(seq 1 40); do
    if /usr/local/sbin/n2n-central-ctl status | grep -q 'online=1 tcp=0 udp=1' && ip -4 addr show dev n2nc0 | grep -q '10.77.12.11/24'; then break; fi
    sleep 1
done
/usr/local/sbin/n2n-central-ctl status | grep 'online=1 tcp=0 udp=1'
ip -4 addr show dev n2nc0 | grep '10.77.12.11/24'
systemctl stop n2n-central-edge
systemctl stop n2n-central-supernode
sha256sum server.key edge.conf edges.conf supernode.conf > /tmp/central-systemd-config-sha
install_pkg
sha256sum -c /tmp/central-systemd-config-sha
systemctl start n2n-central-supernode
# Type=simple returns before the application listens. Require bounded readiness.
for i in $(seq 1 30); do
    if /usr/local/sbin/n2n-central-ctl status | grep -q "online=0"; then break; fi
    sleep 1
done
systemctl is-active n2n-central-supernode
/usr/local/sbin/n2n-central-ctl status | grep "online=0"
systemctl start n2n-central-edge
for i in $(seq 1 40); do
    if /usr/local/sbin/n2n-central-ctl status | grep -q "online=1 tcp=0 udp=1" && ip -4 addr show dev n2nc0 | grep -q "10.77.12.11/24"; then break; fi
    sleep 1
done
systemctl is-active n2n-central-edge
/usr/local/sbin/n2n-central-ctl status | grep "online=1 tcp=0 udp=1"
ip -4 addr show dev n2nc0 | grep "10.77.12.11/24"
echo 'Actual systemd units and packaged upgrade PASS (see uname and systemctl version for kernel/userland)'
