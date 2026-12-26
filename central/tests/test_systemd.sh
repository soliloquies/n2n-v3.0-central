#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Root-only disposable systemd CI runner. Use the actual packaged units.
set -eu
pkg=$(realpath "$1")
previous=${2:-}
if [ -n "$previous" ]; then previous=$(realpath "$previous"); fi
case "$pkg" in
    *.rpm) install_pkg() { rpm -Uvh --replacepkgs "${1:-$pkg}"; }; remove_pkg() { rpm -e n2n-central; } ;;
    *.deb) install_pkg() { dpkg -i "${1:-$pkg}"; }; remove_pkg() { dpkg -r n2n-central; } ;;
    *) exit 2 ;;
esac
test "$(id -u)" = 0
test -d /run/systemd/system
test -c /dev/net/tun
test ! -e /etc/n2n-central
if ip link show n2nc0; then echo "Unexpected TAP n2nc0" >&2; exit 1; fi
cleanup() {
    systemctl stop n2n-central-edge@management n2n-central-edge@business n2n-central-edge@collision n2n-central-edge n2n-central-supernode || :
    journalctl -u n2n-central-edge@management -u n2n-central-edge@business -u n2n-central-edge@collision -u n2n-central-edge -u n2n-central-supernode --no-pager -n 60 || :
    if ip link show n2ncpersist >/dev/null 2>&1; then ip tuntap del dev n2ncpersist mode tap || :; fi
    if [ -z "${removed:-}" ]; then remove_pkg || :; fi
    rm -rf /etc/n2n-central
}
trap cleanup EXIT
install_pkg "${previous:-$pkg}"
cd /etc/n2n-central
umask 077
/usr/local/sbin/n2n-central-keygen --init-server server.key
/usr/local/sbin/n2n-central-keygen --edge server.key one.grant one.key
/usr/local/sbin/n2n-central-keygen --edge server.key two.grant two.key
/usr/local/sbin/n2n-central-keygen --edge server.key three.grant three.key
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

# Two actual template services on the SAME host, different keys/communities.
systemctl stop n2n-central-edge
{
    cat edges.conf
    printf '[community:Business]\nsubnet=10.77.13.0/24\n[edge:two]\ncommunity=Business\nip=10.77.13.11\nkey='
    cat two.grant; printf '\nenabled=true\n[edge:three]\ncommunity=Business\nip=10.77.13.12\nkey='
    cat three.grant; printf '\nenabled=true\n'
} > candidate
chown n2n-central:n2n-central candidate
mv candidate edges.conf
systemctl reload n2n-central-supernode
edge_config() {
    { printf 'server=127.0.0.1:57654\ntransport=%s\ninterface=%s\nkey=' "$3" "$4"; cat "$2.key"; printf '\n'; } > "edges/$1.conf"
}
ctl() { /usr/local/sbin/n2n-central-ctl "$@"; }
wait_edge() {
    for i in $(seq 1 50); do
        if ctl show "$1" | grep -q "online $2" && ip -4 addr show dev "$3" | grep -q "$4"; then return 0; fi
        sleep 1
    done
    return 1
}
wait_offline() {
    for i in $(seq 1 35); do
        if ctl show "$1" | grep -q offline; then return 0; fi
        sleep 1
    done
    return 1
}
wait_offline one
edge_config management one tcp n2nc0
edge_config business two auto n2nc1
systemctl enable n2n-central-edge@management n2n-central-edge@business
systemctl start n2n-central-edge@management n2n-central-edge@business
systemctl is-enabled n2n-central-edge@management
systemctl is-enabled n2n-central-edge@business
wait_edge one tcp n2nc0 10.77.12.11/24
wait_edge two udp n2nc1 10.77.13.11/24
ctl show one | grep 'one CI 10.77.12.11'
ctl show two | grep 'two Business 10.77.13.11'
mgmt_pid=$(systemctl show -p MainPID n2n-central-edge@management)
mgmt_link=$(cat /sys/class/net/n2nc0/ifindex)
# Reject a distinct valid key trying to take an existing interface.
edge_config collision three tcp n2nc0
systemctl start n2n-central-edge@collision || :
for i in $(seq 1 10); do
    if systemctl show -p ExecMainStatus n2n-central-edge@collision | grep -q '=2$'; then break; fi
    sleep 1
done
systemctl show -p ExecMainStatus n2n-central-edge@collision | grep '=2$'
ctl show three | grep offline
test "$(cat /sys/class/net/n2nc0/ifindex)" = "$mgmt_link"
# Also refuse an unrelated existing Linux interface.
edge_config collision three tcp lo
if /usr/local/sbin/n2n-central-edge --config "$PWD/edges/collision.conf"; then exit 1; else test "$?" -eq 2; fi
# Refuse an unattached persistent TAP too; do not delete or reconfigure it.
ip tuntap add dev n2ncpersist mode tap
persist_index=$(cat /sys/class/net/n2ncpersist/ifindex)
edge_config collision three tcp n2ncpersist
if /usr/local/sbin/n2n-central-edge --config "$PWD/edges/collision.conf"; then exit 1; else test "$?" -eq 2; fi
test "$(cat /sys/class/net/n2ncpersist/ifindex)" = "$persist_index"
ip tuntap del dev n2ncpersist mode tap
# Automatic selection with occupied n2nc0; explicit UDP and then TCP.
systemctl stop n2n-central-edge@business
wait_offline two
if ip link show n2nc1; then exit 1; fi
edge_config business two udp auto
systemctl start n2n-central-edge@business
wait_edge two udp n2nc1 10.77.13.11/24
systemctl stop n2n-central-edge@business
wait_offline two
edge_config business two tcp n2nc1
systemctl start n2n-central-edge@business
wait_edge two tcp n2nc1 10.77.13.11/24
test "$(systemctl show -p MainPID n2n-central-edge@management)" = "$mgmt_pid"
test "$(cat /sys/class/net/n2nc0/ifindex)" = "$mgmt_link"
wait_edge one tcp n2nc0 10.77.12.11/24
# Now change management to UDP and AUTO, keeping business unchanged.
business_pid=$(systemctl show -p MainPID n2n-central-edge@business)
business_link=$(cat /sys/class/net/n2nc1/ifindex)
for mode in udp auto; do
    systemctl stop n2n-central-edge@management
    wait_offline one
    edge_config management one "$mode" n2nc0
    systemctl start n2n-central-edge@management
    wait_edge one udp n2nc0 10.77.12.11/24
    test "$(systemctl show -p MainPID n2n-central-edge@business)" = "$business_pid"
    test "$(cat /sys/class/net/n2nc1/ifindex)" = "$business_link"
    wait_edge two tcp n2nc1 10.77.13.11/24
done
# Reinstall preserves both enabled instances, configuration and keys.
systemctl stop n2n-central-edge@management n2n-central-edge@business n2n-central-supernode
sha256sum server.key edge.conf edges.conf supernode.conf edges/*.conf > /tmp/central-systemd-config-sha
install_pkg
sha256sum -c /tmp/central-systemd-config-sha
systemctl is-enabled n2n-central-edge@management
systemctl is-enabled n2n-central-edge@business
systemctl start n2n-central-supernode
for i in $(seq 1 30); do
    if ctl status | grep -q 'online=0'; then break; fi
    sleep 1
done
ctl status | grep 'online=0'
systemctl start n2n-central-edge@management n2n-central-edge@business
wait_edge one udp n2nc0 10.77.12.11/24
wait_edge two tcp n2nc1 10.77.13.11/24
business_link=$(cat /sys/class/net/n2nc1/ifindex)
sed '/\[edge:one\]/,/\[community:Business\]/s/enabled=true/enabled=false/' edges.conf > candidate
chown n2n-central:n2n-central candidate
mv candidate edges.conf
systemctl reload n2n-central-supernode
ctl show one | grep offline
wait_edge two tcp n2nc1 10.77.13.11/24
test "$(cat /sys/class/net/n2nc1/ifindex)" = "$business_link"
# Package removal stops and disables loaded template instances, retains files.
sha256sum server.key edge.conf edges.conf supernode.conf edges/*.conf > /tmp/central-systemd-config-sha
remove_pkg
removed=1
sha256sum -c /tmp/central-systemd-config-sha
if ip link show n2nc0; then exit 1; fi
if ip link show n2nc1; then exit 1; fi
test ! -L /etc/systemd/system/multi-user.target.wants/n2n-central-edge@management.service
test ! -L /etc/systemd/system/multi-user.target.wants/n2n-central-edge@business.service
echo 'Same-host systemd multi-Edge TCP/UDP/AUTO, conflict, restart, revocation, package lifecycle PASS'

if [ "${CENTRAL_TEST_REBOOT:-0}" = 1 ]; then
    install_pkg
    sed '/\[edge:one\]/,/\[community:Business\]/s/enabled=false/enabled=true/' edges.conf > candidate
    chown n2n-central:n2n-central candidate
    mv candidate edges.conf
    systemctl enable n2n-central-supernode n2n-central-edge@management n2n-central-edge@business
    trap - EXIT
fi
