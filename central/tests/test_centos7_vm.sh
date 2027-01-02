#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Run only on a disposable CI runner. Boot a real legacy kernel & systemd,
# not a cgroup-v2 container. All payloads come from the single build job.
set -euo pipefail
image=$(realpath "$1")
packages=$(realpath "$2")
bin=$(realpath "$3")
previous=$(realpath "$4")
fixtures=$(realpath "$5")
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
cleanup() {
    if [[ -f "$work/qemu.pid" ]]; then kill "$(cat "$work/qemu.pid")" 2>/dev/null || :; fi
    if [[ -f "$work/serial.log" ]]; then tail -n 100 "$work/serial.log"; fi
    rm -rf "$work"
}
trap cleanup EXIT
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
cat > "$work/user-data" <<CLOUD
#cloud-config
ssh_pwauth: false
disable_root: true
ssh_authorized_keys:
  - $(cat "$work/key.pub")
CLOUD
printf 'instance-id: central-ci\nlocal-hostname: central-ci\n' > "$work/meta-data"
cloud-localds "$work/seed.img" "$work/user-data" "$work/meta-data"
qemu-img create -f qcow2 -F qcow2 -b "$image" "$work/guest.qcow2" 12G
accel=(-accel tcg -cpu max)
if [[ -w /dev/kvm ]]; then accel=(-accel kvm -cpu host); fi
port=22222
qemu-system-x86_64 "${accel[@]}" -m 2048 -smp 2 -display none -monitor none     -drive "file=$work/guest.qcow2,format=qcow2,if=virtio"     -drive "file=$work/seed.img,format=raw,if=virtio,readonly=on"     -nic "user,model=virtio-net-pci,restrict=on,hostfwd=tcp:127.0.0.1:$port-:22"     -serial "file:$work/serial.log" -pidfile "$work/qemu.pid" -daemonize
opts=(-i "$work/key" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5
      -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$work/known_hosts")
guest=(ssh "${opts[@]}" -p "$port" centos@127.0.0.1)
for i in $(seq 1 90); do
    kill -0 "$(cat "$work/qemu.pid")"
    if "${guest[@]}" 'sudo -n true'; then break; fi
    sleep 5
done
"${guest[@]}" 'sudo -n true'
# Send verified packages and scripts over a loopback-only SSH connection.
# Old OpenSSH lacks SFTP compatibility with modern scp defaults; use tar/stdin.
mkdir -p "$work/payload/"{packages,bin,tests,previous,fixtures}
cp "$fixtures"/*.rpm "$work/payload/fixtures/"
cp "$previous"/*.rpm "$work/payload/previous/"
cp "$packages"/*.rpm "$packages"/*.deb "$packages"/*.tar.gz "$packages"/SHA256SUMS "$work/payload/packages/"
cp "$bin"/n2n-central-* "$work/payload/bin/"
cp "$here"/{test_package_lifecycle,test_systemd,test_native_tunnel_vm}.sh "$work/payload/tests/"
tar -C "$work/payload" -czf - . | "${guest[@]}" 'mkdir -p /tmp/central-payload && tar -xzf - -C /tmp/central-payload'
"${guest[@]}" 'sudo -n bash -se' <<'GUEST'
set -euo pipefail
uname -r | grep '^3\.10\.'
systemctl --version | grep '^systemd 219'
getconf GNU_LIBC_VERSION | grep '2\.17'
getenforce
modprobe tun
test -c /dev/net/tun
cd /tmp/central-payload
sh tests/test_package_lifecycle.sh rpm "$PWD/packages" "$PWD/bin"
# Remove test-only retained credentials in this disposable VM between formats.
rm -rf /etc/n2n-central
sh tests/test_package_lifecycle.sh tar "$PWD/packages" "$PWD/bin"
rm -rf /etc/n2n-central
CENTRAL_TEST_REBOOT=1 sh tests/test_systemd.sh "$PWD"/packages/*.rpm "$PWD"/previous/*.rpm
cat /proc/sys/kernel/random/boot_id > /var/tmp/central-boot-id
shutdown -r +1
GUEST
# Require actual new boot ID and both enabled Edge services registered.
for i in $(seq 1 90); do
    kill -0 "$(cat "$work/qemu.pid")"
    if "${guest[@]}" 'old=$(sudo -n cat /var/tmp/central-boot-id) && new=$(cat /proc/sys/kernel/random/boot_id) && test -n "$old" && test -n "$new" && test "$old" != "$new" && sudo -n /usr/local/sbin/n2n-central-ctl status | grep -q "online=2" && sudo -n /sbin/ip -4 addr show dev n2nc0 | grep -q 10.77.12.11/24 && sudo -n /sbin/ip -4 addr show dev n2nc1 | grep -q 10.77.13.11/24'; then break; fi
    sleep 5
done
"${guest[@]}" 'old=$(sudo -n cat /var/tmp/central-boot-id) && new=$(cat /proc/sys/kernel/random/boot_id) && test -n "$old" && test -n "$new" && test "$old" != "$new" && sudo -n systemctl is-active n2n-central-supernode && sudo -n systemctl is-active n2n-central-edge@management && sudo -n systemctl is-active n2n-central-edge@business && sudo -n /usr/local/sbin/n2n-central-ctl status | grep "online=2" && sudo -n /sbin/ip -4 addr show dev n2nc0 | grep 10.77.12.11/24 && sudo -n /sbin/ip -4 addr show dev n2nc1 | grep 10.77.13.11/24'
echo 'CentOS 7 VM: kernel 3.10, actual reboot, dev.1 upgrade, multi-instance systemd services PASS'

"${guest[@]}" 'sudo -n env CENTRAL_DISPOSABLE_VM=1 bash /tmp/central-payload/tests/test_native_tunnel_vm.sh /tmp/central-payload/packages/*.rpm /tmp/central-payload/fixtures/*dev.9*.rpm /tmp/central-payload/fixtures/*dev.10*.rpm /tmp/central-payload/bin'
