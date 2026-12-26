#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Run only on a disposable CI runner. Boot a real legacy kernel & systemd,
# not a cgroup-v2 container. All payloads come from the single build job.
set -euo pipefail
image=$(realpath "$1")
packages=$(realpath "$2")
bin=$(realpath "$3")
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
mkdir -p "$work/payload/"{packages,bin,tests}
cp "$packages"/*.rpm "$packages"/*.deb "$packages"/*.tar.gz "$packages"/SHA256SUMS "$work/payload/packages/"
cp "$bin"/n2n-central-* "$work/payload/bin/"
cp "$here"/{test_package_lifecycle,test_systemd}.sh "$work/payload/tests/"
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
sh tests/test_systemd.sh "$PWD"/packages/*.rpm
echo 'CentOS 7 VM: kernel 3.10, booted systemd 219, RPM/tar lifecycle, TCP and UDP Edge services PASS'
GUEST
