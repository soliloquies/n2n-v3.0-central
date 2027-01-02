#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Never replace an existing config or identity. Never start an unconfigured service.
set -eu
if ! getent group n2n-central >/dev/null; then groupadd -r n2n-central; fi
if ! getent passwd n2n-central >/dev/null; then
    useradd -r -g n2n-central -d /etc/n2n-central -s /sbin/nologin n2n-central
fi
if [ ! -e /etc/n2n-central ] && [ ! -L /etc/n2n-central ]; then
    install -d -m 0750 -o root -g n2n-central /etc/n2n-central
fi
if [ ! -e /etc/n2n-central/edges ] && [ ! -L /etc/n2n-central/edges ]; then
    install -d -m 0700 -o root -g root /etc/n2n-central/edges
fi
if [ ! -e /var/lib/n2n-central ] && [ ! -L /var/lib/n2n-central ]; then
    install -d -m 0700 -o n2n-central -g n2n-central /var/lib/n2n-central
fi
# Host ID is separate from enrollment credentials and survives package upgrades.
# Refuse symlink or non-root-owned config directory; never overwrite an identity.
if [ -d /etc/n2n-central ] && [ ! -L /etc/n2n-central ] &&
   [ "$(stat -c %u /etc/n2n-central)" = 0 ] &&
   [ ! -e /etc/n2n-central/host-id ] && [ ! -L /etc/n2n-central/host-id ]; then
    (umask 077
     tmp=$(mktemp /etc/n2n-central/.host-id.XXXXXXXX)
     trap 'rm -f "$tmp"' EXIT HUP INT TERM
     cat /proc/sys/kernel/random/uuid > "$tmp"
     ln "$tmp" /etc/n2n-central/host-id || [ -f /etc/n2n-central/host-id ])
fi
# Root-owned native update data, separate from the unprivileged Web service.
# Merely installing the package does not enable remote updates.
for dir in /var/lib/n2n-central-native /var/lib/n2n-central-native/inbox /var/lib/n2n-central-native/ready /var/lib/n2n-central-native/txn; do
    if [ ! -e "$dir" ] && [ ! -L "$dir" ]; then install -d -m 0700 -o root -g root "$dir"; fi
    if [ -L "$dir" ] || [ ! -d "$dir" ] || [ "$(stat -c '%u:%a' "$dir")" != "0:700" ]; then
        echo "Unsafe native update directory: $dir" >&2; exit 1
    fi
done
if [ -d /run/systemd/system ]; then systemctl daemon-reload || echo "Warning: daemon-reload failed; retry on running systemd" >&2; fi


# Central repository remains local to the service account; no HTTP endpoint
# or GitHub credential is required on the Edge.
if [ ! -e /var/lib/n2n-central/native-releases ] && [ ! -L /var/lib/n2n-central/native-releases ] &&
   [ -d /var/lib/n2n-central ] && [ ! -L /var/lib/n2n-central ] &&
   [ "$(stat -c %U /var/lib/n2n-central)" = n2n-central ]; then
    runuser -u n2n-central -- mkdir -m 0700 /var/lib/n2n-central/native-releases || echo "Native repository initialization failed" >&2
fi
# Bootstrap the maintainer's pinned public key only; preserve local overrides.
trust=/usr/share/doc/n2n-central
conf=/etc/n2n-central
if [ "${N2N_SKIP_NATIVE_BOOTSTRAP:-0}" != 1 ] && [ -f "$trust/native-release.pem" ] &&
   [ -d "$conf" ] && [ ! -L "$conf" ] && [ "$(stat -c %u "$conf")" = 0 ] &&
   [ -z "$(find "$conf" -maxdepth 0 -perm /022 -print)" ]; then
    if [ ! -e "$conf/native-release.pem" ] && [ ! -L "$conf/native-release.pem" ]; then
        install -m 0644 "$trust/native-release.pem" "$conf/native-release.pem" ||
        echo 'Native upgrade trust initialization failed; forwarding unaffected.' >&2
    fi
    # Only auto-enable official defaults on a standalone host. A configured
    # custom key remains operator-managed. No resident Agent is installed.
    if [ -d /run/systemd/system ] && [ ! -e /var/lib/n2n-central-native/journal ] &&
       [ ! -e "$conf/supernode.conf" ] && [ ! -L "$conf/supernode.conf" ] &&
       [ ! -L "$conf/native-release.pem" ] &&
       cmp -s "$conf/native-release.pem" "$trust/native-release.pem" &&
       ! systemctl is-active --quiet n2n-central-supernode.service &&
       ! systemctl is-enabled --quiet n2n-central-supernode.service; then
        systemctl enable n2n-central-native-update.service &&
        systemctl enable n2n-central-native-update.path &&
        systemctl start n2n-central-native-update.path ||
        echo 'Native upgrade activation failed; forwarding is unaffected.' >&2
    fi
fi
