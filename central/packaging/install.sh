#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Tar-only install/upgrade/uninstall. Do not mix with RPM/DEB.
set -eu
[ "$(id -u)" = 0 ] || { echo 'Run with root privileges' >&2; exit 1; }
cd "$(dirname "$0")"
if [ -f /var/lib/dpkg/status ] && dpkg-query -W -f='${Status}' n2n-central 2>/dev/null | grep -q 'install ok installed'; then
    echo 'DEB installed; use dpkg instead' >&2; exit 1
fi
if command -v rpm >/dev/null && rpm -q n2n-central >/dev/null 2>&1; then
    echo 'RPM installed; use rpm instead' >&2; exit 1
fi
case "${1:-}" in
 install|upgrade)
    sha256sum -c SHA256SUMS
    N2N_SKIP_NATIVE_BOOTSTRAP=1 sh setup.sh
    if [ -d /run/systemd/system ]; then
        units=$(systemctl list-units --all --type=service --no-legend --no-pager)
        instances=$(printf '%s\n' "$units" | awk '
            $1 ~ /^(n2n-central-edge(@.+)?|n2n-central-supernode)[.]service$/ {print $1}
            $2 ~ /^(n2n-central-edge(@.+)?|n2n-central-supernode)[.]service$/ {print $2}')
        for unit in $instances; do
            state=$(systemctl show -p ActiveState "$unit")
            case "$state" in
                ActiveState=inactive|ActiveState=failed) ;;
                *) echo "Stop $unit before changing binaries" >&2; exit 1 ;;
            esac
        done
    fi
    install -d /usr/local/sbin /usr/lib/systemd/system /usr/share/doc/n2n-central
    for name in edge supernode ctl keygen; do
        dst=/usr/local/sbin/n2n-central-$name
        tmp=$(mktemp "$dst.XXXXXX")
        install -m 0755 "n2n-central-$name" "$tmp"
        mv -f "$tmp" "$dst"
    done
    for unit in n2n-central-edge.service n2n-central-edge@.service n2n-central-supernode.service n2n-central-native-update.service n2n-central-native-update.path; do
        install -m 0644 "$unit" "/usr/lib/systemd/system/$unit"
    done
    for file in *.example *.md COPYING OPENSSL-LICENSE.txt BUILD-INFO.txt; do
        install -m 0644 "$file" "/usr/share/doc/n2n-central/$file"
    done
    if [ -f native-release.pem ]; then install -m 0644 native-release.pem /usr/share/doc/n2n-central/; fi
    if [ -d management ]; then
        install -d -m 0755 /usr/local/lib/n2n-central/management
        for file in management/*; do
            install -m 0644 "$file" "/usr/local/lib/n2n-central/management/${file##*/}"
        done
    fi
    sh setup.sh
    ;;
 uninstall)
    sh stop.sh
    for name in edge supernode ctl keygen; do rm -f "/usr/local/sbin/n2n-central-$name"; done
    for unit in n2n-central-edge.service n2n-central-edge@.service n2n-central-supernode.service n2n-central-native-update.service n2n-central-native-update.path; do rm -f "/usr/lib/systemd/system/$unit"; done
    rm -f /usr/share/doc/n2n-central/native-release.pem
    for file in *.example *.md COPYING OPENSSL-LICENSE.txt BUILD-INFO.txt; do
        rm -f "/usr/share/doc/n2n-central/$file"
    done
    if [ -d management ]; then
        for file in management/*; do rm -f "/usr/local/lib/n2n-central/management/${file##*/}"; done
        rmdir /usr/local/lib/n2n-central/management 2>/dev/null || :
    fi
    if [ -d /run/systemd/system ]; then systemctl daemon-reload || echo "Warning: daemon-reload failed; retry on running systemd" >&2; fi
    ;;
 *) echo "Usage: $0 install|upgrade|uninstall" >&2; exit 2 ;;
esac
echo 'Configuration and credentials retained. Start desired units explicitly after checking configuration.'

