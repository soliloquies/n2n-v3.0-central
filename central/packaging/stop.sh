#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
if [ -d /run/systemd/system ]; then
    loaded=$(systemctl list-units --all --type=service --no-legend --no-pager)
    installed=$(systemctl list-unit-files --type=service --no-legend --no-pager)
    links=$(find /etc/systemd/system /run/systemd/system -type l -name 'n2n-central-edge@?*.service' -printf '%f\n')
    instances=$(printf '%s\n%s\n%s\n' "$loaded" "$installed" "$links" |
        awk '$1 ~ /^n2n-central-edge@.+[.]service$/ {print $1}' | sort -u)
    for unit in $instances n2n-central-edge.service n2n-central-supernode.service; do
        systemctl stop "$unit"
        systemctl disable "$unit"
    done
fi
