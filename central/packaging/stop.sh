#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
if [ -d /run/systemd/system ]; then
    for unit in n2n-central-edge.service n2n-central-supernode.service; do
        systemctl stop "$unit"
        systemctl disable "$unit"
    done
fi
