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
if [ -d /run/systemd/system ]; then systemctl daemon-reload || echo "Warning: daemon-reload failed; retry on running systemd" >&2; fi

