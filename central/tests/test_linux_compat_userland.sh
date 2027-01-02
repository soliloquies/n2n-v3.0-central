#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
bin=$1
tests=$2
src=$3
cat /etc/os-release
uname -a
getconf GNU_LIBC_VERSION
(cd "$bin" && sha256sum -c SHA256SUMS)
for name in edge supernode ctl keygen; do
    "$bin/n2n-central-$name" --version
    deps=$(ldd "$bin/n2n-central-$name")
    printf '%s\n' "$deps"
    if printf '%s\n' "$deps" | grep -E 'not found|libssl\.so|libcrypto\.so'; then
        exit 1
    fi
done
for name in guard authz wire config routes tls p2p p2p_edge host_info native_update native_worker; do timeout 60 "$tests/test-$name"; done
sh "$src/central/tests/test_keygen.sh" "$bin/n2n-central-keygen"
sh "$src/central/tests/test_startup.sh" "$bin/n2n-central-keygen" "$tests/test-startup"
sh "$src/central/tests/test_linux_live.sh" "$bin/n2n-central-keygen" "$bin/n2n-central-supernode" "$bin/n2n-central-ctl" "$tests/test-linux_live"
sh "$src/central/tests/test_history.sh" "$tests/test-history" "$bin/n2n-central-ctl"
sh "$src/central/tests/test_p2p_live.sh" "$bin/n2n-central-keygen" "$bin/n2n-central-supernode" "$bin/n2n-central-ctl" "$tests/test-p2p_live"
echo "Compatibility userland: version, keygen, startup, TLS/DTLS and live socket tests PASS"
