#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Run on AMD64 Linux with Docker, curl, rpm/rpmbuild and dpkg-deb.
# Builds locally; never pushes source, starts VPN services or publishes releases.
set -euo pipefail
src=$(cd "$(dirname "$0")/../.." && pwd)
cd "$src"
for tool in docker curl rpmbuild dpkg-deb git sha256sum; do command -v "$tool" >/dev/null || { echo "Required: $tool" >&2; exit 1; }; done
[[ $(uname -m) == x86_64 ]]
if [[ -n $(git status --porcelain --untracked-files=no) ]]; then
  echo 'Commit the candidate source locally first for exact build provenance.' >&2; exit 1
fi
run=$(sed -n 's/^#define CENTRAL_VERSION_DEV \([0-9][0-9]*\)$/\1/p' central/include/central_version.h)
[[ "$run" == 7 ]]
work=$(mktemp -d /tmp/native-candidate-build.XXXXXXXX)
mkdir -p "$work/input" "$work/output" "$work/cache" "$work/packages"
curl --fail --location --retry 3 --output "$work/input/openssl-3.5.10.tar.gz" https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz
echo "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03  $work/input/openssl-3.5.10.tar.gz" | sha256sum -c -
docker build -f central/build/linux-amd64-compat.Dockerfile -t central-compat-builder .
docker run --rm --network none -v "$src:/src:ro" -v "$work/input:/input:ro" -v "$work/cache:/cache" -v "$work/output:/out" -e "GIT_SHA=$(git rev-parse HEAD)" central-compat-builder bash /src/central/build/linux-amd64-compat.sh
# Test pure suites against the compiled glibc 2.17 binaries. Live systemd and
# remote upgrade/rollback are separate mandatory field acceptance gates.
for t in guard authz wire config routes tls p2p p2p_edge host_info native_update native_worker; do "$work/output/test-bin/test-$t"; done
CENTRAL_DEV_NUMBER="$run" bash central/packaging/package.sh "$work/output/bin" "$work/packages"
(cd "$work/packages" && sha256sum -c SHA256SUMS)
printf '\nCandidate packages: %s\nNot a production release; run the field acceptance checklist.\n' "$work/packages"
