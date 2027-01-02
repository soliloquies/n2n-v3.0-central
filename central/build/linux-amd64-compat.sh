#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build inside a CentOS 7 / manylinux2014 x86_64 environment.
set -euo pipefail
src=/src
out=/out
work=/tmp/central-compat
archive=/input/openssl-3.5.10.tar.gz
version=3.5.10
digest=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
: "${GIT_SHA:?set GIT_SHA}"
test "$(uname -m)" = x86_64
test "$(getconf GNU_LIBC_VERSION)" = "glibc 2.17"
printf '%s  %s\n' "$digest" "$archive" | sha256sum -c -
mkdir -p "$work" "$out/bin" "$out/test-bin"
tar -xzf "$archive" -C "$work"
cd "$work/openssl-$version"
prefix="/cache/openssl-$version"
# Exact cache key in Actions includes the archive hash and builder inputs.
if [[ ! -f "$prefix/.complete" ]]; then
rm -rf "$prefix"
# No shared crypto libraries, external providers or reliance on host OpenSSL.
./Configure linux-x86_64 no-shared no-module no-tests no-zlib no-zstd no-brotli \
  --prefix="$prefix" --libdir=lib --openssldir=/etc/n2n-central/openssl \
  -march=x86-64 -mtune=generic
make -j4
make install_sw
touch "$prefix/.complete"
fi
gcc --version
getconf GNU_LIBC_VERSION
test -f "$prefix/lib/libssl.a"
test -f "$prefix/lib/libcrypto.a"
cd "$work"
flags=(-std=c99 -Wall -Wextra -Werror -pedantic -O2 -march=x86-64 -mtune=generic
  -I"$src/central/include" -I"$prefix/include")
libs=("$prefix/lib/libssl.a" "$prefix/lib/libcrypto.a" -pthread -ldl -lrt -static-libgcc)
common=("$src"/central/src/central_{guard,authz,wire,config,tls,sessions,startup}.c)
date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
metadata=(-DCENTRAL_GIT_COMMIT=\"$GIT_SHA\" -DCENTRAL_BUILD_DATE=\"$date_utc\")
for name in edge supernode ctl keygen; do
  if [[ "$name" == keygen ]]; then file=central_keygen; else file=linux_$name; fi
  gcc "${flags[@]}" "${metadata[@]}" "${common[@]}" "$src/central/src/$file.c" "${libs[@]}" -o "$out/bin/n2n-central-$name"
done
for test in guard authz wire config routes tls startup linux_live host_info native_update native_worker history p2p p2p_edge p2p_live; do
  gcc "${flags[@]}" "${common[@]}" "$src/central/tests/test_$test.c" "${libs[@]}" -o "$out/test-bin/test-$test"
done
# Check exact ELF ABI, no shared OpenSSL or nonstandard shared dependency.
for exe in "$out"/bin/n2n-central-* "$out"/test-bin/test-*; do
  echo "Audit $exe"
  readelf -d "$exe"
  readelf -h "$exe" | grep -F 'Advanced Micro Devices X86-64'
  if readelf -d "$exe" | grep -Eq 'RPATH|RUNPATH'; then exit 1; fi
  while IFS= read -r soname; do
    case "$soname" in
      libc.so.6|libdl.so.2|libpthread.so.0|librt.so.1|libm.so.6|libgcc_s.so.1) ;;
      *) echo "Unexpected shared dependency: $soname"; exit 1 ;;
    esac
  done < <(readelf -d "$exe" | sed -n 's/.*Shared library: \[\([^]]*\)\].*/\1/p')
  versions=$(readelf --version-info "$exe")
  if grep -q GLIBC_PRIVATE <<<"$versions"; then exit 1; fi
  highest=$(grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' <<<"$versions" | sed 's/GLIBC_//' | sort -Vu | tail -1)
  test -n "$highest"
  test "$(printf '%s\n' "$highest" 2.17 | sort -V | tail -1)" = 2.17
  printf 'Maximum required GLIBC version: %s\n' "$highest"
done
cp "$src/COPYING" "$out/bin/"
cp "$work/openssl-$version/LICENSE.txt" "$out/bin/OPENSSL-LICENSE.txt"
cp "$src/docs/linux-development-test.md" "$src/docs/linux-amd64-compat.md" "$src/docs/deploy-supernode.md" "$src/docs/deploy-edge.md" "$src/docs/customer-edge.md" "$src/docs/stability-dev2.md" "$src/docs/central-dev2.2.md" "$src/docs/central-p2p.md" "$out/bin/"
cp "$src"/central/systemd/*.service "$src"/central/systemd/*.path "$src"/central/config/*.example "$out/bin/"
printf 'Git Commit: %s\nBuild Date: %s\nTarget: x86_64 glibc >=2.17\nOpenSSL: %s (static)\nOpenSSL source SHA256: %s\n' \
  "$GIT_SHA" "$date_utc" "$version" "$digest" > "$out/bin/BUILD-INFO.txt"
cd "$out/bin"
sha256sum n2n-central-* *.example COPYING OPENSSL-LICENSE.txt *.md BUILD-INFO.txt > SHA256SUMS

# Separate never-published versions for the actual systemd upgrade/rollback
# gate. Same toolchain and static crypto; v10 deliberately fails service
# startup via its unit, not via a production code path.
if [[ "${CENTRAL_BUILD_UPGRADE_FIXTURES:-0}" == 1 ]]; then
    for number in 9 10; do
        dst="$out/fixture$number";mkdir -p "$dst";cp -a "$out/bin/." "$dst/"
        for name in edge supernode ctl keygen; do
            if [[ "$name" == keygen ]]; then file=central_keygen; else file=linux_$name; fi
            gcc "${flags[@]}" "${metadata[@]}" -DCENTRAL_VERSION_DEV="$number" "${common[@]}" "$src/central/src/$file.c" "${libs[@]}" -o "$dst/n2n-central-$name"
        done
        if [[ "$number" == 10 ]]; then
            sed -i 's|^ExecStart=.*|ExecStart=/bin/false|' "$dst/n2n-central-edge.service" "$dst/n2n-central-edge@.service"
        fi
        printf '\nTEST ONLY: not a release artifact\n' >> "$dst/BUILD-INFO.txt"
        (cd "$dst" && sha256sum n2n-central-* *.example COPYING OPENSSL-LICENSE.txt *.md BUILD-INFO.txt > SHA256SUMS)
    done
fi
