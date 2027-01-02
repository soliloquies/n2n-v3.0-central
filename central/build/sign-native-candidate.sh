#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Sign only after all CI jobs. Private key is never an artifact.
set -euo pipefail
umask 077
out=$(realpath "$1"); rollback=$(realpath "$2")
here=$(cd "$(dirname "$0")/.." && pwd)
: "${N2N_RELEASE_SIGNING_KEY:?protected signing secret missing}"
: "${N2N_RELEASE_PUBLIC_KEY:?trusted public key missing}"
[[ "${N2N_RELEASE_KEY_SHA256:-}" =~ ^[0-9a-f]{64}$ ]]
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s\n' "$N2N_RELEASE_SIGNING_KEY" > "$work/key.pem"
unset N2N_RELEASE_SIGNING_KEY
printf '%s\n' "$N2N_RELEASE_PUBLIC_KEY" > "$work/pub.pem"
openssl pkey -pubin -in "$work/pub.pem" -pubout -outform DER > "$work/public.der"
openssl pkey -in "$work/key.pem" -pubout -outform DER > "$work/derived.der"
cmp "$work/public.der" "$work/derived.der"
echo "$N2N_RELEASE_KEY_SHA256  $work/public.der" | sha256sum -c -
(cd "$out" && sha256sum -c SHA256SUMS)
# Make sure the package actually contains the approved defaults (not just a
# post-build signature on an unconfigured candidate).
dpkg-deb -x "$out/n2n-central_3.0.3-dev.8_amd64.deb" "$work/deb"
cmp "$work/pub.pem" "$work/deb/usr/share/doc/n2n-central/native-release.pem"
for n in 7 8; do
    source="$out"; [[ "$n" != 7 ]] || source="$rollback"
    for platform in debian-11-amd64-deb debian-12-amd64-deb centos-7-amd64-rpm; do
        dest="$work/mirror/$platform/v3.0-central.3-dev.$n"
        mkdir -p "$dest"
        if [[ "$platform" == centos-* ]]; then
            cp "$source/n2n-central-3.0.3-0.dev.$n.x86_64.rpm" "$dest/package.pkg"
        else
            cp "$source/n2n-central_3.0.3-dev.${n}_amd64.deb" "$dest/package.pkg"
        fi
        python3 "$here/management/native_sign.py" "$dest/package.pkg" "v3.0-central.3-dev.$n" "$platform" --key "$work/key.pem"
        mv "$dest/package.pkg.manifest" "$dest/package.manifest"
        mv "$dest/package.pkg.sig" "$dest/package.sig"
        openssl dgst -sha256 -verify "$work/pub.pem" -signature "$dest/package.sig" "$dest/package.manifest"
        chmod 644 "$dest/"*
    done
done
tar -C "$work/mirror" -czf "$out/n2n-central-native-repository-dev.8.tar.gz" .
(cd "$out" && sha256sum *.deb *.rpm *.tar.gz > SHA256SUMS)
openssl dgst -sha256 -sign "$work/key.pem" -out "$out/SHA256SUMS.sig" "$out/SHA256SUMS"
openssl dgst -sha256 -verify "$work/pub.pem" -signature "$out/SHA256SUMS.sig" "$out/SHA256SUMS"
