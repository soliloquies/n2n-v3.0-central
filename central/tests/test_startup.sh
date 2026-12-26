#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
keygen=$1
test_startup=$2
umask 077
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT HUP INT TERM
"$keygen" --init-server "$d/server.key"
"$keygen" --edge "$d/server.key" "$d/edge.grant" "$d/edge.key"
{
    printf '[community:VPN]\nsubnet=10.10.11.0/24\n[edge:one]\ncommunity=VPN\nip=10.10.11.11\nkey='
    cat "$d/edge.grant"
    printf '\nenabled=true\n'
} > "$d/edges.conf"
printf 'edge-config=%s/edges.conf\nserver-key-file=%s/server.key\n' "$d" "$d" > "$d/supernode.conf"
{ printf 'server=127.0.0.1:57654\nkey='; cat "$d/edge.key"; printf '\n'; } > "$d/edge.conf"
printf 'edge-config=%s/invalid.conf\nserver-key-file=%s/server.key\n' "$d" "$d" > "$d/invalid-server.conf"
# Valid syntax but invalid grant type (private token must never be accepted as public grant).
{ printf '[community:VPN]\nsubnet=10.10.11.0/24\n[edge:one]\ncommunity=VPN\nip=10.10.11.11\nkey='
  cat "$d/edge.key"; printf '\nenabled=true\n'; } > "$d/invalid.conf"
ln -s "$d/edge.conf" "$d/link"
"$test_startup" "$d/supernode.conf" "$d/edge.conf" "$d/invalid-server.conf" "$d/link"
cp "$d/edge.conf" "$d/hardlink-base"
ln "$d/hardlink-base" "$d/hardlink"
"$test_startup" "$d/supernode.conf" "$d/edge.conf" "$d/invalid-server.conf" "$d/hardlink"
cp "$d/edge.conf" "$d/insecure.conf"
chmod 644 "$d/insecure.conf"
"$test_startup" "$d/supernode.conf" "$d/edge.conf" "$d/invalid-server.conf" "$d/insecure.conf"
mkfifo "$d/fifo"
"$test_startup" "$d/supernode.conf" "$d/edge.conf" "$d/invalid-server.conf" "$d/fifo"
