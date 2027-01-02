#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
keygen=$1
server=$2
ctl=$3
test=$4
umask 077
d=$(mktemp -d)
pid=
trap 'if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; rm -rf "$d"' EXIT
trap 'exit 1' HUP INT TERM
port=$((20000 + $$ % 30000))
"$keygen" --init-server "$d/server.key"
for edge in one two three unknown; do
    "$keygen" --edge "$d/server.key" "$d/$edge.grant" "$d/$edge.key"
    mode=tcp; if [ "$edge" = two ] || [ "$edge" = three ]; then mode=udp; fi
    { printf 'server=127.0.0.1:%s\ntransport=%s\nkey=' "$port" "$mode"; cat "$d/$edge.key"; printf '\n'; } > "$d/$edge.conf"
done
sed "s/transport=tcp/transport=udp/" "$d/one.conf" > "$d/one-udp.conf"
{
    printf '[community:VPN]\nsubnet=10.10.11.0/24\n[community:Other]\nsubnet=10.10.12.0/24\n'
    printf '[edge:one]\ncommunity=VPN\nip=10.10.11.11\nkey='; cat "$d/one.grant"; printf '\nenabled=true\nallowed-subnets=192.168.20.0/24\n'
    printf '[edge:two]\ncommunity=VPN\nip=10.10.11.12\nkey='; cat "$d/two.grant"; printf '\nenabled=true\nallowed-subnets=10.0.0.0/28\n'
    printf '[edge:three]\ncommunity=Other\nip=10.10.12.13\nkey='; cat "$d/three.grant"; printf '\nenabled=true\n'
} > "$d/edges.conf"
sed '/\[edge:two\]/,/\[edge:three\]/{s/enabled=true/enabled=false/;}' "$d/edges.conf" > "$d/disabled"
printf 'invalid\n' > "$d/invalid"
printf 'listen=127.0.0.1\nport=%s\nedge-config=%s/edges.conf\nserver-key-file=%s/server.key\nallow-tcp=true\nallow-udp=true\n' "$port" "$d" "$d" > "$d/server.conf"
"$server" --config "$d/server.conf" --check-config
"$server" --config "$d/server.conf" --check-edges "$d/disabled"
if "$server" --config "$d/server.conf" --check-edges "$d/invalid"; then
    echo "invalid candidate accepted" >&2; exit 1
fi
"$server" --config "$d/server.conf" --check-config
# Test transfer authorization and wire framing only: these tiny fixture files
# are not installable or signed and never reach a native worker.
for v in 8 9; do
    repo="$d/repository/debian-12-amd64-deb/v3.0-central.3-dev.$v"
    mkdir -p "$repo"
    printf 'tunnel-fixture-v%s' "$v" > "$repo/package.pkg"
    printf 'fixture-only' > "$repo/package.manifest"
    printf 'fixture-only' > "$repo/package.sig"
done
mkdir -m 700 "$d/tasks"
(ulimit -n 1024; exec "$server" --config "$d/server.conf" --socket "$d/control.sock" --history-dir "$d/history" --native-state-dir "$d/tasks" --native-repository "$d/repository") &
pid=$!
for i in 1 2 3 4 5; do
    if "$ctl" --socket "$d/control.sock" status; then break; fi
    sleep 1
done
"$test" "$d/one.conf" "$d/two.conf" "$d/three.conf" "$d/unknown.conf" "$d/control.sock" "$d/invalid" "$d/edges.conf" "$d/disabled" "$d/one-udp.conf"

"$ctl" --history-dir "$d/history" events --last 20 | grep -E "registration|switch"
