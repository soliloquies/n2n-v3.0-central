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
port=$((20000 + $$ % 20000))
p2p_port=$((port+20000))
"$keygen" --init-server "$d/server.key"
for edge in one two three unknown; do
    "$keygen" --edge "$d/server.key" "$d/$edge.grant" "$d/$edge.key"
    mode=tcp; if [ "$edge" = two ] || [ "$edge" = three ]; then mode=udp; fi
    { printf 'server=127.0.0.1:%s\ntransport=%s\nkey=' "$port" "$mode"; cat "$d/$edge.key"; printf '\n'; } > "$d/$edge.conf"
done
sed "s/transport=tcp/transport=udp/" "$d/one.conf" > "$d/one-udp.conf"
{
    printf '[community:VPN]\nsubnet=10.10.11.0/24\nallow-p2p=true\n[community:Other]\nsubnet=10.10.12.0/24\n'
    printf '[edge:one]\ncommunity=VPN\nip=10.10.11.11\nkey='; cat "$d/one.grant"; printf '\nenabled=true\nallow-p2p=true\nallowed-subnets=192.168.20.0/24\n'
    printf '[edge:two]\ncommunity=VPN\nip=10.10.11.12\nkey='; cat "$d/two.grant"; printf '\nenabled=true\nallow-p2p=true\nallowed-subnets=10.0.0.0/28\n'
    printf '[edge:three]\ncommunity=Other\nip=10.10.12.13\nkey='; cat "$d/three.grant"; printf '\nenabled=true\n'
} > "$d/edges.conf"
sed '/\[edge:two\]/,/\[edge:three\]/{s/enabled=true/enabled=false/;}' "$d/edges.conf" > "$d/disabled"
printf 'invalid\n' > "$d/invalid"
printf 'listen=127.0.0.1\nport=%s\nedge-config=%s/edges.conf\nserver-key-file=%s/server.key\nallow-tcp=true\nallow-udp=true\nallow-p2p=true\np2p-port=%s\n' "$port" "$d" "$d" "$p2p_port" > "$d/server.conf"
(ulimit -n 1024; exec "$server" --config "$d/server.conf" --socket "$d/control.sock" --history-dir "$d/history") &
pid=$!
for i in 1 2 3 4 5; do
    if "$ctl" --socket "$d/control.sock" status; then break; fi
    sleep 1
done
"$test" "$d/one.conf" "$d/two.conf" "$d/three.conf" "$d/control.sock"
