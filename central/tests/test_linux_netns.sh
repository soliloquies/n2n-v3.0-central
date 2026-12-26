#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Root-only on a disposable Linux runner; no host firewall/default route changes.
set -eu
[ "$(id -u)" = 0 ] && [ -c /dev/net/tun ]
bin=$(realpath "$1")
umask 077
d=$(mktemp -d)
a="n2nca-$$"; b="n2ncb-$$"; va="nca$$"; vb="ncb$$"
sp=; ap=; bp=
cleanup() {
    for p in "$ap" "$bp" "$sp"; do [ -z "$p" ] || kill "$p" 2>/dev/null || :; done
    for p in "$ap" "$bp" "$sp"; do [ -z "$p" ] || wait "$p" 2>/dev/null || :; done
    ip netns del "$a" 2>/dev/null || :
    ip netns del "$b" 2>/dev/null || :
    ip link del "$va" 2>/dev/null || :
    ip link del "$vb" 2>/dev/null || :
    rm -rf "$d"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
ip netns add "$a"; ip netns add "$b"
ip link add "$va" type veth peer name uplink netns "$a"
ip link add "$vb" type veth peer name uplink netns "$b"
ip addr add 192.0.2.1/30 dev "$va"; ip link set "$va" up
ip addr add 198.51.100.1/30 dev "$vb"; ip link set "$vb" up
ip -n "$a" addr add 192.0.2.2/30 dev uplink
ip -n "$b" addr add 198.51.100.2/30 dev uplink
for ns in "$a" "$b"; do ip -n "$ns" link set uplink up; ip -n "$ns" link set lo up; done
"$bin/n2n-central-keygen" --init-server "$d/server.key"
for e in one two; do "$bin/n2n-central-keygen" --edge "$d/server.key" "$d/$e.grant" "$d/$e.key"; done
{
    printf '[community:VPN]\nsubnet=10.77.11.0/24\n[edge:one]\ncommunity=VPN\nip=10.77.11.11\nkey='
    cat "$d/one.grant"
    printf '\nenabled=true\n[edge:two]\ncommunity=VPN\nip=10.77.11.12\nkey='
    cat "$d/two.grant"; printf '\nenabled=true\n'
} > "$d/edges.conf"
port=$((20000 + $$ % 30000))
printf 'listen=0.0.0.0\nport=%s\nedge-config=%s/edges.conf\nserver-key-file=%s/server.key\nallow-tcp=true\nallow-udp=true\nsession-timeout=15\n' "$port" "$d" "$d" > "$d/server.conf"
for e in one two; do
    if [ "$e" = one ]; then addr=192.0.2.1; mode=tcp; else addr=198.51.100.1; mode=auto; fi
    { printf 'server=%s:%s\ntransport=%s\nkey=' "$addr" "$port" "$mode"; cat "$d/$e.key"; printf '\n'; } > "$d/$e.conf"
done
"$bin/n2n-central-supernode" --config "$d/server.conf" --socket "$d/control.sock" &
sp=$!
# Avoid startup races causing AUTO to fall back before the listener is ready.
for i in $(seq 1 10); do
    kill -0 "$sp" || { wait "$sp"; exit 1; }
    if "$bin/n2n-central-ctl" --socket "$d/control.sock" status; then break; fi
    sleep 1
done
"$bin/n2n-central-ctl" --socket "$d/control.sock" status
ip netns exec "$a" "$bin/n2n-central-edge" --config "$d/one.conf" & ap=$!
ip netns exec "$b" "$bin/n2n-central-edge" --config "$d/two.conf" & bp=$!
wait_mode() {
    expected=$1; seconds=$2
    for i in $(seq 1 "$seconds"); do
        kill -0 "$sp" && kill -0 "$ap" && kill -0 "$bp" || return 1
        if "$bin/n2n-central-ctl" --socket "$d/control.sock" status | grep -q "$expected"; then
            ip -n "$a" -4 addr show dev n2nc0 | grep -q '10.77.11.11/24' &&
            ip -n "$b" -4 addr show dev n2nc0 | grep -q '10.77.11.12/24' && return 0
        fi
        sleep 1
    done
    return 1
}
wait_mode "online=2 tcp=1 udp=1" 30
# Supernode is not an endpoint; Edge creates only its own nonpersistent TAP.
! ip link show n2nc0
test -z "$(ip -n "$a" route show default)"
test -z "$(ip -n "$b" route show default)"
ip netns exec "$a" ping -c 3 -W 2 10.77.11.12
ip netns exec "$b" ping -c 3 -W 2 10.77.11.11
# Spoofing: previously learned neighbour remains available, but source guard rejects.
ip -n "$a" addr add 10.77.11.99/24 dev n2nc0
if ip netns exec "$a" ping -I 10.77.11.99 -c 2 -W 1 10.77.11.12; then exit 1; fi
ip -n "$a" addr del 10.77.11.99/24 dev n2nc0
"$bin/n2n-central-ctl" --socket "$d/control.sock" statistics | grep -E 'source_ip=[1-9][0-9]*|arp=[1-9][0-9]*'
# Induce an actual UDP blackhole only inside the isolated Edge namespace.
ip netns exec "$b" iptables -A OUTPUT -p udp --dport "$port" -j DROP
wait_mode "online=2 tcp=2 udp=0" 45
ip netns exec "$a" ping -c 3 -W 2 10.77.11.12
ip netns exec "$b" iptables -D OUTPUT -p udp --dport "$port" -j DROP
# Recovery includes 120 s cooldown and 60 s authenticated probe window.
wait_mode "online=2 tcp=1 udp=1" 250
ip netns exec "$a" ping -c 3 -W 2 10.77.11.12
# Reload disabled peer, old session must be offline.
sed '/\[edge:two\]/,$s/enabled=true/enabled=false/' "$d/edges.conf" > "$d/candidate"
mv "$d/candidate" "$d/edges.conf"
"$bin/n2n-central-ctl" --socket "$d/control.sock" reload
"$bin/n2n-central-ctl" --socket "$d/control.sock" show two | grep -q 'offline'
if ip netns exec "$a" ping -c 2 -W 1 10.77.11.12; then exit 1; fi
echo 'Linux network namespace TCP/UDP AUTO initial selection, real TAP, ICMP, source guard and revocation PASS'
