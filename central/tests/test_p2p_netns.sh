#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Real TAPs and peer underlay on a disposable runner; no host forwarding.
set -eu
[ "$(id -u)" = 0 ] && [ -c /dev/net/tun ]
bin=$(realpath "$1")
scenario=${2:-lan}
case "$scenario" in lan|routed) ;; *) exit 2;; esac
umask 077
d=$(mktemp -d); a="p2pa-$$"; b="p2pb-$$"; br="p2br$$"; va="p2va$$"; vb="p2vb$$"
sp=; ap=; bp=
cleanup() {
    for p in "$ap" "$bp" "$sp"; do [ -z "$p" ] || kill "$p" 2>/dev/null || :; done
    for p in "$ap" "$bp" "$sp"; do [ -z "$p" ] || wait "$p" 2>/dev/null || :; done
    ip netns del "$a" 2>/dev/null || :
    ip netns del "$b" 2>/dev/null || :
    ip link del "$br" 2>/dev/null || :
    rm -rf "$d"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
ip netns add "$a"; ip netns add "$b"
ip link add "$br" type bridge
ip addr add 192.0.2.1/24 dev "$br"; ip link set "$br" up
ip link add "$va" type veth peer name uplink netns "$a"
ip link add "$vb" type veth peer name uplink netns "$b"
for v in "$va" "$vb"; do ip link set "$v" master "$br"; ip link set "$v" up; done
for ns in "$a" "$b"; do ip -n "$ns" link set uplink up; ip -n "$ns" link set lo up; done
ip -n "$a" addr add 192.0.2.2/24 dev uplink
ip -n "$b" addr add 192.0.2.3/24 dev uplink
# Private secondary subnet is not the rendezvous source; force the
# candidate engine to use actual advertised LAN addresses.
if [ "$scenario" = routed ]; then
    ip -n "$a" addr add 10.88.0.2/32 dev uplink
    ip -n "$b" addr add 10.88.0.3/32 dev uplink
    ip -n "$a" route add 10.88.0.3/32 dev uplink src 10.88.0.2
    ip -n "$b" route add 10.88.0.2/32 dev uplink src 10.88.0.3
else
    ip -n "$a" addr add 10.88.0.2/24 dev uplink
    ip -n "$b" addr add 10.88.0.3/24 dev uplink
fi
"$bin/n2n-central-keygen" --init-server "$d/server.key"
port=$((20000 + $$ % 20000)); rendezvous=$((port+20000))
for e in one two; do
    "$bin/n2n-central-keygen" --edge "$d/server.key" "$d/$e.grant" "$d/$e.key"
    mode=tcp; [ "$e" != two ] || mode=udp
    { printf 'server=192.0.2.1:%s\ntransport=%s\nkey=' "$port" "$mode"; cat "$d/$e.key"; printf '\n'; } > "$d/$e.conf"
    if [ "$scenario" = routed ]; then printf 'p2p-private-route=10.88.0.0/24\n' >> "$d/$e.conf"; fi
done
{
    printf '[community:VPN]\nsubnet=10.77.11.0/24\nallow-p2p=true\n'
    printf '[edge:one]\ncommunity=VPN\nip=10.77.11.11\nkey='; cat "$d/one.grant"; printf '\nenabled=true\nallow-p2p=true\n'
    printf '[edge:two]\ncommunity=VPN\nip=10.77.11.12\nkey='; cat "$d/two.grant"; printf '\nenabled=true\nallow-p2p=true\n'
} > "$d/edges.conf"
printf 'listen=192.0.2.1\nport=%s\nallow-p2p=true\np2p-port=%s\nedge-config=%s/edges.conf\nserver-key-file=%s/server.key\n' "$port" "$rendezvous" "$d" "$d" > "$d/server.conf"
"$bin/n2n-central-supernode" --config "$d/server.conf" --socket "$d/control.sock" & sp=$!
ctl() { "$bin/n2n-central-ctl" --socket "$d/control.sock" "$@"; }
for i in $(seq 1 10); do ctl status && break; sleep 1; done
ctl status
ip netns exec "$a" "$bin/n2n-central-edge" --config "$d/one.conf" & ap=$!
ip netns exec "$b" "$bin/n2n-central-edge" --config "$d/two.conf" & bp=$!
wait_online() {
    for i in $(seq 1 40); do
        kill -0 "$sp"; kill -0 "$ap"; kill -0 "$bp"
        if ctl status | grep -q 'online=2 tcp=1 udp=1'; then
            if ip -n "$a" -4 addr show dev n2nc0 | grep -q '10.77.11.11/24' &&
               ip -n "$b" -4 addr show dev n2nc0 | grep -q '10.77.11.12/24'; then return 0; fi
        fi
        sleep 1
    done
    return 1
}
ping_a() { ip netns exec "$a" ping -c "$1" -W 2 10.77.11.12; }
rx() { ctl statistics | sed -n 's/^rx_packets=\([0-9]*\).*/\1/p'; }
wait_online
ip netns exec "$a" iptables -A OUTPUT -p udp -d 192.0.2.3 -j DROP
ip netns exec "$b" iptables -A OUTPUT -p udp -d 192.0.2.2 -j DROP
for i in $(seq 1 30); do
    ping_a 1 || :
    if ctl paths --community VPN | grep -q DIRECT_READY; then break; fi
    sleep 1
done
ctl paths --community VPN | grep DIRECT_READY
if [ "$scenario" = routed ]; then ctl paths --json | grep PRIVATE_ROUTED_DIRECT; else ctl paths --json | grep LAN_DIRECT; fi
# No relay DATA packets for an established direct ICMP exchange.
before=$(rx); ping_a 3; after=$(rx)
test "$after" -eq "$before"
# Blackhole both candidates, not control/rendezvous.
ip netns exec "$a" iptables -A OUTPUT -p udp -d 10.88.0.3 -j DROP
ip netns exec "$b" iptables -A OUTPUT -p udp -d 10.88.0.2 -j DROP
for i in $(seq 1 12); do
    if ctl paths | grep -q RELAY_FALLBACK; then break; fi
    sleep 1
done
ctl paths | grep RELAY_FALLBACK
before=$(rx); ping_a 3; after=$(rx); test "$after" -gt "$before"
ip netns exec "$a" iptables -D OUTPUT -p udp -d 10.88.0.3 -j DROP
ip netns exec "$b" iptables -D OUTPUT -p udp -d 10.88.0.2 -j DROP
for i in $(seq 1 20); do
    ping_a 1 || :
    if ctl paths | grep -q DIRECT_READY; then break; fi
    sleep 1
done
ctl paths | grep DIRECT_READY
# Revoke P2P for one participant without disabling its overlay access.
sed '/\[edge:two\]/,$s/allow-p2p=true/allow-p2p=false/' "$d/edges.conf" > "$d/new.conf"
mv "$d/new.conf" "$d/edges.conf"; kill -HUP "$sp"
sleep 2; wait_online
# Verify after maximum lease window, including daemon control reconnection.
sleep 15
! ctl paths | grep DIRECT_READY
before=$(rx); ping_a 3; after=$(rx); test "$after" -gt "$before"
echo 'Native P2P TAP: mixed TLS/DTLS, direct path, blackhole fallback, recovery, policy revocation PASS'
