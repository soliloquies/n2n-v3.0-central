#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Root-only on a disposable Linux runner; no host firewall/default route changes.
set -eu
[ "$(id -u)" = 0 ] && [ -c /dev/net/tun ]
bin=$(realpath "$1")
old_edge=${2:-$bin/n2n-central-edge}
umask 077
d=$(mktemp -d)
a="n2nca-$$"; b="n2ncb-$$"; va="nca$$"; vb="ncb$$"
sp=; ap=; bp=; cp=
cleanup() {
    for p in "$ap" "$bp" "$cp" "$sp"; do [ -z "$p" ] || kill "$p" 2>/dev/null || :; done
    for p in "$ap" "$bp" "$cp" "$sp"; do [ -z "$p" ] || wait "$p" 2>/dev/null || :; done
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
for e in one two three; do "$bin/n2n-central-keygen" --edge "$d/server.key" "$d/$e.grant" "$d/$e.key"; done
{
    printf '[community:VPN]\nsubnet=10.77.11.0/24\n[edge:one]\ncommunity=VPN\nip=10.77.11.11\nkey='
    cat "$d/one.grant"
    printf '\nenabled=true\nallowed-subnets=192.168.20.0/24\n[edge:two]\ncommunity=VPN\nip=10.77.11.12\nkey='
    cat "$d/two.grant"; printf '\nenabled=true\nallowed-subnets=10.0.0.0/28\n'
    printf '[community:Other]\nsubnet=10.77.14.0/24\n[edge:three]\ncommunity=Other\nip=10.77.14.11\nkey='
    cat "$d/three.grant"; printf '\nenabled=true\n'
} > "$d/edges.conf"
port=$((20000 + $$ % 30000))
printf 'listen=0.0.0.0\nport=%s\nedge-config=%s/edges.conf\nserver-key-file=%s/server.key\nallow-tcp=true\nallow-udp=true\nsession-timeout=120\n' "$port" "$d" "$d" > "$d/server.conf"
for e in one two; do
    if [ "$e" = one ]; then addr=192.0.2.1; mode=tcp; else addr=198.51.100.1; mode=auto; fi
    { printf 'server=%s:%s\ntransport=%s\nkey=' "$addr" "$port" "$mode"; cat "$d/$e.key"; printf '\n'; } > "$d/$e.conf"
done
{ printf 'server=192.0.2.1:%s\ntransport=auto\ninterface=n2nc1\nkey=' "$port"; cat "$d/three.key"; printf '\n'; } > "$d/three.conf"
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
ip netns exec "$b" "$old_edge" --config "$d/two.conf" & bp=$!
ip netns exec "$a" "$bin/n2n-central-edge" --config "$d/three.conf" & cp=$!
wait_mode() {
    expected=$1; seconds=$2
    for i in $(seq 1 "$seconds"); do
        kill -0 "$sp" && kill -0 "$ap" && kill -0 "$bp" && kill -0 "$cp" || return 1
        if "$bin/n2n-central-ctl" --socket "$d/control.sock" status | grep -q "$expected"; then
            ip -n "$a" -4 addr show dev n2nc0 | grep -q '10.77.11.11/24' &&
            ip -n "$b" -4 addr show dev n2nc0 | grep -q '10.77.11.12/24' &&
            ip -n "$a" -4 addr show dev n2nc1 | grep -q '10.77.14.11/24' && return 0
        fi
        sleep 1
    done
    return 1
}
wait_mode "online=3 tcp=1 udp=2" 30
two_index=$(ip -n "$b" -o link show n2nc0 | cut -d: -f1)
three_index=$(ip -n "$a" -o link show n2nc1 | cut -d: -f1)
# Supernode is not an endpoint; Edge creates only its own nonpersistent TAP.
! ip link show n2nc0
test -z "$(ip -n "$a" route show default)"
test -z "$(ip -n "$b" route show default)"
ip netns exec "$a" ping -c 3 -W 2 10.77.11.12
ip netns exec "$b" ping -c 3 -W 2 10.77.11.11
# Routed prefixes owned by authenticated Edge gateways; no NAT.
ip -n "$a" addr add 192.168.20.7/32 dev lo
ip -n "$b" addr add 10.0.0.3/32 dev lo
ip -n "$a" route add 10.0.0.0/28 via 10.77.11.12 dev n2nc0
ip -n "$b" route add 192.168.20.0/24 via 10.77.11.11 dev n2nc0
ip netns exec "$a" ping -I 192.168.20.7 -c 3 -W 2 10.0.0.3
ip netns exec "$b" ping -I 10.0.0.3 -c 3 -W 2 192.168.20.7
ip netns exec "$a" ping -c 3 -W 2 10.0.0.3
"$bin/n2n-central-ctl" --socket "$d/control.sock" route-get --community VPN 10.0.0.3 | grep 'owner=two state=ACTIVE'
# Spoofing: previously learned neighbour remains available, but source guard rejects.
ip -n "$a" addr add 10.77.11.99/24 dev n2nc0
if ip netns exec "$a" ping -I 10.77.11.99 -c 2 -W 1 10.77.11.12; then exit 1; fi
ip -n "$a" addr del 10.77.11.99/24 dev n2nc0
"$bin/n2n-central-ctl" --socket "$d/control.sock" statistics | grep -E 'source_ip=[1-9][0-9]*|arp=[1-9][0-9]*'
# Induce an actual UDP blackhole only inside the isolated Edge namespace.
ip netns exec "$b" iptables -A OUTPUT -p udp --dport "$port" -j DROP
wait_mode "online=3 tcp=2 udp=1" 90
test "$(ip -n "$b" -o link show n2nc0 | cut -d: -f1)" = "$two_index"
ip netns exec "$a" ping -c 3 -W 2 10.77.11.12
ip netns exec "$b" iptables -D OUTPUT -p udp --dport "$port" -j DROP
# Recovery includes 120 s cooldown and 60 s authenticated probe window.
wait_mode "online=3 tcp=1 udp=2" 250
test "$(ip -n "$b" -o link show n2nc0 | cut -d: -f1)" = "$two_index"
ip netns exec "$a" ping -c 3 -W 2 10.77.11.12
# Same-host AUTO switch: only three is UDP in namespace a; one is TCP.
# Record the other instance's actual TAP index, not just its IP.
one_index=$(ip -n "$a" -o link show n2nc0 | cut -d: -f1)
ip netns exec "$a" iptables -A OUTPUT -p udp --dport "$port" -j DROP
wait_mode "online=3 tcp=2 udp=1" 90
"$bin/n2n-central-ctl" --socket "$d/control.sock" show three | grep 'online tcp'
test "$(ip -n "$a" -o link show n2nc0 | cut -d: -f1)" = "$one_index"
test "$(ip -n "$a" -o link show n2nc1 | cut -d: -f1)" = "$three_index"
ip netns exec "$a" ping -I n2nc0 -c 3 -W 2 10.77.11.12
ip netns exec "$a" iptables -D OUTPUT -p udp --dport "$port" -j DROP
wait_mode "online=3 tcp=1 udp=2" 250
"$bin/n2n-central-ctl" --socket "$d/control.sock" show three | grep 'online udp'
test "$(ip -n "$a" -o link show n2nc0 | cut -d: -f1)" = "$one_index"
test "$(ip -n "$a" -o link show n2nc1 | cut -d: -f1)" = "$three_index"
# Force traffic from third TAP to remote, not a local same-host IP.
# Proxy ARP for the other community must explicitly drop on Supernode.
ip -n "$a" route add 10.77.11.12/32 dev n2nc1 src 10.77.14.11
if ip netns exec "$a" ping -I n2nc1 -c 3 -W 1 10.77.11.12; then exit 1; fi
ip -n "$a" route del 10.77.11.12/32 dev n2nc1
"$bin/n2n-central-ctl" --socket "$d/control.sock" statistics | grep -E 'community=[1-9][0-9]*'
ip netns exec "$a" ping -I n2nc0 -c 3 -W 2 10.77.11.12
# Server restart must recover all clients without recreating their TAPs.
kill "$sp"; wait "$sp"; sp=
"$bin/n2n-central-supernode" --config "$d/server.conf" --socket "$d/control.sock" &
sp=$!
wait_mode "online=3" 90
test "$(ip -n "$a" -o link show n2nc0 | cut -d: -f1)" = "$one_index"
test "$(ip -n "$b" -o link show n2nc0 | cut -d: -f1)" = "$two_index"
test "$(ip -n "$a" -o link show n2nc1 | cut -d: -f1)" = "$three_index"
ip netns exec "$a" ping -I n2nc0 -c 3 -W 2 10.77.11.12
wait_mode "online=3 tcp=1 udp=2" 250
# Reload disabled peer, old session must be offline.
sed '/\[edge:two\]/,/\[community:Other\]/s/enabled=true/enabled=false/' "$d/edges.conf" > "$d/candidate"
mv "$d/candidate" "$d/edges.conf"
"$bin/n2n-central-ctl" --socket "$d/control.sock" reload
"$bin/n2n-central-ctl" --socket "$d/control.sock" show two | grep -q 'offline'
if ip netns exec "$a" ping -c 2 -W 1 10.77.11.12; then exit 1; fi
"$bin/n2n-central-ctl" --socket "$d/control.sock" show three | grep 'online udp'
ip -n "$a" -4 addr show dev n2nc1 | grep '10.77.14.11/24'
echo 'Linux network namespace TCP/UDP AUTO initial selection, real TAP, ICMP, source guard and revocation PASS'
