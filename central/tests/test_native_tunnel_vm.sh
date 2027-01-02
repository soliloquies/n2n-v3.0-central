#!/usr/bin/env bash
# Disposable CI VM only. Real RPM install, tunnel download and rollback.
set -euo pipefail
test "${CENTRAL_DISPOSABLE_VM:-0}" = 1
test "$(id -u)" = 0
test -c /dev/net/tun
p8=$(realpath "$1"); p9=$(realpath "$2"); p10=$(realpath "$3"); bin=$(realpath "$4")
umask 077
d=$(mktemp -d)
cleanup() {
    systemctl stop n2n-central-edge@management n2n-central-edge@business n2n-central-native-update.path || :
    journalctl -u n2n-central-native-update.service -u n2n-central-edge@management -u n2n-central-edge@business --no-pager -n 120 || :
    if [[ -n "${server:-}" ]]; then kill "$server" 2>/dev/null || :; wait "$server" || :; fi
    if [[ -f "$d/server.log" ]]; then cat "$d/server.log"; fi
    rm -rf "$d"
}
trap cleanup EXIT
systemctl stop n2n-central-edge@management n2n-central-edge@business n2n-central-supernode
systemctl disable n2n-central-supernode
mv /etc/n2n-central/supernode.conf "$d/original.conf"
# The original files are owned by the unprivileged systemd Supernode.
# Our test server runs as root: copy its inputs into a private root-owned
# directory rather than weakening central_private_read's ownership checks.
install -m 600 /etc/n2n-central/server.key "$d/server.key"
install -m 600 /etc/n2n-central/edges.conf "$d/edges.conf"
sed -e "s|^server-key-file=.*|server-key-file=$d/server.key|" \
    -e "s|^edge-config=.*|edge-config=$d/edges.conf|" \
    "$d/original.conf" > "$d/server.conf"
"$bin/n2n-central-supernode" --config "$d/server.conf" --check-config
mkdir -m 700 "$d/repo" "$d/tasks"
openssl genrsa -out "$d/test-private.pem" 2048
openssl rsa -in "$d/test-private.pem" -pubout -out "$d/public.pem"
install -m 644 "$d/public.pem" /etc/n2n-central/native-release.pem
rm -f /etc/n2n-central/native-upgrade.conf
for n in 8 9 10; do
    v="v3.0-central.3-dev.$n"
    dest="$d/repo/centos-7-amd64-rpm/$v"
    mkdir -p "$dest"
    case "$n" in 8) pkg="$p8";; 9) pkg="$p9";; 10) pkg="$p10";; esac
    cp "$pkg" "$dest/package.pkg"
    printf 'N2N-CENTRAL-PACKAGE-1\nversion=%s\nplatform=centos-7-amd64-rpm\nsize=%s\nsha256=%s\n' \
        "$v" "$(stat -c %s "$pkg")" "$(sha256sum "$pkg" | cut -d' ' -f1)" > "$dest/package.manifest"
    openssl dgst -sha256 -sign "$d/test-private.pem" -out "$dest/package.sig" "$dest/package.manifest"
done
# Separate server binary simulates a remote Supernode not owned by Edge RPM.
"$bin/n2n-central-supernode" --config "$d/server.conf" --socket "$d/control.sock" \
    --native-state-dir "$d/tasks" --native-repository "$d/repo" > "$d/server.log" 2>&1 &
server=$!
ctl(){ "$bin/n2n-central-ctl" --socket "$d/control.sock" "$@"; }
# Fail immediately with startup diagnostics, instead of waiting three minutes
# for services which cannot connect to an exited test Supernode.
for ((i=0;i<30;i++)); do
    kill -0 "$server" || { cat "$d/server.log"; exit 1; }
    if ctl status; then break; fi
    sleep 1
done
ctl status
systemctl enable n2n-central-native-update.service
systemctl enable n2n-central-native-update.path
systemctl start n2n-central-native-update.path
systemctl start n2n-central-edge@management n2n-central-edge@business
sha256sum /etc/n2n-central/edges/*.conf > "$d/config.sha"
wait_ready() {
    for ((i=0;i<90;i++)); do
        if ctl status | grep -q 'online=2' && [[ $(ctl list --json | grep -o '"native_upgrade":true' | wc -l) = 2 ]]; then return 0; fi
        sleep 2
    done
    ctl list --json || :; /usr/local/sbin/n2n-central-edge --native-status || :; cat "$d/server.log"; return 1
}
wait_ready
identity=$(/usr/local/sbin/n2n-central-edge --native-status)
host=$(sed -n 's/.*host_id=\([0-9a-f]*\).*/\1/p' <<< "$identity")
inst=$(sed -n 's/.*installation_id=\([0-9a-f]*\).*/\1/p' <<< "$identity")
test "${#host}" = 32; test "${#inst}" = 32
wait_job(){
    local target=$1 state=$2
    for ((i=0;i<450;i++)); do
        local jobs
        jobs=$(ctl native-upgrades) || return 1
        if grep -Fq "\"version\":\"$target\",\"state\":\"$state\"" <<< "$jobs"; then return 0; fi
        for terminal in succeeded rolled-back failed recovery-required unknown; do
            if grep -Fq "\"version\":\"$target\",\"state\":\"$terminal\"" <<< "$jobs"; then
                printf '%s\n' "$jobs" >&2
                rpm -q n2n-central >&2 || :
                /usr/local/sbin/n2n-central-edge --version >&2 || :
                return 1
            fi
        done
        sleep 2
    done
    ctl native-upgrades || :; cat "$d/server.log"; return 1
}
ctl native-upgrade "$host" "$inst" v3.0-central.3-dev.9 | grep '^OK job='
wait_job v3.0-central.3-dev.9 succeeded
rpm -q n2n-central | grep -Fx n2n-central-3.0.3-0.dev.9.x86_64
sha256sum -c "$d/config.sha"
wait_ready
ctl native-upgrade "$host" "$inst" v3.0-central.3-dev.10 | grep '^OK job='
wait_job v3.0-central.3-dev.10 rolled-back
rpm -q n2n-central | grep -Fx n2n-central-3.0.3-0.dev.9.x86_64
sha256sum -c "$d/config.sha"
wait_ready
systemctl is-active n2n-central-edge@management n2n-central-edge@business
ip -4 addr show dev n2nc0 | grep 10.77.12.11/24
ip -4 addr show dev n2nc1 | grep 10.77.13.11/24
echo 'Tunnel transfer, native install, multi-Edge restart and intentional startup failure rollback PASS'
