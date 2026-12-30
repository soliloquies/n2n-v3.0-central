#!/bin/sh
set -eu
umask 077
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
"$1" "$d/history"
"$2" --history-dir "$d/history" events --last 20 | grep 'transport_changed'
"$2" --history-dir "$d/history" stability --period 24h --local --json | grep '"effective_availability_percent":100.00'
"$2" --history-dir "$d/history" stability --period 24h | grep 'UNKNOWN'
