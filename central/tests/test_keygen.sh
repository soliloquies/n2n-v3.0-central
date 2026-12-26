#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
keygen=$1
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT HUP INT TERM
"$keygen" --init-server "$d/server.key"
"$keygen" --edge "$d/server.key" "$d/edge.grant" "$d/edge.key"
for f in "$d/server.key" "$d/edge.grant" "$d/edge.key"; do
    test -s "$f"
    case "$(ls -ld "$f")" in
        -rw-------*) ;;
        *) echo "incorrect credential file permissions" >&2; exit 1;;
    esac
done
if "$keygen" --init-server "$d/server.key"; then exit 1; fi
chmod 644 "$d/server.key"
if "$keygen" --edge "$d/server.key" "$d/other.grant" "$d/other.key"; then exit 1; fi
test ! -e "$d/other.grant"
chmod 600 "$d/server.key"
ln -s "$d/server.key" "$d/link"
if "$keygen" --edge "$d/link" "$d/other.grant" "$d/other.key"; then exit 1; fi
"$keygen" --version
