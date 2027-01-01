#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256SUMS
if [[ "${1:-}" == "--check" ]]; then echo "WebUI package integrity OK"; exit 0; fi
if [[ $# -ne 0 ]]; then echo "Usage: bash install-upgrade.sh [--check]" >&2; exit 2; fi
[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
dest=/usr/local/lib/n2n-central/management
target="$dest/dashboard.html"
service=n2n-central-web.service
[[ -d "$dest" && -f "$target" && ! -L "$target" && ! -L "$dest" ]] || { echo "Existing WebUI not found at $target; no changes made." >&2; exit 1; }
systemctl cat "$service" >/dev/null
systemctl show "$service" -p ExecStart | grep -Fq "$dest/web.py" || { echo "Non-standard Web service location; no changes made." >&2; exit 1; }
systemctl is-active --quiet "$service" || { echo "$service must be active before upgrading." >&2; exit 1; }
# Refuse to replace files outside the known dev.4 dashboard family.
grep -Fq 'n2n-central.' "$target" && grep -Fq '/api/' "$target" || { echo "Unrecognized dashboard; no changes made." >&2; exit 1; }
backup_root=/usr/local/lib/n2n-central/management-backups
install -d -m 0700 "$backup_root"
backup=$(mktemp -d "$backup_root/webui-dev4-p2.XXXXXXXX")
cp -p -- "$target" "$backup/dashboard.html"
stage=$(mktemp "$dest/.dashboard-upgrade.XXXXXXXX")
trap 'rm -f -- "$stage"' EXIT
install -m 0644 -- dashboard.html "$stage"
chown --reference="$target" "$stage"
chmod --reference="$target" "$stage"
if command -v restorecon >/dev/null 2>&1; then restorecon "$stage" || true; fi
mv -f -- "$stage" "$target"
if command -v restorecon >/dev/null 2>&1; then restorecon "$target" || true; fi
if systemctl restart "$service" && sleep 2 && systemctl is-active --quiet "$service"; then
  echo "WebUI dev.4-p2 installed. Backup: $backup/dashboard.html"
  echo "Only $service restarted; Supernode and Edge services untouched."
else
  echo "Web service failed to start. Restoring previous dashboard." >&2
  cp -p -- "$backup/dashboard.html" "$stage"
  mv -f -- "$stage" "$target"
  if command -v restorecon >/dev/null 2>&1; then restorecon "$target" || true; fi
  systemctl restart "$service" || true
  systemctl status "$service" --no-pager || true
  exit 1
fi
