#!/usr/bin/env bash
# Update the existing optional WebUI only. Core and upgrade agents remain running.
set -euo pipefail
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256SUMS
if [[ "${1:-}" == "--check" && $# -eq 1 ]]; then echo "Management bundle integrity OK"; exit 0; fi
[[ $# -eq 0 ]] || { echo "Usage: bash install-upgrade.sh [--check]" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
dest=/usr/local/lib/n2n-central/management
service=n2n-central-web.service
files=(control.py web.py upgrades.py native_repo.py dashboard.html icon.svg)
[[ -d "$dest" && ! -L "$dest" ]] || { echo "Existing management directory required." >&2; exit 1; }
for file in "${files[@]}"; do
  [[ -f "$file" && ! -L "$file" && ! -L "$dest/$file" ]] || exit 1
  if [[ "$file" != icon.svg && "$file" != native_repo.py ]]; then [[ -f "$dest/$file" ]] || exit 1; fi
done
# The unchanged verifier must match. The host agent is deliberately not
# replaced; its version reporting requires a separate host-side update.
for file in ./*.py; do
  case "${file#./}" in control.py|web.py|upgrades.py|upgrade_agent.py|native_repo.py|native_sign.py) continue;; esac
  cmp -- "$file" "$dest/${file#./}" || { echo "Other management module differs; use complete core package upgrade." >&2; exit 1; }
done
systemctl show "$service" -p ExecStart | grep -Fq "$dest/web.py" || { echo "Non-standard Web service location." >&2; exit 1; }
systemctl is-active --quiet "$service" || { echo "Web service must already be active." >&2; exit 1; }
backup_root=/usr/local/lib/n2n-central/management-backups
install -d -m 0700 "$backup_root"
backup=$(mktemp -d "$backup_root/webui-dev7.XXXXXXXX")
stage=$(mktemp -d "$dest/.webui-dev7.XXXXXXXX")
for file in "${files[@]}"; do
  if [[ -f "$dest/$file" ]]; then cp -p -- "$dest/$file" "$backup/$file"; fi
  install -m 0644 -- "$file" "$stage/$file"
done
rollback() {
  local rc=$?
  trap - EXIT
  if [[ $rc -ne 0 ]]; then
    echo "Upgrade not confirmed; restoring previous Web files." >&2
    for file in "${files[@]}"; do
      if [[ -f "$backup/$file" ]]; then
        cp -p -- "$backup/$file" "$stage/$file" && mv -f -- "$stage/$file" "$dest/$file" || true
      else
        rm -f -- "$dest/$file"
      fi
    done
    systemctl restart "$service" || true
  fi
  rm -rf -- "$stage"
  exit "$rc"
}
trap rollback EXIT
systemctl stop "$service"
for file in "${files[@]}"; do
  mv -f -- "$stage/$file" "$dest/$file"
  if command -v restorecon >/dev/null 2>&1; then restorecon "$dest/$file" || true; fi
done
systemctl start "$service"
sleep 2
systemctl is-active --quiet "$service"
echo "WebUI dev.7 native upgrade candidate installed; previous files: $backup"
echo "Only $service restarted. Use the full core package to upgrade Edge/Supernode."
