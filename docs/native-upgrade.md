# Native Edge upgrade — dev.7 candidate

This supersedes the dev.7 inventory-only preview. The native path uses the
existing authenticated Edge/Supernode connection. The same Edge executable
runs a short-lived root systemd oneshot; there is no additional resident agent.
The central task carries identifiers and target version, not commands or URLs.

## First-time migration (lab hosts only)

Install the complete compatible dev.7 package manually on Supernode and Edge,
not just the WebUI. Retain access outside the overlay. Supported native worker
platforms are Debian 11/12 amd64 and CentOS 7 x86_64. The host groups active
service instances by persistent host ID and installation ID; copied machine IDs,
conflicting installations, legacy peers, unsupported platforms, unknown local
instances and co-located Supernode are intentionally blocked. Do not enable
native updates on a co-located Supernode.

Use an existing trusted release signing key, or create one **offline**:

    umask 077
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out release-private.pem
    openssl pkey -in release-private.pem -pubout -out native-release.pem

Keep the private key offline. Never upload it to WebUI or copy it to Edge.
On the Web management host, create a repository and install the public key:

    install -d -m 0755 -o n2n-central -g n2n-central /srv/n2n-central-releases
    install -m 0644 /tmp/native-release.pem /etc/n2n-central/native-release.pem

Extend the existing Web service ExecStart arguments with
`--native-repository /srv/n2n-central-releases --native-release-key /etc/n2n-central/native-release.pem`.
Preserve all other existing arguments except disable legacy `--upgrade-agents`
if present. Extend the systemd sandbox with
`ReadWriteDirectories=/srv/n2n-central-releases` (do not remove existing writable paths).
Reload and restart the Web service. Expose only the package repository over
an existing trusted HTTPS Nginx server, e.g.:

    location ^~ /n2n-releases/ {
        alias /srv/n2n-central-releases/;
        autoindex off;
        limit_except GET { deny all; }
    }

The WebUI reverse proxy requires a request size allowance of at least 64 MiB
and reasonable upload/read timeouts. Restrict repository access to the intended
underlay where possible. HTTPS must remain reachable while overlay Edge services stop.

On each standalone Edge host, once only, as root:

    install -m 0644 /tmp/native-release.pem /etc/n2n-central/native-release.pem
    printf '%s\n' 'https://YOUR-SERVER/n2n-releases' > /etc/n2n-central/native-upgrade.conf
    chmod 0600 /etc/n2n-central/native-upgrade.conf
    systemctl daemon-reload
    systemctl enable n2n-central-native-update.service
    systemctl enable --now n2n-central-native-update.path

Restart the existing Edge units in a maintenance window (do not enable or
start new Edge instances). Inspect `n2n-central-edge --native-status`.
All active instances sharing the installation should appear as one host in WebUI.

## Subsequent upgrades

Build platform packages using the compatible build pipeline. For each
platform/version, sign offline:

    python3 central/management/native_sign.py PACKAGE VERSION PLATFORM --key release-private.pem

Platform values: `debian-11-amd64-deb`, `debian-12-amd64-deb`,
`centos-7-amd64-rpm`. Use versions such as `v3.0-central.3-dev.7`.
The same DEB must be signed separately for each distribution; use a separate
copy of the package for each because the signer refuses to overwrite sidecars.
Import package, .manifest and .sig in the WebUI as administrator. Both the
currently installed version and the proposed target must be available and
validly signed for rollback. Import does not execute the package. Repository
entries are immutable. No private signing key is needed online.

Select a ready host and the matching target version in the WebUI.
There is one active deployment globally. The local worker inventories running
units, verifies both packages, saves a durable journal/recovery copy/config
backup, stops the instances, installs, restarts and checks them. On failure it
attempts rollback. The Supernode also confirms each scheduled member reports the
target version. The process temporarily interrupts every instance on that host.
A failed/unknown task requires operator review before another task.

Inspect:

    n2n-central-ctl native-upgrades
    journalctl -u n2n-central-native-update.service -n 100 --no-pager
    n2n-central-edge --native-status

## Candidate acceptance gates and limitations

- The local worker has durable recovery state; the Supernode's job registry is
  in memory and does not survive a Supernode restart. Inspect/reconcile local
  state manually after a central restart; do not blindly schedule another job.
- Readiness checks authenticated connection/TAP state, not application traffic.
- No automatic rolling or unattended upgrades, no ARM/macOS/Windows support,
  no co-located Supernode upgrade, and no guarantee against out-of-band
  concurrent root package/service changes.
- Before release: test on each real supported system with multiple running Edge
  units; verify package ABI, signed download, wrong signature, unavailable
  rollback artifact, one host/one task, healthy traffic before/after, failed
  target startup rollback, loss of connectivity and power interruption during
  install/recovery. Use a console outside the VPN. Verify previous configuration
  and all service instances after rollback.
- The local builder `central/build/local-native-candidate.sh` produces packages
  without GitHub Actions; it requires Docker, rpm/rpmbuild, dpkg-deb and
  the pinned upstream OpenSSL archive. It does not release assets.
