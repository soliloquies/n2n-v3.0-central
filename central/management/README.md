# Optional Central management — development candidate

Python >= 3.6, standard library only; OpenSSL CLI needed by the optional
upgrade agent. No database, no new dependency in Edge/Supernode. Keep the
management process disabled until explicitly configured. All examples need
site-specific review. No secrets are distributed in this bundle.

## Management UI

Run as the existing unprivileged `n2n-central` service account. It shares
the Supernode control socket and trust boundary; this is not a separate
restricted IPC identity. Do not make the socket world-readable. The
default loopback origin is http://127.0.0.1:8765. To listen on a specific
management IPv4 interface, add `--bind 192.0.2.10 --origin https://management.example.invalid`
to the service arguments (replace both examples). For a direct HTTP browser
test use an explicit origin such as `--origin http://192.0.2.10:8765`. HTTP
carries Basic credentials in plaintext; do not expose the backend publicly.
Use a firewall and TLS proxy or trusted encrypted tunnel. Wildcard bind is
not supported. View-only mode requires
only the admin token file and socket; write actions require a private
state directory, and config editing additionally requires --server-config.

For an existing installation, back up config and identity first. To enable
editing, move a **copy** of edges.conf to a directory owned by n2n-central
(mode 0700), e.g. /var/lib/n2n-central/managed; file mode 0600 and ownership
n2n-central. Set the absolute edge-config path in supernode.conf and restart
the Supernode during a maintenance window. The server config must be
readable by the service account under the same private-file rules (owner
n2n-central, mode 0600); the identity remains private. Never change key
material during migration. Check `n2n-central-supernode --config
/etc/n2n-central/supernode.conf --check-config` as the service account first.
Do not edit the authorization file with other tools concurrently.

Starting with v3.0-central.3-dev.4, the Linux AMD64 RPM, DEB and core tar
also ship the management files in `/usr/local/lib/n2n-central/management`.
The standalone management tarball remains available and has independent
SHA256SUMS. None of these installs or enables a Web or agent service, and
the core packages do not require Python. On CentOS 7 select an existing
Python 3.6+ interpreter (3.9+ recommended) in the unit explicitly. For manual
standalone bundle installation use a root-owned, non-writable directory:

```sh
sudo install -d -m 755 /usr/local/lib/n2n-central/management
sudo install -m 644 ./*.py ./dashboard.html ./icon.svg /usr/local/lib/n2n-central/management/
sudo install -d -m 700 -o n2n-central -g n2n-central /var/lib/n2n-central/management
sudo -u n2n-central sh -c 'umask 077; set -C; python3 -c "import secrets; print(secrets.token_hex(32))" > /var/lib/n2n-central/management/admin.token; python3 -c "import secrets; print(secrets.token_hex(32))" > /var/lib/n2n-central/management/viewer.token'
```

Copy the Web service example to /etc/systemd/system/n2n-central-web.service,
customize the enrollment endpoint, arguments and paths (including the absolute
Python executable path, especially on CentOS 7), then daemon-reload
and start it manually. Use Basic username admin or viewer with the respective
token. For remote use, configure --origin https://your-management-host (no
trailing slash) and place behind an authenticated TLS proxy preserving Host
and Origin. Restrict network access, enforce request rate limits and timeouts
at the proxy. Do not record Authorization or response bodies. For local
testing use loopback or an SSH tunnel, preserving the configured origin.

### Operations

- Configuration preview checks the complete candidate with the actual C
  parser, including signed grants. Apply requires the same disk/running SHA256
  revision and explicit consent. A private previous file is kept in state.
  A confirmed rejection restores disk; ambiguous responses retain the
  candidate for manual inspection rather than potentially undoing an active
  change. Audit is bounded; archive locally when full.
- Create and rotate display the private Edge enrollment configuration once;
  download it securely. These are reusable node-specific credentials, not
  short-lived tokens. Rotation immediately invalidates the old credential
  on reload; an interrupted/lost response may require another rotation.
- Routes are assigned via Edge allowed-subnets; Linux routing remains
  operator-managed. ACL test is an IPv4 authorization simulation, not a
  packet transmission or reachability test.
- Viewer credentials cannot read configuration/audit or write operations.
  Admin is one shared role, not individual human identity. Agent audit
  entries identify the host. The audit is local and not tamper-proof.

## Opt-in host upgrade agent

Use HTTPS only. Host inventory is a private JSON file (mode 0600, owned by
the Web service user). Configure Web with --upgrade-agents PATH and HTTPS
--origin. For example:

```json
{
  "edge-host-1": {
    "token": "REPLACE_WITH_A_UNIQUE_RANDOM_32_BYTE_TOKEN",
    "edges": ["customer01"],
    "arch": "amd64",
    "kind": "deb"
  }
}
```

On each separate Edge host, install the same root-owned scripts. Create
/var/lib/n2n-central-upgrade as root, mode 0700. Create a root-owned mode
0600 /etc/n2n-central/upgrade-agent.json:

```json
{
  "host": "edge-host-1",
  "origin": "https://management.example.invalid",
  "token": "REPLACE_WITH_HOST_TOKEN",
  "kind": "deb",
  "arch": "amd64",
  "edge_units": ["n2n-central-edge@customer01.service"],
  "public_key": "/root/central-releases/trusted.pem",
  "approved_releases": {
    "v3.0-central.3-dev.2": {
      "manifest": "/root/central-releases/previous.json",
      "signature": "/root/central-releases/previous.sig",
      "package": "/root/central-releases/previous.deb",
      "package_version": "REPLACE_WITH_EXACT_NATIVE_VERSION"
    },
    "v3.0-central.3-dev.3": {
      "manifest": "/root/central-releases/target.json",
      "signature": "/root/central-releases/target.sig",
      "package": "/root/central-releases/target.deb",
      "package_version": "REPLACE_WITH_EXACT_NATIVE_VERSION"
    }
  }
}
```

Manifest format is documented by verify_upgrade.py: exact bytes signed by a
locally trusted key (OpenSSL SHA256 detached signature), version, arch, kind,
filename, size, sha256, expires. Both old and target packages must be approved
locally, and metadata must match. Protect all files and parent directories
from non-root modification. No GitHub downloader or signing service is
included. This agent may run package scripts as root, so sign and approve only
trusted builds. Host inventory must match all active Edge units. Supernode
hosts are explicitly refused.

The optional service/timer examples are NOT installed or enabled automatically.
First use a disposable host to validate manual claim with --execute, rollback,
and recovery. Only after acceptance enable polling via the timer. The queue is
one active job globally, strictly in enqueue order; batch ordering selects the first canary host, failed/rolled-back/interrupted jobs block other claims
until operator review. All expected Edges must report target version and online
before success. This is control-plane confirmation, not end-to-end reachability.
A crash mid-install leaves a journal requiring manual inspection; do not clear
the journal or mark a live job interrupted unless the agent is stopped and the
package/service state has been independently checked.

## Release gates

Full multi-WAN traversal, separate restricted management socket identity,
individual user accounts, audit rotation, package distribution/signing service,
browser visual acceptance, real DEB/RPM upgrade and rollback, CentOS 7 and
long-run real network tests remain pending. Do not deploy to production solely
on passing unit tests.


## Dashboard (dev.4)

English / 简体中文, light / dark / system, seven Slate accent palettes and
three densities are stored in browser-local preferences only. The live
overview displays snapshots and distributions, not synthetic bandwidth.
Events and sample-based health history use fixed read-only 24-hour local
CLI queries; missing history is reported unavailable. Deployment generates
platform-specific commands to install the approved artifact and transfer
the private configuration, never re-displays existing secret credentials.
Select multiple upgrade hosts in execution order; the entire host shares
one package. Existing local approvals for both signed target and rollback
packages are unchanged. Network event exports can contain sensitive node IDs;
store privately.

## Dashboard dev.4-p2 frontend checkpoint (2027-01-01)

The p2 dashboard supersedes the local p1 hotfix. Its KPI layout, observed
Supernode RX/TX rates (byte-counter deltas, browser samples only; unavailable
or discontinuous samples are excluded), community overview, registered-peer
topology, counter drawers and structured registration/candidate tables
use the existing dev.4 APIs. Direct-ready is not proof of data transfer.
There is no server-side bandwidth history or new active probing interface.

Navigation uses the URL hash and session-scoped page/filter/search/scroll
state; appearance and refresh interval use local preferences. Manual and
optional 15/30/60-second refresh preserve the page; automatic refresh pauses
while a dialog or input is focused. Secrets and unsaved forms are not
persisted. The p2 initialization fix avoids shadowing native window.history;
it also separates session authentication failures from frontend initialization
failures and permits a session retry.

To rebuild the standalone **frontend-only** upgrade from this source
(root is the repository checkout; no core or Python files are changed):

```sh
work=$(mktemp -d /tmp/n2n-web-dist.XXXXXX)
mkdir "$work/management"
cp central/management/dashboard.html central/management/install-upgrade.sh "$work/management/"
cp central/management/README.md "$work/management/"
(cd "$work/management" && sha256sum dashboard.html install-upgrade.sh README.md > SHA256SUMS)
tar -czf /tmp/n2n-central-management-3.0.3-dev.4-p2.tar.gz -C "$work" management
rm -rf "$work"
```

Transfer to /tmp on the existing standard dev.4 Supernode host and extract
into a fresh temporary directory. As root run
`bash /path/to/management/install-upgrade.sh`. It verifies the manifest,
backs up the dashboard, replaces it atomically and restarts only the
already-active n2n-central-web service; startup failure triggers rollback.
Existing credentials, unit, binding, configuration and VPN services are
untouched. The full core packaging pipeline remains unchanged.

Local evidence: nine Python management tests passed, JS syntax and all
13 fixture pages checked in a simulated DOM with browser-like global naming,
including the p1 regression. The Playwright regression suite additionally
asserts native History API, hash navigation, reload and filter persistence,
and browser back. Actual browser CI and production soak are separate gates.

## dev.5 management console

The Key management section (admin, managed configuration required) shows the
SHA-256 fingerprint of the **public authorization grant**, never the raw grant
or private enrollment credential. Issue/Add Edge and Rotate use the existing
validate/apply transaction; the private configuration is returned once after
the active revision is verified. Disable/Enable changes only the authorization
flag and preserves the grant. Revoke & delete removes the Edge resource;
dependent ACLs/routes can cause the validator to reject the change. A disabled
credential can be re-enabled; deletion and rotation are separate operations.
Existing direct leases may remain valid until expiration.

The console uses the local icon.svg in the rail and browser tab. Install the
complete management bundle, not just dashboard.html: web.py and control.py
must be updated together. Viewers cannot access key inventory or mutate
configuration. Remote upgrades still require a configured HTTPS agent API,
explicit operator confirmation, locally approved signed packages and rollback
artifacts. Edge upgrade actions resolve to the entire registered host; an
unregistered Edge must be upgraded manually. Mark interrupted only after
independently confirming the host agent has stopped.

The traffic chart measures browser-observed Supernode counters, not historical
end-to-end throughput. P2P topology is based on real registration/lease data,
not the design prototype's mock values. A live multi-WAN soak, physical NAT
traversal and signed remote installation/rollback are still field acceptance
items. No arbitrary remote commands or plaintext credential inventory are
introduced.

For an existing standard dev.4 management service, extract the independently
checksummed dev.5 management tarball and run `bash install-upgrade.sh --check`,
then `sudo bash install-upgrade.sh` from its management directory. It backs up
and replaces the Web files only and restarts only the Web unit; use the full
core package to enable the new P2P code. The independent management installer
refuses unrelated helper-module versions or a nonstandard service path.

### dev.5-p1: customer enrollment
Open Key management → Issue key / add Edge. Enter the unique Edge ID,
community, virtual IPv4 and customer-facing Supernode hostname/IP:port.
`--enrollment-server` is now an optional prefill, rather than a prerequisite
for the button. Preview validates a disposable grant; Apply generates and
assigns the final grant and verifies the running revision. Download the
customer `.key` (nce1) or ready-to-use `.conf`; the separate `.grant` (nca1)
is for the administrator and is already applied on the Supernode.
Do not send the server identity to customers. Use HTTPS or an encrypted
management tunnel and distribute customer credentials via a secure channel.
Private credentials are not recoverable from the normal inventory; rotate
only when intentionally replacing an existing customer key.
If issuance reports identity permissions, check private ownership and mode
0600 and the installed keygen path; never make the identity world-readable.

### dev.6: agent version inventory and controlled canary

The new agent sends its installed binary version and locally approved release
names before each claim. Admin Upgrades shows the last reported host state,
approved version options, and actual Edge versions from the Supernode.
Reports older than 180 seconds are stale; a missing report is not evidence of
a healthy host. The queue rejects an already installed version or a target
without reported local target/rollback approval on a fresh agent. Approval is
not signature verification; both packages still pass offline signature,
digest, expiry and native package metadata checks at execution time.

For the first canary use a separate, noncritical Linux Edge-only host, with
the old and new packages plus independent locally signed manifests staged.
Upgrade Web first, then update the host agent scripts together (do not replace
scripts during an active task). Keep the timer disabled. Run the agent once to
publish inventory; choose the host and target in Upgrades, and run once again.
Verify the target version online, tunnel traffic and service state. Confirm
rollback on a disposable test host before enabling automatic polling or queueing
more hosts. Older agents can still claim jobs; they cannot report approval
inventory. A Web-only upgrade does not install a new Edge binary or agent.

## dev.6-p1 — Web-managed enrollment and package catalog

Requires existing private --state-dir and an exact HTTPS --origin through a
trusted reverse proxy. Preserve Host and restrict the HTTP backend to that
proxy. The Agent validates TLS without bypasses. With these prerequisites the
queue and registry initialize automatically, even without --upgrade-agents.
A previously provided legacy file seeds the first registry; afterward edit
the inventory in WebUI, not the original file. Existing manually configured
agents continue to use their independent locally approved packages.

1. In Upgrades, select **Register host agent**. Select all Edge IDs sharing
   the physical machine, edit each systemd unit name to match that machine,
   and choose DEB AMD64 or RPM x86_64. Confirm.
2. Download the generated sensitive shell script, transfer it privately to
   that host, inspect it, and run `sudo bash n2n-agent-HOST.sh` once within
   15 minutes. The host must already have Edge installed, Python 3.6+,
   OpenSSL and its native package manager. No SSH server or incoming Agent
   listener is required. The bootstrap checks local active unit inventory,
   architecture, and excludes an active Supernode. It exchanges the one-use
   enrollment secret for a different host credential over HTTPS; a reused
   or expired enrollment cannot claim jobs. A failed/expired deployment can
   be recreated with Re-enroll (revokes the prior credential).
3. The script installs a separate root-owned Agent under
   /usr/local/lib/n2n-central/managed-agent, a private host config and trust
   anchor, then starts its timer. Existing Edge processes are not restarted
   and no upgrade is queued by enrollment. Do not run the script on a
   critical host until accepted on a disposable canary.
4. In **Approve GitHub Release**, enter the actual installed release and
   platform, Fetch release checksum, check it, and approve/cache the
   downloaded package. Repeat for the target release. Only fixed project
   release assets are accepted; no arbitrary artifact URLs are supported.
   The current catalog supports published v3.0-central.3-dev.N AMD64
   packages. The approval operation verifies the published SHA256SUMS and
   package digest over HTTPS. This is GitHub provenance plus administrator
   approval, not an independent upstream package-signature assertion.
5. Refresh after the Agent polls. Select the target and queue a canary.
   The Agent downloads approved packages with short-lived manifests signed
   by the local central catalog key, independently verifies signature,
   digest, version, platform and package metadata, and prepares rollback
   before stopping any Edge service. It checks target registration with the
   Supernode and rolls back on failure. A failed job pauses later claims.
   The timer polls, but never schedules upgrades on its own.

**Trust boundary:** Web administrators with approval privileges can authorize
root package installation on enrolled hosts. Enrollment explicitly pins the
local catalog public key; keep the management service and admin credentials
secure, use a trusted TLS certificate, and back up the private management
state (including upgrade-catalog/signer.pem and the registry) securely.
Root credentials, signing key and deployment scripts must never be shared in
logs. Remove Agent revokes control access, not the Edge grant or service;
removing the host-side timer or files requires local administration.
Re-enroll is not transparent credential rotation: run the new bootstrap once
on the host, with no active task. Upgrading the Web component does not upgrade
an already installed managed Agent. This patch leaves core P2P unchanged.
