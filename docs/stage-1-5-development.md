# Stage 1–5 implementation checkpoint

Version: **v3.0-central.3-dev.2 (development candidate, not a release)**.
This is a partial integrated implementation against the main baseline and
HANDOFF.md. It does not mark the five stages accepted. No production configuration,
deployment, package install, or automatic upgrade is authorized by this change.

## Implemented and available for review

| Stage | Implementation in this branch | Remaining gates |
| --- | --- | --- |
| 1 | Community-scoped ACL/route authorization comparison; validated non-mutating reload preview; targeted reconnect; loopback pair scope; recent queue-drop health; direct probe and data counters; bounded reconnect backoff | Fine-grained rule diff, precise P2P revocation, data and control drop windows, long-run AUTO hysteresis and loss validation |
| 2 | Explicit v2 capability; session-bound MAC-protected, same-size UDP reachability challenge and response; single active server-observed endpoint can be revalidated after IP/port change; mixed v1/v2 pair support; diagnostics | Multiple concurrent candidates, explicit interface binds, peer-reflexive roaming, NAT classification, candidate scoring and multi-WAN field tests |
| 3 | Authenticated self-reported software version, UNKNOWN for legacy peers; optional/maintenance/scheduled health policies; UTC schedule option; historical sample exemption and raw coverage | Version OS/architecture and upgrade capability, richer policy/audit, event attribution and effective reconnect analytics, IANA timezone support |
| 4 | Local offline detached-signature + hash/size/version/platform manifest verification and private staging; regression tests | Package metadata inspection, authenticated task dispatch, host grouping, installation, rollback, systemd/DEB/RPM test, audit, canary and automatic upgrade |
| 5 | Optional loopback-only read-only dashboard with authenticated fixed management query allowlist | Dedicated unprivileged management IPC role, CSRF-protected writing operations, granular roles/audit, node/ACL editing, enrollment, upgrade UI, packaging and real browser acceptance |

## CLI

```sh
n2n-central-ctl reload --check
n2n-central-ctl reload --diff
n2n-central-ctl reconnect EDGE_ID
n2n-central-ctl reconnect --community COMMUNITY
n2n-central-ctl list --wide
n2n-central-ctl list --json
n2n-central-ctl p2p --wide
n2n-central-ctl p2p candidates
n2n-central-ctl paths --wide
n2n-central-ctl paths --json
```

Reload preview outputs counts of retained authorizations, changed/removed and
added edges; it is neither an exact session impact simulation nor an approval
token. An actual reload re-parses the files. Listener/identity changes need
restart. Reordered rules/routes conservatively invalidate the relevant
community. Scheduled/optional policy-only edits retain authorization.
P2P leases already issued may remain usable until expiry (15 seconds); strict
immediate revocation requires Relay-only. Loopback-only pairs are allowed only
when both observations are loopback on the same rendezvous host; mixed scopes
fall back to Relay. New Edge / old server retains Relay and does not try the
legacy direct extension; old Edge / new server uses the old same-IP registration.

P2P v2 validates the actual UDP source before activation; control IP equality
is not needed for v2. The challenge expires after five seconds; a session has
one pending candidate, at most one challenge per second, authenticated monotonic
registration sequence, and independent grant keys. The old path is not
silently migrated from an incoming data packet. A valid new endpoint requires
a new grant and normal authenticated peer probes. NAT classification remains
UNKNOWN. Pair metrics are self-reported and scoped to the pair/generation:
direct TX means UDP send accepted by local OS, RX means validated frame written
to TAP; probe TX/RX are counts, not RTT or a loss measurement. A missing report
is null/N/A. Recent congestion health uses a provisional 300-second last-drop
window, not a measured drop-rate threshold. Cumulative counters remain.

Health config optional fields within an Edge section:

```ini
health-optional=true
maintenance-until=1893456000
planned-offline=00:30-05:30
planned-timezone=UTC
```

All fields optional; scheduled time defaults to server local for compatibility.
Maintenance deadline is UTC Unix seconds; zero disables. Optional and active
maintenance are excluded from instantaneous required count, never from raw
online/offline or authorization. Historical samples include exemption separately
and old sample format remains readable. Historical reconnect events retain
legacy categories (not yet adjusted for exemption). All exempt yields UNKNOWN,
not HEALTHY. Version is self-reported, not attested; raw list format unchanged.

Collector v1.0.2 adds a typed one-time live diagnostics JSON, including hashed
Edge/community IDs, path/grant and health fields. Existing monitor/journal
exports retain their prior privacy limitations (including virtual IPs and stable
unkeyed hashes). Review and redact manually before sharing, never commit field
logs. Not a continuous sampler; do not compare cumulative counters across restart.

## Optional components

`central/management/verify_upgrade.py` requires a locally trusted public key,
detached OpenSSL SHA256 signature over the exact JSON document, explicitly
approved version, arch and package type, and a private staging directory.
Manifest fields: version, arch, kind, filename, size, sha256, expires (UTC Unix
seconds). Only staged immutable-by-convention bytes are produced. There is no
installer, downloader, remote shell, task dispatcher or auto-upgrade. Package
internal metadata and package-manager signatures still need independent checks.
Local administrator must protect the trust anchor and staging path ancestry.

`central/management/web.py` is a Python 3 optional read-only demonstration
using the existing local socket and HTTP Basic authentication with a private
random token file. Bind fixed to 127.0.0.1. The service owner must already have
local socket access; do not loosen the socket permissions or expose the service
publicly. TLS reverse proxy, separate least-privilege management role, rate
limits and production security review remain required. UI is a compact
Slate-inspired implementation, not a complete reproduction of the frozen
prototype. No write actions or secrets displayed. No dependencies on the
management service are added to C core.

## Verification

GCC C99 -Wall -Wextra -Werror -pedantic builds of core executables and test
programs; authorization, config, guard, routing, wire, TLS/DTLS, P2P crypto,
P2P Edge UDP with TAP surrogate, startup, keygen, history tests locally passed.
Synthetic signed-manifest verification tests passed (valid signature, wrong
platform, altered package/manifest and expired manifest). The execution
environment has no CMake binary and disallows AF_UNIX SOCK_SEQPACKET creation
(EPERM), so full live management/socket tests cannot start here. The CI suite
must exercise those plus the updated mixed-v2/v1 test with different control
and rendezvous source addresses. Real TAP, Debian/CentOS packages, browser
acceptance, production-like NAT and at least 72-hour soak are not verified.

Keep this as a development branch/PR until CI and remaining requirements
are closed. Do not merge or publish as a final five-stage implementation.

## Second checkpoint — v3.0-central.3-dev.3

This checkpoint supersedes the earlier read-only and offline-verification-only
limitations. It is still a development candidate.

| Stage | New code | Remaining |
| --- | --- | --- |
| 1 | Fix strict compiler shadow warning; SHA256 revision of active authorization data; non-mutating full C configuration validation, CLI ACL simulation, community inventory | Real precise impact verification and long-run transport/revocation behavior |
| 2 | Four independently proven rendezvous endpoints retained per session, refresh and five-second active path hysteresis; explicit single local IPv4 UDP bind; candidate diagnostics | Simultaneous multi-interface probing, peer-reflexive roaming, NAT classification, scoring, WAN field tests |
| 3 | Authenticated version/architecture reporting for new peers; health policy editable via Web | Legacy UNKNOWN, no attestation, broader OS/timezone metrics still pending |
| 4 | Persistent host-grouped authenticated upgrade queue, one active canary, operator review gate, opt-in agent with preapproved signed target AND rollback artifacts, local package identity/version checks, server confirmation, persisted recovery marker | Build signing and package distribution, actual root installation/rollback test, community bulk scheduling, field acceptance |
| 5 | Optional writable Web: node/community/ACL CRUD, key rotation and config download, routes, policy simulation, reconnect, configuration validation/transaction, admin/viewer/agent authentication, CSRF, audit and upgrade task actions | Separate restricted IPC identity, named humans, rate limiting via proxy, individual deployment platform instructions, browser responsive verification |

The management service is separate and non-root, but uses the same UID and
socket as Supernode. No new service is installed or activated by the core
packages. Optional management source tarball and service examples only.
See [deployment documentation](../central/management/README.md).
The Web UI does not provide a general shell or arbitrary remote installer.

Local verification: strict GCC -O2 -std=c99 -Wall -Wextra -Werror -pedantic
builds for four applications and all twelve C test binaries; guard, authz,
wire, config, routes, TLS/DTLS, P2P, P2P Edge surrogate, startup, keygen and
history test execution passed. Offline actual core candidate validation accepted
valid candidate and rejected invalid one without modifying the active file.
Python management seven tests and offline signed-artifact verifier one test
passed. Live socket/TAP, native CentOS 7 packages, actual agent install and
browser visual acceptance are not claimed. CI and actual deployment remain
release gates.


## Third checkpoint — v3.0-central.3-dev.4

Continues the Stage 1–5 development branch; this is not a stable release.

- Stage 1: transient history enqueue failures affect recent health for 300
  seconds rather than forever; a dead writer remains degraded. Persistent
  counters retained. No changes to data-plane permissions or timers.
- Stage 2: authenticated rendezvous challenge, verified response, migration
  and rejection counters; initial registration and active endpoint
  revalidation events. Counters are per Supernode process. No multi-socket
  candidate probing, NAT classification or peer reflexive roaming yet.
- Stage 3: shared version header for binaries and authenticated Edge version
  report. Console exposes sample coverage and raw/effective availability
  from the existing CLI; unknown values remain unknown.
- Stage 4: atomic multi-host task submission and strict FIFO canary order,
  preserving single concurrency, explicit confirmation, locally approved
  signed artifact checks, agent isolation and manual review on failure.
  Automatic distribution of signed packages and real installation/rollback
  are not implemented in this checkpoint.
- Stage 5: Slate design tokens, EN/ZH, light/dark/system, seven palettes,
  density preferences, live snapshot overview, path/registration/candidate
  diagnostics, additional filters and details, platform deployment command
  generation, historical health/network events, audit export and batch
  upgrade UI. Prototype feature parity is not yet complete (no traffic
  time series, exact graphical topology, active probe action, independent
  IPC identity or individual human accounts).

Delivery: all core DEB/RPM/TAR artifacts now contain optional management
files without automatically installing services or adding Python to the core
runtime dependencies. The standalone management archive is also released.
The old one-shot P2P workflow is retargeted to this branch/version; native,
CentOS 7 VM, Debian, sanitizer, upstream and management/browser tests must
pass before fast-forwarding the known main baseline and publishing a
prerelease. Existing release tags and artifacts are never overwritten.
Run-time version is checked against the package version at assembly.
The browser tests use synthetic fixture API responses (no field deployment).

Local gates: strict C builds and unit/surrogate tests passed; Python
management and signature tests passed. Full live Unix socket test is
blocked by the environment and Chromium executable is missing. Native
RPM/DEB lifecycle, real browser run and field network remain CI/field gates.
Installation failure logs for the actual deployed OS are not available;
the package changes address verified packaging omissions and daemon-reload
failure handling, not a proven diagnosis of every field installation error.
