# v3.0-central.2-dev.2 — development candidate (Linux AMD64)

This is an isolated test candidate, not a production release. Base:
806017db04ecb46ced976fb0cf9ca0a457249e0a (central.2-dev.1).
No change to TLS/DTLS credentials, wire protocol, transport timers, TAP
lifecycle, or external routing configuration. Package upgrade is manual.
Do not copy real configurations, grants, enrollment keys, hostnames or logs
to the public repository; examples below are synthetic.

## Stage 1 — CLI and observability

Existing non-TTY `status`, `statistics`, `list`, `show ID` output remains
machine-readable (status version value changes). TTY list/show use a human
table. `list --raw`, `list --wide`, `list --json`, `list --csv`, `--no-color`
(no color emitted), `show ID --wide`, `health [--json]`,
`events --last 20 --since 24h`, `stability --period 72h --community NAME`,
`stability ID --local --json`, and `watch --interval 5` are available.
Remote addresses are obtained from actual connected sockets. List/show
respect the local management socket's existing authorization.

A previously observed problem was missed protocol changes when a session
closed normally before re-registration. A per-identity last transport now
tracks switches and reconnects even across closed sessions (within a daemon
lifetime). Last reason is a best-effort explicit or unknown reason, not an
inferred ISP cause. Session counters reset upon reconnect; aggregate
process counters restart with Supernode. Observed registration, reconnect,
disconnect, switch, stale replacement, duplicate, selected guard/auth and
reload events are recorded with generation IDs and UTC epoch times.
High-frequency guard/auth events are limited (at most one per Edge/minute
for guard violations, shared ten-second window for auth events). Counters
remain authoritative for packet-level totals. Route activation can be
inferred from authenticated admission and route ownership, not a separate
event for each prefix.

History is stored in private /var/lib/n2n-central (0700, service-owned,
daily 0600 files). Package setup creates it only if absent, and systemd
allows only that and its runtime directory to be writable. Existing custom
unit overrides need administrator review. `history-days=30` in
supernode.conf is optional, configurable 1–90; changes require restart.
A child worker exclusively writes disk; server uses a nonblocking bounded
pipe, so backpressure cannot block relay. Daily file cap 8 MiB; storage
failure or cap stops the worker until service restart and exposes degraded
history status; history is best-effort, not a transaction log. Retention
cleans dated files on daily rotation/worker startup, maximum 720 MiB of
supported daily files at 90 days under normal operation. Deleting or
corrupting a historical file does not prevent relay. Unix epoch sample
interval approximately 60 seconds; missing intervals >120 seconds are
excluded, reported coverage is the observed fraction of the requested
window. Historical availability is control-plane observed availability,
not application reachability. Coverage below 80% is UNKNOWN for an online
edge; currently offline/planned states take precedence. Observed recoveries
are sample estimates, not exact packet-level measurements. No RTT/P95 or
packet-loss estimate is fabricated; old Edge cannot answer a new server
probe without protocol changes. Both remain N/A pending separate
backwards-compatible measurement implementation. Historical stats read
only private normalized data, not daemon socket or raw credentials.
Current health is a snapshot based on enabled/unplanned offline,
queue/reload/history state; historical per-Edge classification is separate.
The history schema is stable text for dev.2.2; do not consider it a
backup of authentication material.

## Stage 2 — IPv4 subnet ownership and route diagnostic

Existing exact /32 bindings stay authoritative. Example additions to
existing authenticated Edge section (keep the original key/enabled fields):

```ini
[edge:site-b]
community=site
ip=10.77.11.12
key=<PUBLIC_GRANT>
enabled=true
allowed-subnets=10.0.0.0/28,192.168.90.0/24
```

An authenticated source may originate packets only from its own virtual IP
or usable addresses in its authorized subnet; destination must resolve by
longest prefix to an enabled online same-Community owner. MAC validation
still binds Ethernet source/destination to authenticated next-hop(s).
No learning, dynamic updates, cross-community routing or default /0
authorization. Max 16 prefixes per Edge / 4096 total. Reject malformed,
noncanonical, reserved ranges, duplicate or different-owner overlap,
overlay subnet overlap, and coverage of any other Edge virtual IP.
Same-owner nested prefixes use LPM; an inactive most-specific owner is not
silently replaced. Existing Proxy ARP remains restricted to exact
assigned virtual next-hop addresses (validated sender can use its authorized
routed source IP). Configure Linux route via the peer virtual IP:
`ip route add 10.0.0.0/28 via 10.77.11.12 dev n2nc0`. Gateways need IP
forwarding, correct return routes and firewall permissions; no NAT required.
No route auto-installation. IPv4 only. Inspect with
`n2n-central-ctl routes --community site`,
`routes --edge site-b`, `routes --json`,
`route-get --community site 10.0.0.3`. ACTIVE means authenticated next-hop
online, not that a remote physical subnet is healthy.

## Stage 3 — SRC/DST ACL and planned downtime

Optional strict policy:
```ini
[policy:allow-a-b]
community=site
src=192.168.20.0/24
dst=10.0.0.0/28
src-edge=site-a
dst-edge=site-b
priority=10
action=allow

[policy:allow-b-a]
community=site
src=10.0.0.0/28
dst=192.168.20.0/24
priority=20
action=allow
```
Lower numeric priority wins; equal priority in one Community rejected.
Source/destination CIDRs are required (0.0.0.0/0 is an ACL wildcard only),
edge filters optional. No policies in a Community preserves its prior
behavior. Once any rule exists for a Community, unmatched data is denied.
ACL cannot bypass source ownership, target state, MAC or Community guards.
Proxy ARP is not data forwarding and remains independently guarded.
ACL hit count per rule (unchanged rules retain hit counts at reload).
Inspect with `acl [--community site] [--statistics]`. Stateless only;
configure explicit reverse rules. Any route/ACL configuration change
conservatively revokes live generations to invalidate even pinned queued
TLS records, so plan a brief reconnect window. Parse and credential
validation happen before replacing the valid configuration; invalid
candidate leaves active routes unchanged. No blind changes to heartbeat,
timeout or socket settings.

Optional daily local-time scheduled downtime on an Edge:
`planned-offline=00:30-05:30`. Configure the actual hours yourself.
No built-in rayy exemption or implicit schedule. Planned offline samples
are excluded only from effective availability; raw observed downtime stays.
Classification and reconnect counts use the planned-window flag recorded
at event time, not a guess about the peer's intent.

## Verification and rollback

Strict GCC builds and regression tests (unit guard/authz/config/wire,
authenticated TLS/DTLS routing + atomic ACL generation revocation, history
worker persistence, planned availability and schedule parser) are local
tests; separate GitHub gates build identical static glibc 2.17 RPM/DEB/tar,
verify SHA256SUMS, and test CentOS 7 VM/Debian userland/native TAP,
routing fixture, prior dev.1 Edge binary and actual package upgrade.
Source compatibility is not proof of first-ever Central binary or all
platform compatibility. No physical ISP/real downstream LAN or 72h
candidate soak yet. Local sandbox lacks real management socket/TAP;
live integration needs CI. Existing external monitoring continues.
Review CI result, validate actual site-to-site ICMP/TCP/UDP and rule
reload in isolated test before deploying. Existing configs are not
overwritten. For rollback stop affected units, install prior verified
dev.1 package, restore prior config without new fields and old systemd
unit if required; retain history and credentials. No auto release until
explicit approval; candidate branch never publishes.
