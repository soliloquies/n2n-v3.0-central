# v3.0-central.3-dev.1 — optional direct UDP (experimental)

Reopens the formerly cancelled P2P scope, with relay-only remaining the default.
The Supernode has no overlay IP/interface. It remains the sole allocator of
identity, virtual IP/MAC, community, and admitted control sessions.

## Enable deliberately on trusted nodes only

In supernode.conf:
```ini
allow-edge-to-edge=true
allow-p2p=true
p2p-port=57655
```
Open the separate UDP rendezvous port on the server firewall. It must differ
from the existing TLS/DTLS control port. Disabled by default; a listener bind
failure leaves relay functioning. Changes to global enable/port require restart.
No Edge config/key change: new Linux Edge negotiates capability through a
separate reserved PING on its existing authenticated control connection;
old servers echo it and old Edges never intentionally send it. This is an
extension to the existing framing, not a new enrollment format.

In edges.conf, add to the existing sections (do not duplicate sections):
```ini
[community:files]
subnet=10.77.11.0/24
allow-p2p=true

[edge:site-a]
community=files
ip=10.77.11.11
key=<PUBLIC_GRANT>
enabled=true
allow-p2p=true

[edge:site-b]
community=files
ip=10.77.11.12
key=<PUBLIC_GRANT>
enabled=true
allow-p2p=true
```
All three switches must be true: global, community, **each** participant.
Both must be authenticated and online and SRC/DST ACL must allow each direction
for the exact assigned IPv4 pair. ACL denial or one-way permission never
grants a direct path. Routed subnet packets, ARP, TUN adapters and
cross-community data are never accelerated, and continue to use the
existing central guard/relay. No Base Community or Supernode overlay address.

## Data plane and trust boundary

* The separate UDP Edge socket sends HMAC-SHA256 authenticated, sequence-bound
  rendezvous registrations with a random per-session key from the authenticated
  control channel. The observed source IP must match the control peer's IP.
* A permitted relay frame triggers a bounded per-pair grant, delivered to both
  upgraded Edges via existing TLS/DTLS. It binds peer virtual IP/MAC, observed
  endpoint and two independent randomly generated AES-256-GCM directional keys.
  Direct UDP packets have generation ID, type and 64-bit monotonic sequence
  authenticated as AAD, with a 64-packet replay window. Renewals do not reset
  sequence numbers. Keys are not logged or persisted.
* Authenticated reciprocal challenge/response establishes readiness. Packets
  use direct UDP only while ready and leased, otherwise they use relay. UDP
  send errors immediately fall back; an underlay blackhole may drop in-flight
  packets until probe timeout (~4 seconds). No zero-loss guarantee.
* Leases last at most 15 seconds (valid wall time and monotonic deadline);
  renewals every 5 seconds require fresh rendezvous and authenticated control
  activity. Synchronize clocks. Reload closes P2P-capable sessions, revocation
  removes pair state; a disconnected peer's existing lease can remain usable
  until expiry. This is **not instantaneous server-enforced revocation**.
* Direct packet guards on both Edges check exact assigned src/dst IP/MAC and
  standard IPv4 structure. Direct traffic is not inspected by Supernode; two
  compromised/colluding peers with keys can ignore local controls. Do not use
  P2P for untrusted clients, strict per-packet central audit, or management VPNs.
  Central packet counters/ACL hits exclude P2P payloads. No end-to-end forward
  secrecy against a compromised Supernode: it distributes pair session keys.
* Uses the observed UDP mapping; endpoint-dependent/symmetric NAT, firewall
  limits, split egress IPs or UDP-blocking ISP paths may prevent direct
  connectivity. Relay works without the rendezvous port. No STUN/TURN server
  or IPv6 P2P. At most 256 active pair grants per Supernode, 64 per Edge
  session; overflow stays relay. UDP only for direct data, control may be
  TCP or UDP.

## Diagnostics

```sh
n2n-central-ctl paths
n2n-central-ctl paths --community files
```
DIRECT_READY means both upgraded clients recently reported bidirectional
probe success, not a measured application throughput or verified current
packet path. RELAY_FALLBACK means direct readiness is not established.
Only offered/live pairs are listed, not every possible peer pair. Existing
health, list, stability and transport commands retain their control-plane
meaning. Supernode cannot audit actual P2P traffic.

## Test and rollback

Release is prerelease only. Required gates include existing strict crypto,
ABI/package and native tests, P2P crypto/frame/ACL and real socket tests,
native TAP direct data, UDP blackhole fallback, recovery and revocation.
Local sandbox lacks Unix sockets and native TAP; see CI for these gates.
Real-world NAT/ISP and long-duration soak remain required. To disable,
set allow-p2p=false globally and restart (leave allow-edge-to-edge=true).
For binary rollback remove the new config options from all sections and
install the verified v3.0-central.2-dev.2 packages. Existing enrollment
credentials and history remain compatible.

## dev.6 candidate protocol (initial IPv4 stage)

Capability 3 negotiates a bounded list of up to four private interface hints
and four verified rendezvous observations, with v2 fallback against old
servers; mixed pairs retain v1/v2 grant format. Host hints are exchanged only
for authorized same-community pairs, never treated as verified endpoints, and
are filtered to directly connected RFC1918 subnets at the receiving Edge.
The actual bound UDP socket port is advertised. Loopback, overlay addresses
and common tunnel/container interfaces are excluded from host discovery.
Private overlapping addresses may be probed but cannot carry traffic without
an authenticated returned challenge. Candidate probes are bounded by the
existing pair limits and one per candidate per second. The active proven path
is retained within its class; LAN is preferred when verified. Relay remains
available on loss and local send failures. Pair keys/sequence persist on grant
refresh; a v3 pair is no longer bound to one observed mapping. ACL and lease
rules remain unchanged. JSON path status includes each side's self-reported
candidate class, not an RTT or application-delivery guarantee.

This is the first stage: routed private prefixes beyond connected subnets,
per-interface WAN sockets, peer-reflexive unknown source migration, IPv6,
RTT/loss ranking and throughput/long-duration field validation are not yet
implemented. The receiver cannot prove a claimed private site membership
from matching prefixes; only the actual authenticated connectivity check is
authoritative. P2P remains opt-in and limited to trusted authorized nodes.

## dev.8 candidate — routed private underlay

An Edge may explicitly set `p2p-private-route=10.0.0.0/8` (or a
narrower canonical RFC1918 prefix). This opt-in applies to the receiving
Edge's authenticated host hints only; on-link LAN behavior is unchanged.
Set the appropriate trusted prefix on **both** peers if both require routed
hints. The Linux route lookup must select an eligible non-overlay interface,
and the pair must prove its endpoint with the existing authenticated probes
before data use. The new path status is `PRIVATE_ROUTED_DIRECT`; preference
is on-link LAN, routed private, then observed WAN. Relay remains fallback.
Mixed older Supernodes can still negotiate v3 but may report the new path as
UNKNOWN. This does not authorize routed overlay subnet data or bypass ACLs.
The namespace test adds non-overlapping /32 routes and checks actual direct
ICMP, fallback and recovery. Real multi-router, NAT and long-term field
acceptance remain pending.
