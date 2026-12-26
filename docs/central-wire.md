# Central wire framing (development profile)

Independent protocol within authenticated TLS/DTLS application data only. It is not a replacement for cryptography, and is deliberately incompatible with upstream n2n.

8 byte header: four bytes magic/profile (4e 32 43 01), one byte message type, one reserved zero byte, two-byte big-endian payload length. No client-generated session ID or community address field in DATA. TCP parser handles fragmented/coalesced reads with bounded storage and sticky failure; DTLS requires exactly one complete frame per application datagram. Initial interface MTU 1200 bytes; max frame payload 1214 bytes for TAP. Path MTU measurement and DTLS record/socket integration still pending. This format is development-only until interoperability and security tests pass.

| Type | Payload |
|---|---|
| REGISTER (1) | One byte adapter profile: 0 Ethernet, 1 raw IPv4. No requested IP, MAC, subnet or community. |
| ASSIGN (2) | Server-generated IPv4 (4), prefix length (1), logical MAC (6), community-name length (1), ASCII name (1–63). |
| DATA (3) | Original TAP Ethernet or raw IPv4, according to admitted adapter profile. Guard must inspect it after TLS/DTLS authentication. |
| PING (4) / PONG (5) | 8-byte probe ID to be echoed; statistics use actual acknowledged probes. |
| ERROR (6) | One-byte error code; semantics to be finalized. No credentials. |

ASSIGN is generated only for an admitted channel via central_sessions_assignment; the client decoder checks host/subnet validity and MAC/name format. Transport state machine must enforce message direction (REGISTER first after authentication, assignment before data, no duplicate register), timeouts and limits; those runtime constraints are not implemented just by wire parser. No peer public endpoints transmitted.

## Guarded adapter conversion

central_sessions_forward builds a bounded wire DATA message only after session
dispatch and source/destination guard checks. The destination's admitted adapter
kind determines the output: canonical IPv4 for TUN/utun, or Ethernet with
authoritative source and destination MACs for TAP. IPv4 payloads larger than
the initial MTU are rejected; Ethernet padding is discarded during conversion.
Proxy ARP replies are generated locally by the guard and delivered back to the
requesting TAP. Their queue route binds the requester AND queried peer generation
so revoking either invalidates delivery. The socket owner must call
central_sessions_target immediately before each pending send/retry; it must
discard unsent frames on revocation or policy changes and close partially written
streams rather than continue a revoked frame. This is not yet a live packet loop.
