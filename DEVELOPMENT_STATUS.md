# Development status

- Stage: 1 — initial implementation; internal source review in progress.
- Target: v3.0-central.1-beta.1 (not yet available).
- Base: 3d5a88f969450b10e575b942f02e419d5acd6173.
- Branch: central only. This file is part of the initial foundation commit; inspect branch HEAD for exact current SHA.
- Requirements: frozen DEVELOPMENT.md (2026-12-25).

## Implemented in this increment
- Targeted review of source paths listed in docs/upstream-review.md.
- Portable C guard for authenticated-session-bound IPv4 and Ethernet frames. Authoritative source IP/MAC, destination lookup, same-community isolation, proxy ARP requests only, rejects IPv6, VLAN and unapproved broadcast/multicast, bounded parsing.
- Host/subnet and MAC validation helpers; no configuration parser yet.
- Standalone guard build/test definitions; six-architecture **component** CI, not application builds.

## Tests / limitations
- Local Linux amd64 GCC 14.2.0: strict warnings build and guard unit tests PASS.
- Local Linux amd64 GCC ASan + UBSan: guard unit tests PASS with leak detection disabled exclusively for local sandbox (LeakSanitizer cannot run under ptrace). CI sanitizer job retains leak detection.
- CMake local test: NOT TESTED (CMake not installed).
- Six architecture component workflow: pending GitHub run.
- Other acceptance checks A–F: NOT TESTED. Unit checks do not establish live-session or real-network security.
- Security-critical integration, full baseline audit, complete runtime isolation, and all four executable entrypoints remain unimplemented.
- The initial IPv4 guard refuses IP options and unknown EtherTypes. It does not verify the transport/session authentication, replay checks, or manage queues; these are mandatory integration work.
- No release tags, packages, or production deployment permitted. Upstream executable entrypoints retain upstream behavior; do not install them as Central.

## Next work
1. Complete source review and choose/verify mature crypto dependency on all six architectures.
2. Implement strict static authorization config and atomic reload, credential generation, separate runtime entrypoints and paths.
3. Implement authenticated channel lifecycle and integrate guard as the sole data forwarding path, including TUN/TAP translation and revocation.
4. Implement TCP/UDP/AUTO, management, platform adapters and packaging, full build/test/release workflows and mandatory acceptance tests.
