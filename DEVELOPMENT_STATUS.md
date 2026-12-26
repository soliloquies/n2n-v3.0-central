# Development status

- Stage: 1 — initial implementation; internal source review in progress.
- Target: v3.0-central.1-beta.1 (not yet available).
- Base: 3d5a88f969450b10e575b942f02e419d5acd6173.
- Branch: central only. This file is updated as development progresses; inspect branch HEAD for exact current SHA.
- Requirements: frozen DEVELOPMENT.md (2026-12-25).

## Implemented in this increment
- Targeted review of source paths listed in docs/upstream-review.md.
- Portable C guard for authenticated-session-bound IPv4 and Ethernet frames. Authoritative source IP/MAC, destination lookup, same-community isolation, proxy ARP requests only, rejects IPv6, VLAN and unapproved broadcast/multicast, bounded parsing.
- Strict edges.conf parser with complete-candidate validation, stable locally administered automatic MAC, duplicate Edge ID / IP / MAC / key checks, subnet validation, disabled entries and unchanged-authorization comparator. New snapshots start offline; runtime/session replacement is not yet integrated.
- Initial parser limits: 128 communities, 1024 edges, 8 MiB config, 4096-byte key token. Global unique IP/MAC/key; the exact enrollment key serialization is pending crypto selection.
- Standalone guard build/test definitions; six-architecture **component** CI, not application builds.

## Tests / limitations
- Local Linux amd64 GCC 14.2.0: strict warnings builds and guard + authorization parser unit tests PASS.
- Local Linux amd64 GCC ASan + UBSan: guard + authorization parser unit tests PASS with leak detection disabled exclusively for local sandbox (LeakSanitizer cannot run under ptrace). CI sanitizer job retains leak detection.
- CMake local test: NOT TESTED (CMake not installed).
- Six architecture component workflow: pending GitHub run.
- Other acceptance checks A–F: NOT TESTED. Unit checks do not establish live-session or real-network security.
- Security-critical integration, full baseline audit, complete runtime isolation, and all four executable entrypoints remain unimplemented.
- The initial IPv4 guard refuses IP options and unknown EtherTypes. It does not verify the transport/session authentication, replay checks, or manage queues; these are mandatory integration work.
- No release tags, packages, or production deployment permitted. Upstream executable entrypoints retain upstream behavior; do not install them as Central.

## Next work
1. Complete source review and choose/verify mature crypto dependency on all six architectures.
2. Implement remaining server/edge config parsers, secure file access and atomic runtime reload with active-session invalidation, credential generation, separate runtime entrypoints and paths.
3. Implement authenticated channel lifecycle and integrate guard as the sole data forwarding path, including TUN/TAP translation and revocation.
4. Implement TCP/UDP/AUTO, management, platform adapters and packaging, full build/test/release workflows and mandatory acceptance tests.
