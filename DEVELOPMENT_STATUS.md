# Development status

## v3.0-central.2-dev.2 — candidate (2026-12-30)

- Staged CLI/observability, IPv4 subnet ownership and stateless SRC/DST ACL, planned downtime, bounded asynchronously persisted history; see [candidate guide](docs/central-dev2.2.md).
- Fixed missing transport change accounting across ordinary close/re-register. No new heartbeat/transport parameters.
- Strict local GCC tests and authenticated routing/ACL/history tests passed; full management sockets/TAP blocked locally. CI on isolated central-dev2.2 branch must validate packaging/ABI, native network, old Edge and VM gates. No production deployment or automatic release.
- RTT/loss/P95 and physical site-to-site/ISP/long soak remain unverified or deferred; history reports UNKNOWN for insufficient data.

## v3.0-central.2-dev.1 stability candidate — 2026-12-28

- Based on central `8bbb97d02420bcca717a5e2ad0042abe4b693f6a`, runtime `b6dc171f914c632ac3b0c2b70d9e6dc36f3c48c4` (dev.12).
- Fixed shared TX slot, stale authenticated registration recovery and TAP lifecycle; new diagnostics and tests. See `docs/stability-dev2.md`.
- Local strict GCC build, parser/wire/guard/authz, TLS/DTLS, queue and generation replacement, keygen and startup checks passed. Socket integration blocked by local SOCK_SEQPACKET restrictions; real TAP unavailable locally. GitHub delivery gates remain mandatory.
- Existing AMD64 static OpenSSL / glibc 2.17 workflow uses verified dev.12 upgrade baseline; publishes dev.1 only after all gates pass. No claim of physical ISP or other-platform verification.

## Current delivery — v3.0-central.1-dev.12 (2026-12-26)

- Status: **Long-term Testing — published Linux AMD64 development prerelease; pre-production, not Beta or production stable.**
- Long-term test baseline: `main`, created from validated `central` snapshot `8bbb97d02420bcca717a5e2ad0042abe4b693f6a`. `central` remains the development branch; upstream `dev` and `3.0-stable` and all history are preserved. No upstream merge, source change, rebuild, retag or asset replacement.
- During long-term testing, freeze feature expansion. Accept targeted bug/security fixes, stability and necessary performance improvements, with regression and manual tests before promotion to `main`. Verify prolonged sessions, ISP UDP loss/fallback/recovery, independent multi-Edge operation, reboot and rollback on actual target hosts. Production release requires explicit acceptance.
- Release: https://github.com/soliloquies/n2n-v3.0-central/releases/tag/v3.0-central.1-dev.12
- Tested source: `b6dc171f914c632ac3b0c2b70d9e6dc36f3c48c4`; CI https://github.com/soliloquies/n2n-v3.0-central/actions/runs/51907152387 — all 9 jobs including publish PASS.
- Single static OpenSSL 3.5.10 Linux AMD64 build, all 11 ELF objects GLIBC <= 2.17; identical four application binaries in RPM/DEB/tar; published SHA256SUMS verification PASS.
- CentOS 7 / Debian 11 / Debian 12 userland PASS, Debian package/tar and unit verification PASS, ASan/UBSan and upstream smoke PASS.
- Native job 160484288221 PASS: real same-host TAPs, mixed TCP/UDP/AUTO, actual fallback/recovery, Community guard, source guard, revocation, independent template services, explicit/auto names, collision protection, distinct dev.11 DEB upgrade, reinstall and removal.
- CentOS 7 VM job 160484288201 PASS: booted kernel 3.10.0-1160.80.1.el7.x86_64, systemd 219, SELinux Enforcing; actual RPM dev.11→dev.12 upgrade, RPM/tar lifecycle, template multi-instance all modes, safe conflicts, independent restart/revocation, real reboot and two re-registered Edge addresses (10.77.12.11/24 on n2nc0; 10.77.13.11/24 on n2nc1).
- Published assets: n2n-central-3.0.1-0.dev.12.x86_64.rpm, n2n-central_3.0.1-dev.12_amd64.deb (internal DEB version 3.0.1~dev.12), n2n-central-3.0.1-dev.12-linux-amd64.tar.gz, SHA256SUMS.
- Next: isolated manual test on user's actual hosts, distinct Supernode endpoints, long-running ISP transport recovery, rollback to dev.11 and real deployment review; Debian 11/12 checks are userland, not physical-machine boots. Auto names may change after reconnect; host-side routing is not segregated. No production designation.

## dev.12 development history — 2026-12-26

- Based on published dev.11 and central HEAD 0babd0eec051ed2699ff3b16c6d956f79fde435a.
- Edge-only TAP name config (n2nc0 default, explicit name, auto), kernel-exclusive creation, fatal TAP conflict, per-instance systemd/config and package lifecycle. No Supernode or protocol changes.
- Expanded existing native real TAP test to concurrent same-host different Community, actual AUTO fallback/recovery and cross-Community ARP denial. Expanded native and CentOS 7 booted systemd tests for two template services, all modes, independent stop/restart, collisions, auto names, revocation, enabled links, distinct dev.11 to dev.12 RPM/DEB upgrade, reinstall and removal, plus reboot persistence in the CentOS VM.
- Local strict GCC compilation of four applications and seven test binaries, guard/authz/wire/config/TLS/DTLS/keygen/startup PASS; no local TAP or real systemd environment. Initial GitHub CI was pending before the subsequent successful delivery above. Auto TAP name may change after reconnect; host routing is not segregated.
- CI #12 (51905689478): ABI build succeeded, all 11 objects GLIBC <= 2.17; sanitizer and upstream smoke PASS. Downloaded dev.11 DEB asset filename was normalized by GitHub and did not match SHA256SUMS name, blocking build and dependent jobs. Restore the canonical filename before verifying the original digest (no hash bypass), use release-safe filenames for dev.12 assets while keeping native DEB version unchanged, and rerun all gates.
- CI #13 (51905889211, b1a180e): single static GLIBC 2.17 build/package, all three target userland jobs, ASan/UBSan, upstream smoke and native multi-Edge network/systemd gates PASS. Native actual AUTO fallback/recovery on shared host, Community isolation counter=3, collision status=2 and dev.11 DEB upgrade PASS. CentOS 7 booted 3.10/systemd 219 RPM/tar lifecycle, actual dev.11 RPM upgrade, multi-Edge all modes, conflict, revocation, configuration checksums and enabled links PASS. After a real reboot all three services active and online=2; final IP verification failed because non-root SSH PATH lacks ip. Use explicit sudo /sbin/ip and independently verify each service and new boot ID; re-run full release gate. No release from failed run.
- The earlier dev.11 record below is retained as history; the current dev.12 delivery above supersedes it.

## Previous delivery — v3.0-central.1-dev.11 (2026-12-26)

- Status: **published development prerelease for isolated manual Linux AMD64 testing; not Beta or production.**
- Release: https://github.com/soliloquies/n2n-v3.0-central/releases/tag/v3.0-central.1-dev.11
- Tested source: `78c1ecd840477b72c64a70f99ec9597eb54d5439`. CI: https://github.com/soliloquies/n2n-v3.0-central/actions/runs/51896415407 — all 9 jobs including publish PASS.
- Single release build: pinned static OpenSSL 3.5.10 (cache hit); all 11 ELF objects verified GLIBC <= 2.17 and no dynamic OpenSSL dependency. Same four application binaries in all three packages; release SHA256 checks PASS.
- CentOS 7, Debian 11 and Debian 12 userland: application version, runtime and crypto checks PASS; Debian 11/12 DEB/tar package lifecycle and unit validation PASS.
- CentOS 7 booted VM: kernel 3.10.0-1160.80.1.el7.x86_64, systemd 219, SELinux Enforcing; RPM/tar lifecycle, real TCP and UDP systemd service startup, fixed TAP assignment, live ctl status, reload, stop/restart and credential/config preservation after package reinstall PASS. VM evidence: jobs/160449979261; not a physical host result.
- Native runner: network namespace TCP/UDP/AUTO initial selection, real TAP, ICMP, source guard, authorization revocation, actual systemd units and packaged reinstall PASS (job 160449979243). Sanitizers and upstream smoke PASS. Final readiness check waits for management listener and Edge registration rather than assuming Type=simple startup is synchronous.
- Published assets: n2n-central-3.0.1-0.dev.11.x86_64.rpm, n2n-central_3.0.1~dev.11_amd64.deb, n2n-central-3.0.1-dev.11-linux-amd64.tar.gz, SHA256SUMS.
- Manual gates remain: actual target machines (including user's CentOS kernel 3.10.0-1160.119.1.el7), reboot persistence, upgrade/rollback across distinct versions (CI tests reinstall), original n2n coexistence, actual ISP UDP QoS/NAT and multihoming, sustained stability, full A–F acceptance and independent security review. AUTO can recreate TAP and wait for previous session expiry; switching is not guaranteed seamless.
- See INSTALL.md, docs/deploy-supernode.md, docs/deploy-edge.md, docs/customer-edge.md and docs/linux-amd64-compat.md. Service restart remains administrator-controlled. Paused platforms remain out of scope.

The sections below record historical development steps and earlier CI failures; the current delivery status above supersedes historical pending statements.

## Historical development record

- Stage: 1 — initial implementation; internal source review in progress.
- Target: v3.0-central.1-beta.1 (not yet available).
- Base: 3d5a88f969450b10e575b942f02e419d5acd6173.
- Branch: central only. This file is updated as development progresses; inspect branch HEAD for exact current SHA.
- Requirements: frozen DEVELOPMENT.md (2026-12-25).

## Implemented in this increment
- Targeted review of source paths listed in docs/upstream-review.md.
- Portable C guard for authenticated-session-bound IPv4 and Ethernet frames. Authoritative source IP/MAC, destination lookup, same-community isolation, proxy ARP requests only, rejects IPv6, VLAN and unapproved broadcast/multicast, bounded parsing.
- Strict edges.conf parser with complete-candidate validation, stable locally administered automatic MAC, duplicate Edge ID / IP / MAC / key checks, subnet validation, disabled entries and unchanged-authorization comparator. New snapshots start offline; authenticated session component now supports complete-candidate replacement; live network event-loop integration remains pending.
- Initial parser limits: 128 communities, 1024 edges, 8 MiB config, 4096-byte key token. Global unique IP/MAC/key; the crypto component now defines public authorization grant vs private enrollment token.
- Standalone guard build/test definitions; six-architecture **component** CI, not application builds.
- OpenSSL 3 candidate mutual authentication with TLS 1.3 / restricted DTLS 1.2, P-384 per-Edge and server identity, pinned X.509 grant, no early data/resumption, and credential encode/decode. See docs/central-crypto.md.
- POSIX keygen executable (development only); private files 0600, no overwrite, private-file access checks. Windows ACL key generation fails closed pending implementation.
- Session admission, duplicate-session refusal, guard dispatch, generation-bound queue target validation, candidate reload preserving unchanged authorizations and revoking changed sessions. No live transport loop yet.
- Independent bounded Central wire framing, TCP fragmented/coalesced message parser, exact datagram decoder and trusted-session-derived fixed IP/MAC/subnet/community assignment. Actual socket state machine not implemented.
- Strict Supernode/Edge runtime configuration parsers, shared POSIX private-file reader, combined syntax/identity/authorization/TLS-policy startup candidate loaders, and example configs. Windows private reads fail closed; local TCP management configuration is rejected until implemented.
- Guarded TAP/TUN IPv4 output conversion with authoritative MAC reconstruction and bounded MTU; Proxy ARP queued reply now depends on both requester and queried peer session generations. Actual interface I/O/queues remain pending.
- Six-architecture crypto component workflow added; Windows DTLS socket test and ACL keygen not implemented.

## Tests / limitations
- Local Linux amd64 GCC 14.2.0: strict warnings builds and guard + authorization parser unit tests PASS.
- Local Linux amd64 GCC ASan + UBSan: guard + authorization parser unit tests PASS with leak detection disabled exclusively for local sandbox (LeakSanitizer cannot run under ptrace). CI sanitizer job retains leak detection.
- CMake local test: NOT TESTED (CMake not installed).
- Previous foundation workflow 51875879734: Linux AMD64/i686/ARM64/ARMv7 and Windows x64 jobs PASS, ASan/UBSan PASS; macOS ARM64 cancelled (NOT TESTED).
- Local Linux AMD64 OpenSSL 3.5.10: TLS 1.3 BIO-pair and DTLS 1.2 real loopback UDP authenticated payload, wrong client/server, disabled grants, two-session duplicate rejection, invalidation on reload, source guard, keygen permissions/symlink/no-overwrite tests PASS. Crypto/session ASan+UBSan PASS with local leak detection disabled (ptrace restriction).
- Local wire framing / server assignment unit tests PASS, including malformed/truncated messages and stream splitting/coalescing, ASan/UBSan PASS (local leak detection off). Authenticated session test additionally rejects assignment to non-admitted/revoked channel.
- Local Linux amd64 strict GCC builds and all existing guard/authz/wire/TLS/DTLS/session/keygen checks plus runtime config, startup candidate, private-file symlink/hardlink/FIFO/access-mode denial, mixed adapter output, and ARP revocation tests PASS. ASan/UBSan PASS (local leak detection off).
- Previous crypto CI for 686e287: run 51877215093 queued at inspection. New increment CI pending. Windows DTLS runtime and POSIX keygen on macOS NOT TESTED.
- Other acceptance checks A–F: NOT TESTED. Unit checks do not establish live-session or real-network security.
- Security-critical integration, full baseline audit, complete runtime isolation, and Edge, Supernode and ctl executable entrypoints remain unimplemented; keygen is POSIX prototype only.
- The initial IPv4 guard refuses IP options and unknown EtherTypes. It does not verify the transport/session authentication, replay checks, or manage queues; these are mandatory integration work.
- No release tags, packages, or production deployment permitted. Upstream executable entrypoints retain upstream behavior; do not install them as Central.

## Next work
1. Confirm new six-architecture crypto CI, source review and independent DTLS equivalence/security review; validate dependency packaging for Debian 11.
2. Implement Windows ACL, trusted runtime service directories, live reload (including explicit socket/identity-change policy) and active-session closure, isolated runtime entrypoints and paths. POSIX candidate loaders are implemented but not yet connected to live runtime.
3. Implement live nonblocking authenticated TCP/UDP channel lifecycle, registration framing, DTLS cookies, timeouts and sole guarded data path, including TUN/TAP translation and revocation.
4. Implement TCP/UDP/AUTO, management, platform adapters and packaging, full build/test/release workflows and mandatory acceptance tests.

## 2026-12-26 — Linux live runtime integration (development, not Beta)

This supersedes the earlier statements that runtime entrypoints and live sockets
are unimplemented. Stage 1 remains open; frozen DEVELOPMENT.md is unchanged.

- Linux Edge/Supernode/ctl executable targets added (alongside keygen), isolated
  names, version metadata and CMake build entries. Supernode operates entirely
  in userspace without virtual interface. Edge uses exclusive nonpersistent TAP
  n2nc0, assigned IPv4/MAC/subnet, MTU 1200 and no default route/DNS changes.
- TCP TLS 1.3 and UDP DTLS 1.2 socket lifecycle, DTLS address cookie and connected
  per-peer socket, authenticated registration, single active data session across
  transports, bounded queue, keepalive, timeout, guard-only relay and on-send
  generation check. Failed handshake/registration capped at 64 concurrent peers.
- AUTO UDP-first, initial failure/observed loss fallback, conservative recovery
  probe (separate non-data DTLS channel), cooldown and reconnect. Switches
  recreate TAP and cannot forcibly replace an independently active session.
- Unix-domain socket with private directory and SO_PEERCRED, ctl status/list/
  show/disconnect/reload/statistics, atomic candidate reload with immediate
  revocation, no listener/identity replacement without restart. Per-live-peer
  RX/TX and violations, aggregate guard and queue counters.
- Added development systemd examples, Linux test guide, real-socket regression,
  root-only isolated network namespace TAP/AUTO test, and gated four-architecture
  Linux artifact workflow. Artifacts are development only, not beta.1.
- Local strict GCC Linux amd64 + OpenSSL 3.5.10: all four application executables
  compile. Existing guard/authz/wire/config/TLS/DTLS/session/keygen/startup checks
  PASS. Local mixed TCP/DTLS real-socket tests used a temporary source copy
  omitting only the mandatory Unix management listener (sandbox prohibits
  AF_UNIX); SIGHUP exercised valid/invalid reload. Production CMake test
  includes the actual ctl and socket. See next update for CI results.
- Actual TAP and management socket tests: NOT TESTED locally (no /dev/net/tun;
  AF_UNIX denied). CMake not installed locally. Network namespace CI and
  architecture artifact builds pending. No physical non-amd64 tests, no
  Debian 11 package, no installation/upgrade/uninstall verification. AUTO
  blackhole/recovery, NAT mobility, queue pressure, real TAP, service files,
  management authorization and sustained use require CI/isolated host tests.
- Security review: DTLS multihomed wildcard behavior, handshake DoS limits,
  replay accounting, preservation of TAP during switch, timeout/migration,
  full observability (RTT/loss/switch counters), and full A–F acceptance remain
  open. No production deployment or formal Beta tag.

### First Linux CI run

- Runtime workflow 51879396356, f835303: native CMake build and all 8 CTest
  cases (including production Unix socket/ctl and TCP/DTLS live integration)
  PASS. Crypto workflow 51879396243 ASan/UBSan job PASS.
- Root network namespace step FAIL before registration: service stopped after
  startup, consistent with poll() nfds larger than the root process's typical
  1024 soft descriptor limit. Runtime now packs active poll entries only and
  logs poll errors. Added 1024-descriptor live regression and synchronized test
  listener readiness before starting AUTO. Re-run required; do not use old run
  as an acceptance result. Full network and gated packaging remain pending.

### Linux native functional test gate — PASS

- Validated code commit: 064ee0db262f729b7e3b9c16f69c18eef66b5c6e.
- Runtime CI 51879620335 native-network job 160395695553: PASS, all eight CTest cases pass, plus actual Linux TAP network namespaces, bidirectional TCP/UDP ICMP 3/3, spoofed IPv4 0/2 with source_ip=2, UDP blackhole fallback to TCP, stable recovery to UDP at unchanged 10.77.11.12/24, post-switch ICMP 3/3, and revocation ICMP 0/2. No Supernode TAP or new Edge default route. Actual management socket and commands pass CTest. This supersedes the earlier root test failure.
- Crypto CI 51879620398: AMD64 and i686 and ASan/UBSan PASS at inspection; ARM64 and ARMv7 jobs still running. Gated artifacts in runtime CI 51879620335 are building for all four Linux architectures.
- Linux AMD64 now eligible for isolated manual functional testing once its development artifact is available. Still NOT beta.1 or production-ready. Remaining limitations include physical ARM/i686, Debian 11 compatibility, full installation lifecycle, full A–F checklist, real ISP long-term loss/NAT and recovery stability, management metric completeness and independent security review. The tested fallback waited for prior session expiry; interface recreated rather than preserved during switch.

### Linux AMD64 legacy-userland compatibility follow-up

User smoke test: AMD64 Debian package SHA256 and --version PASS on cloud host (Debian); on CentOS 7 (kernel 3.10.0-1160.119.1.el7.x86_64) dynamic binaries fail to load libssl.so.3. Added separate glibc 2.17 / OpenSSL 3.5.10 static compatibility workflow, tests in CentOS 7, Debian 11, Debian 12 container userlands, and native TAP/AUTO test with compatibility artifact. No protocol changes. The new workflow must pass before the compatibility package is considered validated; a real CentOS 7 kernel 3.10 test remains outstanding. See docs/linux-amd64-compat.md.


### 2026-12-26 — consolidated Linux AMD64 delivery

- Scope update by user: only CentOS 7 / Debian 11 / Debian 12 x86-64 builds for this round; other platforms paused, original branches and frozen protocol/security design unchanged.
- Latest previous CI at f04dcee: compatibility run 51882905066 job 160406229715 failed on GCC missing-field-initializers (linux_supernode.c lines 176, 200). Explicit initialization fixes without changing compiler flags. Other upstream and ARM jobs wasted resources; paused workflow definitions preserved outside the workflow directory.
- One pinned CentOS 7 baseline build with cached static OpenSSL, ELF version and SONAME checks; package assembly uses the same four binaries for RPM, DEB and tar. Config/credentials are deliberately not package-owned. Service updates require admin-controlled restart.
- Consolidated workflow runs target-container version / crypto / live socket and package lifecycle + unit verification, runner TAP/AUTO and booted systemd service integration, ASan/UBSan, upstream smoke. Prerelease publishing is gated on every job succeeding, and explicitly development only. New run PENDING; inspect Actions for exact commit/run and result. Candidate artifacts are NOT validated releases.
- Deployment docs: INSTALL.md, docs/deploy-supernode.md, docs/deploy-edge.md, docs/customer-edge.md.
- Pending manual gates: physical CentOS 7 kernel 3.10 and booted systemd 219 (including SELinux, TAP, upgrade/rollback); real Debian 11/12 hosts and reboot; actual ISP UDP QoS/NAT, long-term stability and independent security review. Container userlands use the runner kernel. No beta.1 or production release claim.
- Local GCC 14.2 strict compilation of all four apps and seven test executables, guard/authz/wire/config/TLS/DTLS/keygen/startup checks PASS. Local live socket check FAIL at management listener startup in restricted sandbox; no local Docker/systemd/TAP runtime validation. CI remains the authoritative compatibility gate.
- CI run 51893693340 / ec0f098: compatibility build, all 11 ELF GLIBC max 2.17 checks, all three package assembly, ASan/UBSan, upstream smoke PASS; target userland runtime checks passed before lifecycle failures. Debian 12 offline unit verification caught absent /bin/kill in minimal image; CentOS 7 systemd binary not in PATH; Debian 11 official security mirror returned HTTP 404. Adjusted ExecReload to the authenticated local ctl (reports reload failures), use systemctl --version, refresh signed apt repository indexes with retries/alternate official security host, and install tar units in vendor directory to retain administrator overrides. No release from failed run.
- CI 51894205529 / 3a61799: cached OpenSSL hit, audited glibc 2.17 build/packages, all three runtime container checks, ASan/UBSan, upstream smoke and Debian 12 DEB/tar lifecycle/unit checks PASS. CentOS 7 RPM install/reinstall and data retention PASS up to unit verifier, which failed because systemd 219 cannot initialize on modern cgroup v2. Debian 11 security pool dependencies still return 404; test the signed point-release baseline in the disposable container (no signature checks disabled and no production dependency change). Move legacy unit/lifecycle verification into mandatory booted CentOS 7 VM with SHA256-pinned official GenericCloud image and isolated networking; no release until this and other gates pass. Physical hosts remain manual.

- Native job 160442937057 (51894205529) real TAP/AUTO/ICMP/source spoofing/revocation PASS; actual installed TCP Edge/Supernode services, assignment, reload and stop PASS. Reinstall step failed because the test changed cwd and retained a relative DEB path; resolve the package path before changing directories. Re-run all gates.
- CI 51894859852 / 94ec9b3: build/sanitizers/upstream smoke, CentOS 7 userland and Debian 12 package checks PASS. CentOS VM booted pinned kernel 3.10.0-1160.80.1.el7 and accepted loopback SSH; payload copy failed because upstream packaging directories shared the packages/ output tree. Isolate Central artifacts in delivery-packages/ and copy only release files; cache verified VM image before testing. Debian 11 main systemd conflicts with existing libsystemd0; fallback to official snapshot exact candidate packages verified against signed APT SHA256 metadata, no downgrade or bypass. Re-run required.

- CI 51895357733 / 6256c21: build/ASan/UBSan/upstream smoke, all three userlands, Debian 11/12 DEB/tar lifecycle/unit verification PASS. Debian 11 exact snapshot systemd 247.3-7+deb11u8 and libcap2 were checked against signed APT SHA256. CentOS 7 VM kernel 3.10.0-1160.80.1.el7, systemd 219, glibc 2.17, SELinux Enforcing: RPM and tar install/reinstall/remove, binary identity, credential preservation and unit verification PASS. VM service test failed to locate installed keygen on sudo PATH; use explicit program paths and document PATH. Re-run required; release remains blocked until all gates pass.

- CI 51895753390 / 3c39291: all three userland checks, DEB/tar checks on Debian 11/12, build/ABI, sanitizers and upstream smoke PASS. CentOS 7 actual kernel 3.10 / systemd 219 VM with SELinux Enforcing passed RPM/tar lifecycle, unit verification, real TCP and UDP systemd service startup, fixed TAP assignment, reload, stop and all four configuration checksums after reinstall. Final restart verification hit a Type=simple listener-readiness race. Add bounded readiness checks requiring live ctl status and post-reinstall UDP Edge assignment; no release until re-run passes.

## Optional P2P v3.0-central.3-dev.1 candidate

Re-authorized by user. Local strict build, existing guard/authz/wire/config/routes/TLS tests and direct UDP socket/unit tests passed; Unix management socket and TAP gates must pass CI before merge and prerelease. Physical NAT/ISP/72h soak pending. See [design](docs/central-p2p.md).
