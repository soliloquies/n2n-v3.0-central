# Upstream review — initial security-critical paths
Baseline: `3d5a88f969450b10e575b942f02e419d5acd6173`, branch `3.0-stable`. This is a targeted first pass, not a complete upstream audit.

| Source | Observation | Central implementation requirement |
|---|---|---|
| `src/sn_utils.c`:1852–1936, process_udp / MSG_TYPE_PACKET | Header is decoded, then original payload is copied unchanged; forwarding is MAC-based and includes broadcast and sender endpoint metadata. | Do not use this dispatch for Central connections. Route only decrypted payload from the authenticated session through centralized guard and destination session. |
| `src/sn_utils.c`:1939–2000, REGISTER; 2012 onward, REGISTER_SUPER | Peer registration is forwarded; automatic IP allocation is conditional on client-provided address; federation list is sent. | Replace registration and protocol dispatch, remove client control of binding and endpoint exchange. |
| `src/edge_utils.c`:1389,1442,2184,2500,2809,3700 | P2P defaults on and peer-information handling exists. | Central Edge must never invoke these legacy send/receive paths, even when client requests it. |
| `doc/Authentication.md`, `src/auth.c`, `doc/Crypto.md` | Upstream user/password authentication allows multiple simultaneous logins, community/federation keys and P2P use. | Separate authenticated channels, per-edge credentials, independent session keys and explicit revocation. |
| `src/sn_utils.c`:517–555, 2813–2905 | TCP uses 16-bit length framing and existing select loop; writes do not ensure whole frame sent. | Reuse reviewed socket abstractions where appropriate, implement bounded nonblocking partial I/O over secure channel. |
| `src/edge.c`:1202–1232 | Register before opening interface; original CLI permits address options. | Reuse sequence but accept only server/key/transport configuration, authenticated assignment before interface creation. |
| `src/tuntap_linux.c`:101 onward | Existing Linux TAP creation and interface configuration. | Reuse under dedicated interface names; audit route management, error cleanup and interface ownership. |
| `src/tuntap_osx.c`, `macos/utun.c` | Baseline already has utun code with synthetic Ethernet/ARP and route setup via system commands. | Reuse utun setup only after command safety audit; use canonical IPv4 for L3, never trust locally learned peer MAC for server authorization. |
| `win32/wintap.c` | Existing TAP device selection and Windows driver I/O. | Must identify dedicated adapter and verify assigned logical MAC; do not touch shared upstream instances or driver. |
| `include/n2n_define.h`:121–153 | Defaults 5644/5645 management, 7654 supernode. | New protocol entrypoints use separate 57654 and authenticated local management, never legacy management socket. |
| `CMakeLists.txt`:44–77,175–239; `Makefile.in`; `packages/etc` | Legacy targets/install locations; OpenSSL optional and silently disabled when absent. | Dedicated Central targets and install paths. Fail closed if crypto dependency unavailable. Keep legacy targets out of Central packages. |

## Transport crypto evaluation (not finalized)
Local OpenSSL 3.5.10 headers expose TLS 1.3 and DTLS 1.2, not DTLS 1.3. Local cipher enumeration confirms ECDHE-ECDSA AES-GCM and ChaCha20-Poly1305 suites. Candidate: OpenSSL TLS 1.3 + DTLS 1.2 restricted to mutually authenticated ephemeral ECDHE/AEAD, with strict server identity pinning, explicit credential binding, no resumption/early data, replay protection and application-level session lifecycle. DTLS 1.2 equivalence must be independently reviewed against frozen security requirements before selection; consider DTLS 1.3 library alternatives. No network crypto implementation is present yet. Verify dependency license, six-architecture builds, replay handling, resource limits and handshake authentication before live testing.

## Initial guard boundary
Server dispatch must map a successfully authenticated channel to a trusted immutable binding. Guard receives either Ethernet or raw IPv4 depending on authenticated adapter profile, checks both addresses, allows only authorized online same-community destinations, and handles ARP locally. No legacy P2P paths or untrusted destination metadata should be called. The guard itself does not authenticate a session, inspect TLS/DTLS records, or implement transport.
