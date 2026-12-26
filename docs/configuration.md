# Central configuration — implemented parser subset

The `central_authz_parse` module currently parses the static edges.conf authorization table only. This is a foundation library, not a running server. The candidate credential format and POSIX keygen are implemented in the crypto component; secure file loading by the daemon, atomic live reload and management CLI remain unimplemented.

- Section names `[community:NAME]` and `[edge:ID]`; case-sensitive ASCII alphanumeric, dot, underscore, hyphen, up to 63 characters.
- Community requires one `subnet` (canonical IPv4 /1–/30).
- Edge requires `community`, `ip`, `key`, and `enabled=true|false`. Optional `mac` is six colon-delimited hex octets, unicast and nonzero.
- Unknown or duplicate fields are rejected. Whole-line comments starting with # or ;, blank lines, LF/CRLF supported. Inline comments not supported. Ordering of sections does not matter.
- Default MAC is locally administered unicast and stable from Edge ID (not a cryptographic identifier); collisions require a manual override. IP/MAC/key/ID must be globally unique, including disabled Edge entries. This stricter initial policy prevents ambiguous assignments.
- Parser caps: 128 communities, 1024 edges, 8 MiB input and 4096 bytes per opaque enrollment token. Key text cannot contain whitespace; 43-character syntactic minimum is not proof of 256-bit entropy. The crypto component validates the actual nca1 public grant before building a server TLS policy. See central-crypto.md; do not use private nce1 enrollment keys in the server table. Placeholder keys are rejected.
- Candidate snapshots start without online sessions. A live reload implementation must parse into a separate candidate, revalidate actual credentials, atomically switch snapshots, and revoke sessions whose identity/key/IP/MAC/community/subnet/enabled status changed. The comparator accounts for reordered sections and treats a changed subnet as authorization change. Old queued data must be invalidated.
- Parser failure never alters a previously active snapshot and reports only line number (0 for cross-section semantic errors) plus static reason. Caller must erase input and securely read key-bearing files; snapshot destructor wipes storage.

See DEVELOPMENT.md for the complete frozen configuration design.
