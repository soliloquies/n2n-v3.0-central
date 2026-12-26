# Central configuration (development)

The samples in central/config are deployable after replacing placeholders with real credentials; see the Linux deployment guides.
Place the actual configuration and credentials under administrator-controlled
directories (default /etc/n2n-central). Use absolute paths for service deployment.
POSIX private-file reads require regular files owned by the effective service user,
with no group/other permission bits, exactly one hard link, and no final-component
symlink. Use mode 0600, private trusted parent directories (no untrusted ancestor
renames or symlinks), and atomic replacement rather than in-place writes. The
reader bounds size, checks for NUL and detects changes in file size/metadata during
reading; it is not a filesystem transaction or a defense against the trusted
owner rewriting a file. Windows reads fail closed pending secure ACL integration.

## Supernode

The flat supernode.conf parser accepts exact, case-sensitive keys and values.
Blank lines, full-line # or ; comments, CRLF, and surrounding ASCII spaces/tabs
are supported. Unknown or duplicate settings, embedded controls/NUL, unbounded
input, invalid numeric fields and unsupported options are rejected. No environment
substitution or inline comments. Defaults follow DEVELOPMENT.md:
IPv4 listen 0.0.0.0, port 57654, both transports enabled, peer forwarding enabled,
timeout 120 seconds and info logging. session-timeout accepts integers 1–86400.
At least one transport must be enabled. IPv6 overlay, multiple active sessions
and TCP management cannot be enabled in this increment (local Unix socket management is implemented). Relative paths are interpreted relative to the process's
working directory; use absolute paths for predictable service operation.

## Edge

Only server (DNS hostname or IPv4 endpoint with explicit port) and key are
required. transport defaults to auto and accepts tcp or udp. IPv6 transport
literals are not supported in this initial parser. Client-selected IP, MAC,
subnet and community options are not accepted. The key is a private nce1
enrollment token; edges.conf, in contrast, uses the public nca1 grant.
The startup loader validates the credential format/identity and constructs the
secure policies for all enabled transports, then erases its plaintext token
buffers. No actual connection or virtual interface is created by these loaders.

## Candidate and reload boundary

central_server_load and central_edge_load return owned complete candidates only
after private-file reads, strict syntax and credential/policy checks succeed.
Failure returns a static reason and optional line number without echoing inputs.
The server loader validates grants including disabled entries. It does not mutate
an active session table. The live Linux event loop implements atomic publication, revocation and queued-data checks; socket-affecting config changes and a
server identity change must not be silently applied as an edges.conf-only reload.
Changes disabling Edge forwarding must invalidate queued data. Configuration
files are not assumed to be an atomic multi-file transaction; provision them
before replacing the active configuration. Windows ACLs and service execution are not implemented. Linux local management is implemented.

## Authorization table (edges.conf)

- Section names [community:NAME] and [edge:ID]: case-sensitive ASCII
  alphanumeric, dot, underscore, hyphen, maximum 63 characters.
- Community requires one canonical IPv4 /1–/30 subnet.
- Edge requires community, ip, key and enabled=true|false. Optional mac
  consists of six colon-delimited hex octets, unicast and nonzero.
- Unknown/duplicate settings rejected; section ordering does not matter. Automatic
  MAC uses a stable locally administered unicast value derived from Edge ID
  (not cryptography); collisions require explicit override. IP/MAC/key/ID must
  be globally unique, including disabled entries.
- Limits: 128 communities, 1024 edges, 8 MiB, 4096 bytes per token. The
  43-character syntactic minimum is not an entropy test. Actual nca1 grant
  validation is mandatory; placeholders and private enrollment tokens are rejected.
- The candidate starts offline. The authorization comparator accounts for
  reordered sections and treats subnet changes as authorization changes.
  Parser failure leaves previous state intact; errors contain a static reason
  and line number (0 for cross-section semantic errors).

See DEVELOPMENT.md for the frozen configuration design.
