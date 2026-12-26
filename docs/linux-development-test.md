# Linux runtime development test (not beta.1)

This increment provides four Linux executable targets, with mutually authenticated
TLS 1.3 (TCP) or DTLS 1.2 (UDP), fixed server assignment, Linux TAP and the
existing authoritative source guard. It is a development build for an isolated
test environment, not a production VPN. Other platforms are still components.
Do not install it over upstream n2n.

## Build and test

Debian 12/13 or Ubuntu with OpenSSL 3 development headers. Debian 11's stock
OpenSSL 1.1 is not supported; a separate verified OpenSSL 3 packaging plan is
still required. On a disposable Linux host:

    sudo apt-get install build-essential cmake libssl-dev iproute2 iputils-ping iptables
    cmake -S central -B central-build -DCMAKE_BUILD_TYPE=RelWithDebInfo
    cmake --build central-build -j2
    ctest --test-dir central-build --output-on-failure
    sudo sh central/tests/test_linux_netns.sh central-build

Official Linux AMD64 test packages are assembled by the consolidated Central Linux AMD64 delivery workflow. Use only the gated prerelease and verify SHA256SUMS. Other platform builds are paused; existing historical QEMU checks do not indicate physical compatibility. See INSTALL.md.

## Manual two-host test

Choose a Community subnet that does not overlap any existing local route.
Server and Edge hosts need IPv4 connectivity to the server's TCP and UDP port.

1. On the Supernode, as the intended dedicated service user, create a private
   configuration and run directory. For temporary testing, use a private
   directory with mode 0700, owned by the service user. Use absolute paths.
   Create identities with:

       umask 077
       n2n-central-keygen --init-server /path/private/server.key
       n2n-central-keygen --edge /path/private/server.key /path/private/a.grant /path/private/a.key
       n2n-central-keygen --edge /path/private/server.key /path/private/b.grant /path/private/b.key

   The grants are public certificate authorization tokens; the enrollment
   keys are private. Transfer only each Edge's own enrollment key securely.
   Never paste private keys into issue reports.

2. Copy the supplied supernode.conf and edges.conf examples to the private
   directory with mode 0600. Set edge-config and server-key-file to the actual
   absolute paths. Set listen and port as desired; allow both TCP and UDP.
   Configure entries for two distinct fixed IPs in one Community using the
   respective contents of a.grant and b.grant in their key fields.

3. Start the Supernode, without root if possible:

       n2n-central-supernode --config /path/private/supernode.conf --socket /path/private/control.sock

   Do not run as root merely to create the control socket. The directory must
   already exist, have mode 0700 and be owned by the service user. The socket
   must not already exist. After an unclean death verify no server is running
   before removing a stale socket. Default is /run/n2n-central/control.sock.

4. On each Edge host (or separate network namespace), create a private
   mode-0600 edge.conf owned by the user executing the Edge. Set server to the
   reachable host:port and key to the appropriate private enrollment token.
   Choose transport=tcp, udp, or auto. The Edge must have CAP_NET_ADMIN and
   access to /dev/net/tun; the simplest isolated test is running as root
   with a root-owned config.

       sudo n2n-central-edge --config /path/private/edge.conf

   The Edge exclusively creates n2nc0, sets the assigned IP/MAC/subnet, disables
   IPv6 on that interface, and sets MTU 1200. It never changes DNS/default
   routes. A nonpersistent TAP disappears on exit or reconnect; an existing
   interface with that name fails closed. A server may run a Local Edge under
   the same policy, with a separate enrollment key and 127.0.0.1 connectivity.

5. With two online, run ping between their assigned addresses. Test spoofing,
   deny cross-Community traffic, and check the local management commands.

       n2n-central-ctl --socket /path/private/control.sock status
       n2n-central-ctl --socket /path/private/control.sock list
       n2n-central-ctl --socket /path/private/control.sock show edge-001
       n2n-central-ctl --socket /path/private/control.sock statistics
       n2n-central-ctl --socket /path/private/control.sock reload
       n2n-central-ctl --socket /path/private/control.sock disconnect edge-001

   Run ctl as the service user or root. Reload requires a valid entire snapshot;
   invalid changes leave it untouched. Listener, transport enablement or
   identity changes require a restart. Reload revokes changed authorizations
   and retains unchanged sessions, except if an in-progress TLS write would
   otherwise transmit revoked data. Changes to Edge config require restarting
   the Edge. Disconnect is temporary unless the authorization is revoked.

## Transport behavior and limitations

- TCP: nonblocking sockets, TLS, NODELAY/keepalive, bounded one-frame queues,
  fragmented/coalesced stream handling. Queue congestion drops new frames;
  a stale partially written frame forces closure. Fairness and throughput
  under heavy workloads are not yet measured.
- UDP: DTLS with an address/port cookie, connected socket per accepted peer
  sharing server port on Linux, MTU 1200, control retries, DTLS replay protection.
  NAT changes require reauthentication; existing duplicate data session must
  time out or close. Wildcard listener on multihomed/asymmetric hosts needs
  additional testing. There is no unauthenticated data or P2P path.
- AUTO: starts with UDP; falls back to TCP on connection failure, more than
  20% failed 2-second samples in a 30-second window, or five consecutive
  missed samples. A separate authenticated, unregistered UDP probe checks
  recovery after 120 seconds; all twelve 5-second samples must succeed before
  closing TCP and reconnecting via UDP. Only one data session is allowed.
  These switching thresholds and recovery have not yet been validated in the
  target ISP environment. A complete UDP blackhole can delay TCP admission
  until the server expires the previous session (session-timeout, default 120s).
  A switch/reconnect currently recreates TAP; fixed addresses remain assigned
  by the server. RTT and peer loss metrics in ctl remain N/A; replay-drop and
  transport-switch counters are not fully wired. The server has no virtual IP.
- Linux systemd service files are examples only, not a verified installer.
  Supernode example requires an existing n2n-central user/group and private
  config ownership. Install/upgrade/uninstall, physical ARM/x86 testing,
  independent security review, and Debian 11 remain incomplete.
- Do not expose management externally. No remote management endpoint exists.
- This is not a public Release or beta.1 acceptance claim.

Report exact commit/build, architecture, OS/OpenSSL version, mode, expected and
actual behavior, and redacted logs. No private keys or enrollment tokens.
