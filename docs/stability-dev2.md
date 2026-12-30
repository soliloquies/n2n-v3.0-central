# v3.0-central.2-dev — Linux AMD64 stability candidate
Baseline: central 8bbb97d (runtime b6dc171, published dev.12).

This candidate addresses TX contention, stale sessions and reconnect lifecycle.

## Changes
- Per connection: reserved eight control slots, sixteen data slots; control
  first except for a pinned TLS write (OpenSSL requires identical retry buffer).
  Data forwarding still validates both session generations immediately before
  sending. Full queues drop new entries; no unbounded buffering.
- Existing healthy credential duplicates remain rejected. A newly fully
  authenticated registration may atomically replace the exact old generation
  only after at least 30 seconds without activity. Old generation cannot
  disconnect the new one. No change to wire format or enrollment.
- On transport or connection failure keep the process-owned exclusive TAP;
  reuse only identical authenticated assignment. Changed assignment recreates
  its own TAP; process exit closes it. Offline TAP cannot forward via server.
- Counters separate control/data/stale drops, healthy duplicates, stale
  replacements, transport changes and session timeouts. Per-edge queue depth
  available via show. Counters reset on server restart.

## Deployment and rollback
This is a prerelease, not production-ready. Download candidate and previous
dev.12 from GitHub Releases; verify both SHA256SUMS before use. Keep both locally.
Use the same package format as currently installed. Stop affected Edge instance
units and supernode on each host before replacing binaries. Back up
/etc/n2n-central (including all keys, permissions and ownership; private
root-only archive) and any customized unit overrides. Do not regenerate keys.
Upgrade server first, then a pilot Edge and remaining Edges only after checking
status and actual bidirectional traffic. For tar, run the included
install.sh upgrade with sudo after extracting; RPM: rpm -Uvh NEW.rpm;
Debian: dpkg -i NEW.deb. Start desired units explicitly. Verify
n2n-central-supernode --version, n2n-central-edge --version,
n2n-central-ctl status, list, statistics and show EDGE_ID.
On rollback stop affected units and install the verified old package:
RPM rpm -Uvh --oldpackage OLD.rpm; Debian dpkg -i OLD.deb;
tar use the old bundle's install.sh upgrade. Start the original units and
recheck. Restore backed-up config only if needed; never overwrite later
operator changes blindly. Format mixing is unsupported.

Monitor counter deltas, online count, TCP/UDP transitions, and ping loss for
at least 7–14 days. Loss is not eliminated under sustained saturation.
The existing Linux AMD64 glibc 2.17 static-OpenSSL delivery matrix is retained.
Other target platforms are not built by this workflow.
