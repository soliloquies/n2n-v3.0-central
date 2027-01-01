# Stage diagnostics collector

The standalone [collector](../scripts/n2n-central-stage-collect.py) v1.0.1 is derived from the existing v1.0.0 field collector. The public variant removes the site-specific node alias; the known_alias CSV column remains for compatibility. Python 3.6+ standard library only. It does not install a service, change configuration, restart or reload anything.

## Usage
Run on the Supernode host with appropriate read permissions:
```sh
python3 scripts/n2n-central-stage-collect.py --version
sudo python3 scripts/n2n-central-stage-collect.py --days 3
sudo python3 scripts/n2n-central-stage-collect.py --since "2026-12-31 00:00:00 +0800"
```
Default monitor: /var/log/n2n-central-monitor.log; default lookback: 7 days; output: /tmp. Supports --until, --monitor, --output-dir and --monitor-only. The collector reads existing snapshots (including supported rotations); it does not start continuous monitoring. Inspect the printed review directory and archive SHA256.

## Output and privacy
- monitor-status.csv: timestamped version, status and allowlisted counters.
- monitor-peers.csv: peer/community fingerprints, virtual IP, state, transport, endpoint fingerprint/scope and available counters.
- journal-events.csv: fixed keyword categories, not raw messages.
- summary.json: requested and observed coverage, warnings, service and interface snapshots where available.
- Archive: n2n-central-stage-*.tar.gz.

The export is not anonymous: virtual IPs and service instance names remain visible; stable unkeyed hashes can be susceptible to guessing. Review locally and further redact before sharing. Never commit field archives, raw logs, keys, configs, real node identifiers or network topology to this public repository. Older raw-log bundles are not the same format and must not be treated as current collector output.

## Review gate
Use at least approximately 72 hours of observed stable operation; distinguish actual coverage from requested lookback. Segment counter deltas by version, process lifetime and reset boundaries. Planned outages, maintenance and routing/load tests must be identified separately using private operational records. Missing values are unknown, not zero; sample counts are not time-weighted availability. Keyword matches are not confirmed faults. A snapshot of current service PID does not establish historical PID continuity.

Current limitations: legacy monitor parser may not cover newer CLI formats, P2P paths, ACL/route state, per-edge versions or historical boot/PID boundaries. No continuous sampling or raw packet capture. Validate coverage and supplement with targeted read-only diagnostics. Next collector revision should address these gaps independently of core forwarding. See [HANDOFF](../HANDOFF.md) for stage gates. This addition does not authorize development, deployment or release.
