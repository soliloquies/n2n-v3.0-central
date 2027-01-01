#!/usr/bin/env python3
"""n2n-central stage collector v1.0.2; Python 3.6+, standard library only.
Read-only collection, typed allowlist export. No raw journal/config/packet capture.
Time window is inclusive, interpreted in the server's local timezone unless offset supplied.
"""
from __future__ import print_function
import argparse, collections, csv, datetime as dt, glob, gzip, hashlib, ipaddress
import json, os, re, shutil, subprocess, tarfile, tempfile, time

VERSION = "1.0.2"
MON_FIELDS = ("uptime communities edges online tcp udp rx_packets tx_packets rx_bytes tx_bytes "
              "queue_drops invalid_sessions source_ip source_mac arp community destination policy "
              "malformed protocol replay transport_switches control_queue_drops data_queue_drops "
              "stale_queue_drops duplicate_rejections stale_replacements session_timeouts").split()
PEER_FIELDS = ("connected_seconds last_activity_seconds rx_packets tx_packets rx_bytes tx_bytes "
               "violations control_queue data_queue rtt loss").split()
NUM = re.compile(r"^[0-9]{1,20}$")
VER = re.compile(r"^v?[0-9]+(?:\.[0-9]+){1,3}(?:-central\.[0-9]+(?:-[a-z]{1,12}(?:\.[0-9]+)?)?)?$")
TS = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ([+-]\d{4})$")
HEADER = re.compile(r"^(.+?) (\S+) (\d{1,3}(?:\.\d{1,3}){3}) (?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2} (online|offline)(?: (udp|tcp|auto|none|-))?$", re.I)
UNIT = re.compile(r"^n2n-central-(?:supernode|edge)(?:@[A-Za-z0-9_.-]{1,64})?\.service$")
CONTROL = re.compile(r"(?i)\b(?:disconnect(?:ed|ion)?|reconnect(?:ed|ing)?|retry|timed?\s*out|timeout|"
                     r"register(?:ed|ing|ation)?|heartbeat|switch(?:ed|ing)?|duplicate|stale|"
                     r"reject(?:ed|ion)?|invalid|error|fail(?:ed|ure)?|warning|start(?:ed|ing)?|stop(?:ped|ping)?)\b")
PROPS = ("ActiveState SubState Result MainPID ExecMainStatus NRestarts MemoryCurrent CPUUsageNSec "
         "TasksCurrent ExecMainStartTimestampMonotonic ActiveEnterTimestampMonotonic").split()
STATES = set("active inactive failed activating deactivating reloading running dead exited auto-restart "
             "start start-pre start-post stop stop-sigterm stop-sigkill success exit-code signal core-dump "
             "timeout watchdog resources protocol oom-kill canceled dependency".split())

def local_time(value):
    for fmt in ("%Y-%m-%d %H:%M:%S %z", "%Y-%m-%dT%H:%M:%S%z",
                "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            x = dt.datetime.strptime(value, fmt)
            return int(x.timestamp())
        except ValueError:
            pass
    raise ValueError("invalid time; use YYYY-MM-DD HH:MM:SS [ +0800 ]")

def iso(epoch):
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).isoformat()

def pairs(line):
    return dict(re.findall(r"(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=([^\s]+)", line))

def number(value):
    if value == "N/A":
        return value
    return int(value) if value and NUM.fullmatch(value) else None

def typed(kv, fields):
    result = {}
    for k in fields:
        v = kv.get(k)
        if k in ("rtt", "loss") and v and re.fullmatch(r"\d{1,10}(?:\.\d{1,6})?(?:ms|%)?", v):
            result[k] = v
        else:
            n = number(v)
            if n is not None:
                result[k] = n
    return result

def fingerprint(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:20]

def endpoint(value):
    if not value or len(value) > 128:
        return {}
    try:
        host, port = value.rsplit(":", 1)
        ip = ipaddress.ip_address(host.strip("[]"))
        if not NUM.fullmatch(port) or not 0 <= int(port) <= 65535:
            return {}
        return {"endpoint_id": fingerprint(str(ip) + ":" + str(int(port))),
                "endpoint_scope": "loopback" if ip.is_loopback else ("private" if ip.is_private else "other")}
    except ValueError:
        return {}

def monitor_paths(base):
    # Accept only the selected log and conventional numeric/date rotations.
    paths = []
    for name in glob.glob(base + "*"):
        suffix = name[len(base):]
        if suffix and not re.fullmatch(r"[.-](?:\d{1,3}|\d{8}|\d{4}-\d{2}-\d{2})(?:\.gz)?", suffix):
            continue
        if os.path.isfile(name) and not os.path.islink(name):
            paths.append(name)
    return sorted(paths, key=lambda p: (p == base, os.path.getmtime(p)))

def monitor_records(path, start, end):
    opener = gzip.open if path.endswith(".gz") else open
    cur = None
    peer = None
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.strip()
            match = TS.fullmatch(line)
            if match:
                if cur is not None and "version" in cur[0]:
                    yield cur
                epoch = local_time(match.group(1) + " " + match.group(2))
                cur = ({"epoch": epoch, "timestamp_utc": iso(epoch)}, []) if start <= epoch <= end else None
                peer = None
                continue
            if cur is None:
                continue
            if line.startswith("running version="):
                kv = pairs(line)
                v = kv.get("version", "")
                if VER.fullmatch(v):
                    cur[0]["version"] = v
                    cur[0].update(typed(kv, MON_FIELDS))
                    if kv.get("reload") in ("ok", "failed", "error"):
                        cur[0]["reload"] = kv["reload"]
                peer = None
            elif line.startswith(("rx_packets=", "invalid_sessions=", "control_queue_drops=")):
                cur[0].update(typed(pairs(line), MON_FIELDS))
                peer = None
            elif line.startswith("remote=") and peer is not None:
                kv = pairs(line)
                peer.update(endpoint(kv.get("remote")))
                peer.update(typed(kv, PEER_FIELDS))
                peer = None
            else:
                m = HEADER.fullmatch(line)
                peer = None
                if m:
                    try:
                        addr = str(ipaddress.IPv4Address(m.group(3)))
                    except ValueError:
                        continue
                    name, community = m.group(1), m.group(2)
                    peer = {"epoch": cur[0]["epoch"], "timestamp_utc": cur[0]["timestamp_utc"],
                            "peer_id": fingerprint(community + "\0" + name),
                            "community_id": fingerprint(community),
                            "virtual_ip": addr, "state": m.group(4).lower(),
                            "transport": (m.group(5) or "").lower()}
                    cur[1].append(peer)
        if cur is not None and "version" in cur[0]:
            yield cur

def run(args, timeout=20):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, timeout=timeout, env=dict(os.environ, LC_ALL="C"))
        return p.returncode, p.stdout
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""

def collect_services(start, end, folder, errors):
    rc, listing = run(["systemctl", "list-units", "--all", "--type=service", "--plain", "--no-legend", "--no-pager"])
    units = sorted(set(x.split()[0] for x in listing.splitlines() if x.split() and UNIT.fullmatch(x.split()[0])))
    if not units:
        errors.append("systemd_discovery_empty_or_failed")
        units = ["n2n-central-supernode.service", "n2n-central-edge.service"]
    states = []
    with open(os.path.join(folder, "journal-events.csv"), "w", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(["unit", "timestamp_utc", "event_keyword"])
        for unit in units:
            state = {"unit": unit}
            # Some systemd versions exit 1 when asked for unsupported properties.
            rc, data = run(["systemctl", "show", unit] + [x for p in PROPS for x in ("-p", p)])
            state["collection_exit_code"] = rc
            for line in data.splitlines():
                k, sep, v = line.partition("=")
                if not sep or k not in PROPS:
                    continue
                if k in ("ActiveState", "SubState", "Result"):
                    if v in STATES:
                        state[k] = v
                elif NUM.fullmatch(v) and int(v) != 18446744073709551615:
                    state[k] = int(v)
            pid = state.get("MainPID", 0)
            if pid:
                ps_rc, ps = run(["ps", "-p", str(pid), "-o", "etimes=,pcpu=,rss=,nlwp="])
                fields = ps.strip().split()
                if ps_rc == 0 and len(fields) == 4 and all(re.fullmatch(r"\d+(?:\.\d+)?", v) for v in fields):
                    state["process_elapsed_seconds"], state["process_cpu_percent"], state["process_rss_kib"], state["process_threads"] = fields
            # Use local absolute time for compatibility with old journalctl.
            start_text = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(start))
            end_text = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(end))
            jrc, raw = run(["journalctl", "-u", unit, "--since", start_text, "--until", end_text,
                            "--no-pager", "-o", "json"], timeout=120)
            total = 0
            categories = collections.Counter()
            for line in raw.splitlines():
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(obj, dict):
                    continue
                ts = str(obj.get("__REALTIME_TIMESTAMP", ""))
                if not NUM.fullmatch(ts):
                    continue
                epoch = int(ts) / 1000000.0
                if not start <= epoch <= end + 0.999999:
                    continue
                total += 1
                msg = obj.get("MESSAGE", "")
                if not isinstance(msg, str):
                    continue
                # Export only fixed keyword categories, never the message or matched raw text.
                rules = {
                    "disconnect": r"\bdisconnect(?:ed|ion)?\b",
                    "reconnect": r"\breconnect(?:ed|ing)?\b",
                    "retry": r"\bretry\b", "timeout": r"\b(?:timeout|timed out)\b",
                    "register": r"\bregister(?:ed|ing|ation)?\b",
                    "heartbeat": r"\bheartbeat\b", "switch": r"\bswitch(?:ed|ing)?\b",
                    "duplicate": r"\bduplicate\b", "stale": r"\bstale\b",
                    "reject": r"\breject(?:ed|ion)?\b", "invalid": r"\binvalid\b",
                    "error": r"\berror\b", "failure": r"\bfail(?:ed|ure)?\b",
                    "warning": r"\bwarning\b", "start": r"\bstart(?:ed|ing)?\b",
                    "stop": r"\bstop(?:ped|ping)?\b"}
                for label, pattern in rules.items():
                    if re.search(pattern, msg, re.I):
                        writer.writerow([unit, iso(epoch), label])
                        categories[label] += 1
            state["journal_exit_code"] = jrc
            state["journal_entries"] = total
            state["journal_keyword_counts"] = dict(categories)
            if jrc != 0:
                errors.append("journal_query_failed:" + unit)
            elif total == 0:
                errors.append("journal_no_entries:" + unit)
            states.append(state)
    return states

def interfaces():
    rows = {}
    fields = "rx_bytes rx_packets rx_errors rx_dropped tx_bytes tx_packets tx_errors tx_dropped".split()
    for path in sorted(glob.glob("/sys/class/net/n2nc*")):
        name = os.path.basename(path)
        if not re.fullmatch(r"n2nc[0-9]+", name):
            continue
        row = {}
        for field in fields:
            try:
                with open(os.path.join(path, "statistics", field)) as f:
                    text = f.read().strip()
                    if NUM.fullmatch(text):
                        row[field] = int(text)
            except OSError:
                pass
        rows[name] = row
    return rows

def live_diagnostics(errors, socket_path):
    """One live snapshot, not history. Typed fields only; no addresses or credentials."""
    result = {"at_utc": iso(time.time()), "nodes": [], "paths": [], "health": {}}
    for key, command in (("nodes", ["list", "--json"]), ("paths", ["paths", "--json"]),
                         ("health", ["health", "--json"])):
        rc, raw = run(["n2n-central-ctl", "--socket", socket_path] + command)
        if rc:
            errors.append("live_" + key + "_unavailable")
            continue
        try:
            value = json.loads(raw)
            if key == "health":
                if not isinstance(value, dict):
                    raise ValueError("not object")
                for name in ("online", "enabled", "required_now", "exempt", "exempt_offline",
                             "planned_offline", "unexpected_offline", "queue_drops_since_start"):
                    if type(value.get(name)) is int and value[name] >= 0:
                        result[key][name] = value[name]
                if value.get("health") in ("UNKNOWN", "HEALTHY", "DEGRADED", "CRITICAL"):
                    result[key]["health"] = value["health"]
                continue
            if not isinstance(value, list):
                raise ValueError("not list")
            for row in value:
                if not isinstance(row, dict):
                    continue
                item = {}
                for name in ("edge", "edge_a", "edge_b", "community"):
                    if isinstance(row.get(name), str) and len(row[name]) <= 63:
                        item[name + "_id"] = fingerprint(row[name])
                for name, allowed in (("state", ("online", "offline", "planned", "disabled")),
                                      ("transport", ("udp", "tcp", "-")),
                                      ("path", ("DIRECT_READY", "RELAY_FALLBACK")),
                                      ("health_policy", ("required", "optional", "scheduled", "maintenance"))):
                    if row.get(name) in allowed:
                        item[name] = row[name]
                if isinstance(row.get("version"), str) and VER.fullmatch(row["version"]):
                    item["version"] = row["version"]
                for name in ("pair_id", "lease_seconds", "connected_seconds", "reconnects_since_start", "transport_switches_since_start"):
                    if type(row.get(name)) is int and row[name] >= 0:
                        item[name] = row[name]
                for name in ("a_metrics", "b_metrics"):
                    if isinstance(row.get(name), dict):
                        item[name] = {k: v for k, v in row[name].items()
                                      if k in ("direct_tx", "direct_rx", "probe_tx", "probe_rx") and type(v) is int and v >= 0}
                result[key].append(item)
        except (ValueError, TypeError):
            errors.append("live_" + key + "_invalid")
    return result

def write_json(path, obj):
    with open(path, "w") as out:
        json.dump(obj, out, indent=2, sort_keys=True)
        out.write("\n")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--since", help="inclusive local time or explicit offset")
    parser.add_argument("--until", help="inclusive local time or explicit offset (default now)")
    parser.add_argument("--days", type=int, default=7, help="lookback if --since omitted (default 7)")
    parser.add_argument("--monitor", default="/var/log/n2n-central-monitor.log")
    parser.add_argument("--output-dir", default="/tmp")
    parser.add_argument("--socket", default="/run/n2n-central/control.sock")
    parser.add_argument("--monitor-only", action="store_true", help="skip live systemd and interface queries")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args()
    os.umask(0o077)
    if args.days < 1:
        parser.error("--days must be positive")
    try:
        end = local_time(args.until) if args.until else int(time.time())
        start = local_time(args.since) if args.since else end - args.days * 86400
    except ValueError as exc:
        parser.error(str(exc))
    if start > end:
        parser.error("--since is later than --until")
    folder = tempfile.mkdtemp(prefix="n2n-central-stage-", dir=args.output_dir)
    errors = []
    paths = monitor_paths(args.monitor)
    if not paths:
        errors.append("monitor_log_not_found")
    seen = set()
    snapshots, peers = 0, 0
    first, last = None, None
    online = collections.Counter()
    with open(os.path.join(folder, "monitor-status.csv"), "w", newline="") as st, open(os.path.join(folder, "monitor-peers.csv"), "w", newline="") as pe:
        sw = csv.DictWriter(st, ["timestamp_utc", "epoch", "version", "reload"] + MON_FIELDS)
        pw = csv.DictWriter(pe, ["timestamp_utc", "epoch", "peer_id", "community_id", "known_alias",
                                "virtual_ip", "state", "transport", "endpoint_id", "endpoint_scope"] + PEER_FIELDS)
        sw.writeheader()
        pw.writeheader()
        for idx, path in enumerate(paths, 1):
            try:
                for s, rows in monitor_records(path, start, end):
                    epoch = s["epoch"]
                    if epoch in seen:
                        continue
                    seen.add(epoch)
                    sw.writerow(s)
                    for row in rows:
                        pw.writerow(row)
                        peers += 1
                    snapshots += 1
                    if first is None or epoch < first["epoch"]:
                        first = s
                    if last is None or epoch > last["epoch"]:
                        last = s
                    if "online" in s:
                        online[str(s["online"])] += 1
            except (OSError, EOFError, ValueError):
                errors.append("monitor_rotation_read_failed_index_" + str(idx))
    if snapshots == 0:
        errors.append("no_monitor_snapshots_in_window")
    summary = {"collector_version": VERSION, "requested_start_utc": iso(start), "requested_end_utc": iso(end),
               "monitor_files_found": len(paths), "monitor_snapshots": snapshots, "peer_rows": peers,
               "sample_counts_by_online_nodes": dict(online), "first_sample": first, "last_sample": last,
               "notes": ["Sample counts are not time-weighted availability.",
                         "Missing fields are unknown, not zero. Counter deltas require continuity and no reset.",
                         "All peer and endpoint IDs are stable unkeyed hashes; virtual IPs remain visible.",
                         "Journal keywords are candidate events, not confirmed failures. No raw journal is included.",
                         "No planned-offline exclusion applied to raw metrics; use a private peer mapping and operational schedule during review."]}
    if not args.monitor_only:
        summary["services"] = collect_services(start, end, folder, errors)
        summary["interfaces_at_capture"] = interfaces()
        write_json(os.path.join(folder, "live-diagnostics.json"), live_diagnostics(errors, args.socket))
    else:
        summary["notes"].append("Live systemd and interface queries skipped.")
    summary["warnings"] = errors
    summary["capture_complete_utc"] = iso(time.time())
    write_json(os.path.join(folder, "summary.json"), summary)
    archive = folder + ".tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for name in sorted(os.listdir(folder)):
            tar.add(os.path.join(folder, name), arcname=os.path.join(os.path.basename(folder), name))
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar.getmembers():
            if member.isfile():
                with tar.extractfile(member) as f:
                    while f.read(65536):
                        pass
    digest = hashlib.sha256()
    with open(archive, "rb") as f:
        for block in iter(lambda:f.read(1024*1024), b""):
            digest.update(block)
    print("Snapshots: {} | peer rows: {}".format(snapshots, peers))
    print("Warnings: {}".format(len(errors)))
    print("Review directory: {}".format(folder))
    print("Archive: {}".format(archive))
    print("SHA256: {}".format(digest.hexdigest()))
    print("Review before upload; virtual IPs and service instance names are retained.")
    return 0 if snapshots else 2

if __name__ == "__main__":
    raise SystemExit(main())
