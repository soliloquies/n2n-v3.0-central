"""Local management transactions. Only typed commands, no shell or HTTP writes to arbitrary paths."""
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile
import time

MAX_CONFIG = 8 * 1024 * 1024
MAX_RESPONSE = 200000
NAME = re.compile(r"[A-Za-z0-9_.-]{1,63}\Z")
SECTION = re.compile(r"\[(community:|edge[: ]|policy[: ])([A-Za-z0-9_.-]{1,63})\]\Z")
FIELDS = {
    "community": {"subnet", "allow-p2p"},
    "edge": {"community", "ip", "enabled", "mac", "allowed-subnets", "planned-offline",
             "planned-timezone", "allow-p2p", "health-optional", "maintenance-until"},
    "policy": {"community", "src", "dst", "action", "priority", "src-edge", "dst-edge"},
}
BOOL = {"allow-p2p", "enabled", "health-optional"}
READ = {"status": "status", "health": "health-json", "nodes": "list-json",
        "paths": "paths-json", "candidates": "p2p-candidates", "routes": "routes json",
        "acl": "acl", "statistics": "statistics", "revision": "config-revision",
        "reload-preview": "reload-diff", "communities": "communities-json", "p2p": "p2p-wide", "native-upgrades": "native-upgrades-json"}
JSON_KEYS = {"health", "nodes", "routes", "paths", "communities", "native-upgrades"}

class Rejected(ValueError):
    pass

class Uncertain(ValueError):
    pass

def name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise Rejected("invalid identifier")
    return value

def private_read(path, limit=MAX_CONFIG):
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or
                st.st_mode & 0o077 or st.st_nlink != 1 or st.st_size > limit):
            raise Rejected("private owned file required")
        data = stream.read(limit + 1)
        end = os.fstat(stream.fileno())
        if (len(data) != st.st_size or len(data) > limit or
                (st.st_size, st.st_mtime_ns, st.st_ctime_ns) !=
                (end.st_size, end.st_mtime_ns, end.st_ctime_ns)):
            raise Rejected("file changed while reading")
        return data

def private_dir(path):
    path = Path(path)
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise Rejected("private owned directory required")
    return path

def digest(data):
    return hashlib.sha256(data).hexdigest()

def stage(directory, data):
    fd, filename = tempfile.mkstemp(prefix=".central-", dir=str(directory))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        return Path(filename)
    except BaseException:
        os.unlink(filename)
        raise

def syncdir(path):
    fd = os.open(str(path), os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def atomic_write(path, data):
    temp = stage(path.parent, data)
    try:
        os.replace(str(temp), str(path))
        syncdir(path.parent)
    finally:
        if temp.exists():
            temp.unlink()

def socket_command(path, command):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(8)
        client.connect(path)
        client.sendall(command.encode("ascii"))
        data, _, flags, _ = client.recvmsg(MAX_RESPONSE)
        if flags & socket.MSG_TRUNC or not data:
            raise Uncertain("management response unavailable")
    result = data.decode("utf-8").strip()
    if result.startswith("ERROR"):
        raise Rejected(result[:200])
    return result

def parse(data):
    # Keep untouched sections and comments byte-for-byte (apart from edit lines).
    prefix, sections = [], []
    current = prefix
    for line in data.decode("utf-8").splitlines(True):
        stripped = line.strip()
        if stripped.startswith("["):
            m = SECTION.fullmatch(stripped)
            if not m:
                raise Rejected("unsupported configuration section")
            kind, ident = m.group(1).rstrip(": "), m.group(2)
            if any(x[:2] == (kind, ident) for x in sections):
                raise Rejected("duplicate section")
            current = [line]
            sections.append((kind, ident, current))
        else:
            current.append(line)
    return prefix, sections

def values(lines):
    result = {}
    for line in lines[1:]:
        line = line.strip()
        if line and not line.startswith(("#", ";")):
            if "=" not in line:
                raise Rejected("invalid configuration field")
            k, v = [x.strip() for x in line.split("=", 1)]
            if k in result:
                raise Rejected("duplicate field")
            result[k] = v
    return result

def normalize_fields(kind, fields):
    if not isinstance(fields, dict) or not set(fields) <= FIELDS[kind]:
        raise Rejected("unsupported configuration field")
    out = {}
    for k, v in fields.items():
        if v is None or v == "":
            out[k] = None
            continue
        if k in BOOL:
            if type(v) is not bool:
                raise Rejected("boolean required")
            out[k] = "true" if v else "false"
            continue
        if not isinstance(v, str) or len(v) > 512 or any(ord(c) < 32 or ord(c) > 126 for c in v):
            raise Rejected("invalid field value")
        out[k] = v
    return out

def edit(data, kind, ident, verb, fields, grant=None):
    prefix, sections = parse(data)
    if not isinstance(kind, str) or kind not in FIELDS:
        raise Rejected("invalid resource type")
    name(ident)
    fields = normalize_fields(kind, fields)
    section = next((s for s in sections if s[:2] == (kind, ident)), None)
    if verb == "delete":
        if not section or fields or grant:
            raise Rejected("unknown resource or invalid delete")
        sections.remove(section)
    else:
        if verb == "create":
            if section:
                raise Rejected("resource already exists")
            if kind == "edge" and not grant:
                raise Rejected("new Edge requires generated grant")
            # The first line must be header for values() parsing.
            lines = ["[{}:{}]\n".format(kind, ident)]
            section = (kind, ident, lines)
            sections.append(section)
        elif verb not in ("update", "rotate") or not section:
            raise Rejected("unknown resource or action")
        if verb == "rotate" and (kind != "edge" or not grant or fields):
            raise Rejected("invalid rotation")
        if grant:
            if kind != "edge" or not grant.startswith("nca1") or len(grant) > 4096 or any(ord(c)>127 for c in grant) or any(c.isspace() for c in grant):
                raise Rejected("invalid public grant")
            fields["key"] = grant
        elif kind == "edge" and verb == "create":
            raise Rejected("missing grant")
        lines = section[2]
        existing = values(lines)
        for k, v in fields.items():
            if k in existing:
                for index, line in enumerate(lines[1:], 1):
                    if line.strip().startswith(("#", ";")) or "=" not in line:
                        continue
                    if line.split("=", 1)[0].strip() == k:
                        if v is None:
                            lines.pop(index)
                        else:
                            lines[index] = "{}={}\n".format(k, v)
                        break
            elif v is not None:
                if lines and not lines[-1].endswith("\n"):
                    lines[-1] += "\n"
                lines.append("{}={}\n".format(k, v))
    chunks = ["".join(prefix)]
    for _, _, lines in sections:
        if chunks[-1] and not chunks[-1].endswith("\n"):
            chunks.append("\n")
        chunks.append("".join(lines))
    result = "".join(chunks).encode("utf-8")
    if not result or len(result) > MAX_CONFIG:
        raise Rejected("configuration size out of range")
    return result

class Controller:
    def __init__(self, socket_path, server_config=None, state_dir=None,
                 binary_dir="/usr/local/sbin", enrollment_server=None):
        self.socket = socket_path
        self.server_config = Path(server_config) if server_config else None
        self.state = private_dir(state_dir) if state_dir else None
        self.binary_dir = Path(binary_dir)
        self.enrollment_server = enrollment_server
        self.edges = self.identity = None
        if self.server_config:
            settings = {}
            self.server_config_bytes=private_read(self.server_config, 32768)
            for raw in self.server_config_bytes.decode().splitlines():
                if raw.strip() and not raw.strip().startswith(("#", ";")):
                    k, v = raw.split("=", 1)
                    if k.strip() in settings:
                        raise Rejected("duplicate server setting")
                    settings[k.strip()] = v.strip()
            self.edges = Path(settings["edge-config"])
            self.identity = Path(settings["server-key-file"])
            if not self.edges.is_absolute() or not self.identity.is_absolute():
                raise Rejected("absolute managed paths required")
            private_dir(self.edges.parent)
            private_read(self.edges)
            if not self.state:
                raise Rejected("private state directory required for writes")
        self.audit_path = self.state / "audit.jsonl" if self.state else None

    def call(self, command):
        return socket_command(self.socket, command)

    def read(self, key):
        if key == "configuration":
            if not self.edges:
                raise Rejected("configuration editing disabled")
            data = private_read(self.edges)
            _, sections = parse(data)
            result = []
            for kind, ident, lines in sections:
                fields = values(lines)
                grant = fields.pop("key", None)
                resource = {"kind": kind, "id": ident, "fields": fields}
                if kind == "edge":
                    # Public authorization grant fingerprint, never raw grant or enrollment token.
                    resource["key_fingerprint"] = digest(grant.encode()) if grant else None
                result.append(resource)
            return {"revision": digest(data), "active_revision": self.call("config-revision"),
                    "resources": result}
        if key == "audit":
            if not self.audit_path or not self.audit_path.exists():
                return []
            return [json.loads(x) for x in private_read(self.audit_path, 4 * 1024 * 1024).splitlines()[-200:]]
        if key in ("events", "stability"):
            # Fixed local read-only commands; no shell, arbitrary flags or file paths.
            args = ["events", "--period", "24h", "--last", "200"] if key == "events" else ["stability", "--period", "24h", "--json"]
            result = subprocess.run([str(self.binary_dir / "n2n-central-ctl")] + args,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, check=True)
            text = result.stdout.decode("utf-8")
            if len(text) > MAX_RESPONSE:
                raise Rejected("history output too large")
            if key == "stability":
                return json.loads(text)
            rows = []
            for line in text.splitlines()[1:]:
                fields = line.split()
                if len(fields) == 8 and fields[0].isdigit():
                    rows.append(dict(zip(("time", "event", "edge", "community", "transport", "generation", "planned", "reason"), fields)))
            return rows
        result = self.call(READ[key])
        return json.loads(result) if key in JSON_KEYS else result

    def diagnostic(self, key, params):
        def arg(k):
            v=params.get(k)
            if not isinstance(v,list) or len(v)!=1:
                raise Rejected("single diagnostic argument required")
            return v[0]
        if key == "route-get" and set(params)=={"community","ip"}:
            return self.call("route-get "+name(arg("community"))+" "+str(ipaddress.IPv4Address(arg("ip"))))
        if key == "acl-test" and set(params)=={"edge","src","dst"}:
            result=self.call("acl-test "+name(arg("edge"))+" "+str(ipaddress.IPv4Address(arg("src")))+" "+str(ipaddress.IPv4Address(arg("dst"))))
            return json.loads(result)
        raise Rejected("unknown diagnostic or invalid arguments")

    @contextlib.contextmanager
    def lock(self):
        if not self.state:
            raise Rejected("write operations disabled")
        fd = os.open(str(self.state / "write.lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "rb+") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_nlink != 1:
                raise Rejected("unsafe lock")
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            yield

    def audit(self, action, target, phase, detail="", actor="admin"):
        if not self.audit_path:
            raise Rejected("audit unavailable")
        line = json.dumps({"time": int(time.time()), "actor": actor, "action": action,
                           "target": target, "phase": phase, "detail": detail[:160]}) + "\n"
        fd = os.open(str(self.audit_path), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "ab") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_nlink != 1:
                raise Rejected("unsafe audit file")
            if st.st_size + len(line) > 4 * 1024 * 1024:
                raise Rejected("audit limit reached; archive locally")
            stream.write(line.encode())
            stream.flush()
            os.fsync(stream.fileno())

    def validate(self, path):
        result = subprocess.run([str(self.binary_dir / "n2n-central-supernode"), "--config",
                                 str(self.server_config), "--check-edges", str(path)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        if result.returncode:
            # Core validator emits static parser reasons, but never return subprocess output.
            raise Rejected("core validator rejected candidate; check required fields, subnet, ACL and grants")

    @staticmethod
    def enrollment_endpoint(value):
        # Customer-facing transport endpoint, never a command or a URL.
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}:[0-9]{1,5}", value):
            raise Rejected("enter the customer-facing Supernode hostname or IPv4 and port")
        host, port = value.rsplit(":", 1)
        if not 1 <= int(port) <= 65535 or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part) for part in host.split(".")):
            raise Rejected("invalid customer-facing Supernode hostname or port")
        if host.lower().endswith(".invalid") or host == "0.0.0.0":
            raise Rejected("replace the example endpoint with a reachable Supernode address")
        return value

    def generation(self, ident, endpoint=None):
        endpoint = self.enrollment_endpoint(endpoint if endpoint is not None else self.enrollment_server)
        if not self.identity or not self.state:
            raise Rejected("enable managed configuration and private state before issuing credentials")
        try:
            # Verify access without exposing the server identity or relaxing permissions.
            private_read(self.identity, 4097)
        except (OSError, Rejected):
            raise Rejected("server identity must be privately readable by the Web service account")
        with tempfile.TemporaryDirectory(dir=str(self.state)) as tmp:
            grant, token = Path(tmp)/"grant", Path(tmp)/"token"
            try:
                subprocess.run([str(self.binary_dir/"n2n-central-keygen"), "--edge", str(self.identity),
                                str(grant), str(token)], check=True, timeout=30,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except (OSError, subprocess.SubprocessError):
                raise Rejected("key generator failed; verify n2n-central-keygen installation and identity access")
            g = private_read(grant, 4096).decode().strip()
            t = private_read(token, 4096).decode().strip()
            if not g.startswith("nca1") or not t.startswith("nce1"):
                raise Rejected("unexpected generated credential format")
            config = "server={}\nkey={}\ntransport=auto\ninterface=auto\n".format(endpoint, t)
            return g, t, config

    def mutate(self, body):
        if not isinstance(body, dict):
            raise Rejected("invalid operation")
        action = body.get("action")
        if action in ("native-schedule", "native-review"):
            if body.get("confirm") is not True:
                raise Rejected("explicit confirmation required")
            def ident(value):
                if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{32}", value):
                    raise Rejected("invalid native identity")
                return value
            if action == "native-schedule":
                host, installation = ident(body.get("host")), ident(body.get("installation"))
                version = body.get("version")
                if not isinstance(version, str) or not re.fullmatch(r"v3\.0-central\.3-dev\.(?:[7-9]|[1-9][0-9])", version):
                    raise Rejected("native-capable version required")
                target = host + "/" + installation
                cmd = "native-upgrade {} {} {}".format(host, installation, version)
            else:
                target = ident(body.get("id"))
                cmd = "native-review " + target
            with self.lock():
                self.audit(action, target, "requested")
                try:
                    result = self.call(cmd)
                except (OSError, Rejected, Uncertain):
                    self.audit(action, target, "not-confirmed")
                    raise
                self.audit(action, target, "confirmed", result)
                return {"result": result}
        if action in ("reconnect-edge", "reconnect-community", "reload"):
            if body.get("confirm") is not True:
                raise Rejected("explicit confirmation required")
            target = "" if action == "reload" else name(body.get("id"))
            with self.lock():
                self.audit(action, target, "requested")
                cmd = {"reload": "reload", "reconnect-edge": "disconnect "+target,
                       "reconnect-community": "reconnect-community "+target}[action]
                try:
                    result = self.call(cmd)
                except (OSError, Rejected, Uncertain):
                    self.audit(action, target, "not-confirmed")
                    raise
                self.audit(action, target, "confirmed")
                return {"result": result}
        if action not in ("preview", "apply") or not self.edges:
            raise Rejected("unsupported action")
        kind, ident, verb = body.get("kind"), name(body.get("id")), body.get("verb")
        if not isinstance(kind, str) or kind not in FIELDS or verb not in ("create", "update", "delete", "rotate"):
            raise Rejected("invalid operation")
        fields = body.get("fields", {})
        if action == "apply" and body.get("confirm") is not True:
            raise Rejected("explicit confirmation required")
        with self.lock():
            if private_read(self.server_config, 32768)!=self.server_config_bytes:
                raise Rejected("server settings changed; restart management service")
            old = private_read(self.edges)
            old_revision = digest(old)
            if body.get("revision") != old_revision or self.call("config-revision") != old_revision:
                raise Rejected("disk or running configuration changed; reload and review first")
            enrollment = kind == "edge" and verb in ("create", "rotate")
            # Preview of generated credentials cannot consume or persist a key.
            if not enrollment and "enrollment_server" in body:
                raise Rejected("endpoint is only allowed during credential issuance")
            grant, token, config = self.generation(ident, body.get("enrollment_server")) if enrollment else (None, None, None)
            # Only the successful apply response carries customer material.
            issued = {"edge_config": config, "edge_key": token, "edge_grant": grant} if enrollment else {}
            candidate = edit(old, kind, ident, verb, fields, grant)
            temp = stage(self.edges.parent, candidate)
            revision = digest(candidate)
            try:
                self.validate(temp)
                if action == "preview":
                    return {"result": "validated; no changes applied", "revision": old_revision,
                            "target": ident, "verb": verb, "kind": kind,
                            "enrollment": enrollment}
                self.audit(verb + "-" + kind, ident, "requested", old_revision)
                if private_read(self.server_config,32768)!=self.server_config_bytes or private_read(self.edges) != old or self.call("config-revision") != old_revision:
                    raise Rejected("configuration changed during validation")
                # Keep exactly one prior version in private local storage.
                atomic_write(self.state / "previous-edges.conf", old)
                os.replace(str(temp), str(self.edges))
                syncdir(self.edges.parent)
                try:
                    self.call("reload")
                except Rejected:
                    # A received explicit rejection is authoritative only if
                    # the previous revision is still active and candidate is unchanged.
                    if self.call("config-revision") == old_revision and private_read(self.edges) == candidate:
                        atomic_write(self.edges, old)
                        self.audit(verb+"-"+kind, ident, "rolled-back", old_revision)
                        raise Rejected("reload rejected; restored previous configuration")
                    self.audit(verb+"-"+kind, ident, "unconfirmed", revision)
                    raise Uncertain("reload rejection but revision changed; inspect disk and running state")
                except (OSError, Uncertain):
                    try:
                        active = self.call("config-revision")
                    except (OSError, Rejected, Uncertain):
                        active = None
                    if active == revision:
                        self.audit(verb+"-"+kind, ident, "applied", revision)
                        return {"result": "applied (verified active revision)", "revision": revision,
                                **issued}
                    self.audit(verb+"-"+kind, ident, "unconfirmed", revision)
                    raise Uncertain("reload not confirmed; candidate retained on disk, inspect active revision")
                if self.call("config-revision") != revision:
                    self.audit(verb+"-"+kind, ident, "unconfirmed", revision)
                    raise Uncertain("reload returned but active revision differs")
                self.audit(verb+"-"+kind, ident, "applied", revision)
                return {"result": "applied", "revision": revision,
                        **issued}
            finally:
                if temp.exists():
                    temp.unlink()

