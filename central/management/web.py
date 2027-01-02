#!/usr/bin/env python3
"""Optional Central management (loopback by default), with explicit admin/viewer roles."""
import argparse
import base64
import binascii
import hmac
import ipaddress
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import time
import tempfile
import tarfile
from urllib.parse import urlsplit, parse_qs

from control import Controller, READ, Rejected, Uncertain, private_read
from verify_upgrade import unique
from upgrades import UpgradeQueue
from native_repo import NativeRepository, MAX_PACKAGE
from native_import import import_bundle, MAX_BUNDLE

MAX_BODY = 32768

def token_read(path):
    token = private_read(path, 130).strip()
    if not 32 <= len(token) <= 128 or any(c < 33 or c > 126 for c in token):
        raise ValueError("use a random printable token of at least 32 characters")
    return token

def handler(controller, admin, viewer, origin, queue=None, native_repo=None):
    page = Path(__file__).with_name("dashboard.html").read_bytes()
    icon = Path(__file__).with_name("icon.svg").read_bytes()
    csrf = secrets.token_urlsafe(32)
    origin_parts = urlsplit(origin)
    host = origin_parts.netloc
    if (origin_parts.scheme not in ("http", "https") or not host or origin_parts.path or
            origin_parts.query or origin_parts.fragment or origin_parts.username):
        raise ValueError("origin must be an exact HTTP(S) origin")
    # Deliberately no X-Forwarded-* trust. Reverse proxy must preserve Host.
    class Handler(BaseHTTPRequestHandler):
        server_version = "CentralManagement"
        sys_version = ""
        def log_message(self, *_):
            pass
        def response(self, status, body, mime="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            if status == 401:
                self.send_header("WWW-Authenticate", 'Basic realm="n2n-central"')
            self.end_headers()
            self.wfile.write(body)
        def send_json(self, status, data):
            self.response(status, json.dumps(data, ensure_ascii=True).encode())
        def role(self):
            if self.headers.get("Host") != host:
                self.send_json(403, {"error": "unexpected Host"})
                return None
            try:
                header = self.headers.get("Authorization", "")
                supplied = base64.b64decode(header[6:], validate=True) if header.startswith("Basic ") and len(header) < 256 else b""
            except (ValueError, binascii.Error):
                supplied = b""
            if hmac.compare_digest(b"admin:" + admin, supplied):
                return "admin"
            if viewer and hmac.compare_digest(b"viewer:" + viewer, supplied):
                return "viewer"
            if queue and supplied.startswith(b"agent-"):
                for identity, data in queue.agents.items():
                    expected = ("agent-"+identity+":"+data["token"]).encode("ascii")
                    if hmac.compare_digest(expected, supplied):
                        return "agent:"+identity
            # Bound authentication attempts, without trusting spoofable forwarded IP.
            time.sleep(.15)
            self.send_json(401, {"error": "authentication required"})
            return None
        def failure(self, exc):
            if isinstance(exc, Uncertain):
                self.send_json(409, {"error": str(exc), "uncertain": True})
            elif isinstance(exc, Rejected):
                self.send_json(409, {"error": str(exc)})
            else:
                self.send_json(503, {"error": "management operation unavailable"})
        def do_GET(self):
            path = urlsplit(self.path).path
            # Public, fixed branding asset only; avoid a second Basic-auth
            # challenge when browsers fetch their tab icon without credentials.
            if path in ("/icon.svg", "/favicon.ico"):
                if self.headers.get("Host") != host:
                    self.send_json(403, {"error": "unexpected Host"})
                else:
                    self.response(200, icon, "image/svg+xml")
                return
            role = self.role()
            if not role:
                return
            if role.startswith("agent:"):
                self.send_json(403, {"error":"agent access limited to task endpoints"})
                return
            path = urlsplit(self.path).path
            if path == "/":
                self.response(200, page, "text/html; charset=utf-8")
            elif path == "/api/session":
                self.send_json(200, {"role": role, "write_enabled": role == "admin" and bool(controller.state),
                                     "config_enabled": role == "admin" and bool(controller.edges),
                                     "enrollment_enabled": role == "admin" and bool(controller.edges and controller.identity and controller.state),
                                     **({"enrollment_server": controller.enrollment_server or ""} if role == "admin" else {}),
                                     "upgrades_enabled": role == "admin" and queue is not None,
                                     "native_repository": role == "admin" and native_repo is not None,
                                     **({"csrf": csrf} if role == "admin" else {})})
            elif path in ("/api/route-get","/api/acl-test"):
                try:
                    self.send_json(200, controller.diagnostic(path[5:],parse_qs(urlsplit(self.path).query,strict_parsing=True)))
                except (OSError, ValueError) as exc:
                    self.failure(exc)
            elif path.startswith("/api/"):
                key = path[5:]
                if key in ("configuration", "audit", "upgrades", "upgrade-hosts", "native-upgrades", "native-releases") and role != "admin":
                    self.send_json(403, {"error": "admin required"})
                    return
                if key == "native-releases":
                    try:
                        self.send_json(200, native_repo.inventory() if native_repo else [])
                    except (OSError, ValueError, subprocess.SubprocessError) as exc:
                        self.failure(exc)
                    return
                if key in ("upgrades", "upgrade-hosts") and queue:
                    try:
                        self.send_json(200, queue.records() if key == "upgrades" else queue.inventory())
                    except (OSError, ValueError) as exc:
                        self.failure(exc)
                    return
                if key not in READ and key not in ("configuration", "audit", "events", "stability"):
                    self.send_json(404, {"error": "not found"})
                    return
                try:
                    self.send_json(200, controller.read(key))
                except (OSError, ValueError, KeyError, UnicodeError, subprocess.SubprocessError) as exc:
                    self.failure(exc)
            else:
                self.send_json(404, {"error": "not found"})
        def do_POST(self):
            role = self.role()
            if not role:
                return
            agent = role.startswith("agent:")
            if agent:
                if (not queue or self.path not in ("/api/agent/claim", "/api/agent/report", "/api/agent/verify", "/api/agent/heartbeat") or
                        self.headers.get("Origin") is not None or self.headers.get("X-Central-Agent") != "1"):
                    self.send_json(403, {"error": "agent request denied"})
                    return
            else:
                if role != "admin" or not controller.state:
                    self.send_json(403, {"error": "write access denied"})
                    return
                if (self.headers.get("Origin") != origin or
                        not hmac.compare_digest(self.headers.get("X-Central-CSRF", ""), csrf)):
                    self.send_json(403, {"error": "origin or CSRF check failed"})
                    return
                if self.path == "/api/native-bundle":
                    if not native_repo or self.headers.get_content_type() != "application/octet-stream" or self.headers.get("Transfer-Encoding"):
                        self.send_json(415, {"error":"native repository or binary upload unavailable"})
                        return
                    try:
                        length = int(self.headers.get("Content-Length", "0"))
                        if not 0 < length <= MAX_BUNDLE:
                            raise Rejected("invalid bundle size")
                        with tempfile.TemporaryDirectory(dir=str(controller.state)) as tmp:
                            archive = Path(tmp)/"bundle.tar.gz"
                            with archive.open("xb") as out:
                                remaining = length
                                while remaining:
                                    data = self.rfile.read(min(65536, remaining))
                                    if not data:
                                        raise Rejected("truncated bundle")
                                    out.write(data)
                                    remaining -= len(data)
                            with controller.lock():
                                result = import_bundle(native_repo, archive)
                                controller.audit("native-bundle-import", "repository", "confirmed", "{} releases".format(len(result)))
                        self.send_json(200, {"imported":result})
                    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as exc:
                        self.failure(exc)
                    self.close_connection = True
                    return
                if self.path == "/api/native-release":
                    if not native_repo or self.headers.get_content_type() != "application/octet-stream" or self.headers.get("Transfer-Encoding"):
                        self.send_json(415, {"error":"native repository or binary upload unavailable"})
                        return
                    try:
                        length = int(self.headers.get("Content-Length", "0"))
                        if not 0 < length <= MAX_PACKAGE:
                            raise Rejected("invalid package size")
                        with controller.lock():
                            result = native_repo.import_stream(self.rfile, length, self.headers.get("X-Central-Manifest", ""), self.headers.get("X-Central-Signature", ""))
                            controller.audit("native-release-import", result["version"], "confirmed", result["platform"])
                        self.send_json(200, result)
                    except (OSError, ValueError, subprocess.SubprocessError) as exc:
                        self.failure(exc)
                    self.close_connection = True
                    return
                if self.path != "/api/operation":
                    self.send_json(404, {"error": "not found"})
                    return
            if self.headers.get_content_type() != "application/json" or self.headers.get("Transfer-Encoding"):
                self.send_json(415, {"error": "JSON request required"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= MAX_BODY:
                    raise ValueError()
                body = json.loads(self.rfile.read(length), object_pairs_hook=unique)
            except (ValueError, UnicodeError, OSError):
                self.send_json(400, {"error": "invalid request"})
                return
            try:
                if not isinstance(body, dict):
                    raise Rejected("object required")
                if agent:
                    identity = role[6:]
                    operation = {"/api/agent/claim": lambda: queue.claim(identity),
                                 "/api/agent/verify": lambda: queue.verify_running(identity, body),
                                 "/api/agent/report": lambda: queue.report(identity, body),
                                 "/api/agent/heartbeat": lambda: queue.heartbeat(identity, body)}[self.path]
                    result = operation()
                elif body.get("action") == "native-schedule":
                    if queue or not native_repo:
                        raise Rejected("native repository required; disable legacy queue")
                    native_repo.check_schedule(controller.read("nodes"), body.get("host"), body.get("installation"), body.get("version"))
                    result = controller.mutate(body)
                elif queue and body.get("action") in ("upgrade-schedule", "upgrade-batch", "upgrade-cancel", "upgrade-review", "upgrade-interrupt"):
                    operation = {"upgrade-schedule": queue.schedule, "upgrade-batch": queue.schedule_batch, "upgrade-cancel": queue.cancel,
                                 "upgrade-review": queue.review, "upgrade-interrupt": queue.interrupt}[body["action"]]
                    result = operation(body)
                else:
                    result = controller.mutate(body)
                self.send_json(200, result)
            except (OSError, ValueError, TypeError, UnicodeError, subprocess.SubprocessError) as exc:
                self.failure(exc)
    return Handler

def bind_address(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise argparse.ArgumentTypeError("use a literal IPv4 interface address")
    if address.is_unspecified or address.is_multicast or int(address) == 0xffffffff:
        raise argparse.ArgumentTypeError("use a specific unicast interface address, not a wildcard")
    return str(address)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--socket", default="/run/n2n-central/control.sock")
    p.add_argument("--bind", type=bind_address, default="127.0.0.1", help="IPv4 listen address (default loopback)")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--token-file", required=True, help="admin password file")
    p.add_argument("--viewer-token-file")
    p.add_argument("--origin", help="exact browser origin; required for non-loopback bind")
    p.add_argument("--server-config", help="enable managed authorization changes")
    p.add_argument("--state-dir", help="enable audited mutations; private directory")
    p.add_argument("--enrollment-server", help="public hostname:port for generated Edge configuration")
    p.add_argument("--upgrade-agents", help="private host agent inventory JSON")
    p.add_argument("--binary-dir", default="/usr/local/sbin")
    p.add_argument("--native-repository", help="owned local immutable signed package repository (same as Supernode)")
    p.add_argument("--native-release-key", help="trusted release public key for repository validation")
    a = p.parse_args()
    if not ipaddress.IPv4Address(a.bind).is_loopback and not a.origin:
        p.error("non-loopback bind requires explicit --origin; restrict access to a trusted network or TLS proxy")
    if not ipaddress.IPv4Address(a.bind).is_loopback:
        print("WARNING: Web listener uses plaintext HTTP; restrict interface/port to trusted clients or a TLS proxy.", file=sys.stderr)
    if os.geteuid() == 0:
        p.error("run as the dedicated Supernode service user, not root")
    admin = token_read(a.token_file)
    viewer = token_read(a.viewer_token_file) if a.viewer_token_file else None
    if viewer and hmac.compare_digest(admin, viewer):
        p.error("admin and viewer tokens must differ")
    controller = Controller(a.socket, a.server_config, a.state_dir, a.binary_dir, a.enrollment_server)
    if a.upgrade_agents and (not controller.state or not a.origin or not a.origin.startswith("https://")):
        p.error("agent API requires private state directory and configured HTTPS origin")
    queue = UpgradeQueue(controller, a.upgrade_agents) if a.upgrade_agents else None
    # Packages initialize these defaults. A custom repository is permitted,
    # but must be explicitly configured on the Supernode too.
    if a.state_dir and not a.native_repository and not a.native_release_key:
        default_repo="/var/lib/n2n-central/native-releases"
        default_key="/etc/n2n-central/native-release.pem"
        if Path(default_repo).is_dir() and Path(default_key).is_file():
            a.native_repository=default_repo
            a.native_release_key=default_key
    if bool(a.native_repository) != bool(a.native_release_key) or (a.native_repository and not controller.state):
        p.error("native repository requires repository directory, trusted public key and private state")
    native_repo = NativeRepository(a.native_repository, a.native_release_key) if a.native_repository else None
    origin = a.origin or "http://{}:{}".format(a.bind, a.port)
    class LocalServer(HTTPServer):
        def get_request(self):
            connection, address = super().get_request()
            connection.settimeout(5)
            return connection, address
    with LocalServer((a.bind, a.port), handler(controller, admin, viewer, origin, queue, native_repo)) as server:
        server.serve_forever()

if __name__ == "__main__":
    main()

