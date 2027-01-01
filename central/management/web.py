#!/usr/bin/env python3
"""Optional local read-only management UI. Requires a private admin token."""
import argparse
import base64
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import socket
import stat
from urllib.parse import urlsplit

COMMANDS = {"status": "status", "health": "health-json", "nodes": "list-json",
            "paths": "paths", "candidates": "p2p", "routes": "routes json",
            "acl": "acl", "statistics": "statistics"}
JSON_KEYS = {"health", "nodes", "routes"}
MAX_RESPONSE = 200000

def query(path, key):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(3)
        client.connect(path)
        client.sendall(COMMANDS[key].encode("ascii"))
        data, _, flags, _ = client.recvmsg(MAX_RESPONSE)
        if flags & socket.MSG_TRUNC or not data or data.startswith(b"ERROR"):
            raise ValueError("management response unavailable")
    result = data.decode("utf-8")
    return json.loads(result) if key in JSON_KEYS else result

def token_read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as token_file:
        st = os.fstat(token_file.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise ValueError("private owned token file required")
        token = token_file.read(129).strip()
    if not 32 <= len(token) <= 128 or any(c < 33 or c > 126 for c in token):
        raise ValueError("use a random printable token of at least 32 characters")
    return token

def handler(control_path, token):
    page = Path(__file__).with_name("dashboard.html").read_bytes()
    expected = b"admin:" + token
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass  # no endpoint, query or authorization logs
        def response(self, status, body, mime="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
            if status == 401:
                self.send_header("WWW-Authenticate", 'Basic realm="n2n-central"')
            self.end_headers()
            self.wfile.write(body)
        def do_GET(self):
            # No wildcard routes, no user-controlled commands, no mutations.
            try:
                header = self.headers.get("Authorization", "")
                supplied = base64.b64decode(header[6:], validate=True) if header.startswith("Basic ") and len(header) < 256 else b""
            except ValueError:
                supplied = b""
            if not hmac.compare_digest(expected, supplied):
                self.response(401, b'{"error":"authentication required"}')
                return
            path = urlsplit(self.path).path
            if path == "/":
                self.response(200, page, "text/html; charset=utf-8")
            elif path.startswith("/api/") and path[5:] in COMMANDS:
                try:
                    data = query(control_path, path[5:])
                    self.response(200, json.dumps(data).encode())
                except (OSError, UnicodeError, ValueError):
                    self.response(503, b'{"error":"management data unavailable"}')
            else:
                self.response(404, b'{"error":"not found"}')
        def do_POST(self):
            self.response(405, b'{"error":"read only"}')
    return Handler

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--socket", default="/run/n2n-central/control.sock")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--token-file", required=True)
    a = p.parse_args()
    token = token_read(a.token_file)
    class LocalServer(HTTPServer):
        def get_request(self):
            connection, address = super().get_request()
            connection.settimeout(5)
            return connection, address
    with LocalServer(("127.0.0.1", a.port), handler(a.socket, token)) as server:
        server.timeout = 5
        server.serve_forever()

if __name__ == "__main__":
    main()
