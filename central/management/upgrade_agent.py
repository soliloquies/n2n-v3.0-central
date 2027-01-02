#!/usr/bin/env python3
"""Opt-in root-side host upgrade helper. Uses only locally approved signed packages."""
import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler

from control import private_read, private_dir, atomic_write, name, Rejected
from verify_upgrade import verify
from upgrades import VERSION as RELEASE_VERSION
from release_catalog import package_info
from verify_upgrade import MAX_PACKAGE

EDGE_UNIT = re.compile(r"n2n-central-edge(?:@[A-Za-z0-9_.-]{1,63})?\.service\Z")
VERSION = re.compile(r"Version: (v[^\s]+)")

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def run(args, timeout=60):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, universal_newlines=True).stdout

class Agent:
    def __init__(self, config, state, runner=run):
        self.config = config
        self.state = private_dir(state)
        self.runner = runner
        self.host = name(config["host"])
        self.origin = config["origin"]
        url = urlsplit(self.origin)
        if url.scheme != "https" or not url.netloc or url.path or url.query or url.fragment or url.username:
            raise Rejected("an exact HTTPS origin is required")
        token = config["token"]
        if not isinstance(token, str) or not re.fullmatch(r"[!-~]{32,128}", token):
            raise Rejected("invalid agent token")
        self.auth = "Basic " + base64.b64encode(("agent-"+self.host+":"+token).encode()).decode()
        self.kind, self.arch = config["kind"], config["arch"]
        if (self.kind, self.arch) not in (("deb", "amd64"), ("deb", "arm64"), ("rpm", "x86_64"), ("rpm", "aarch64")):
            raise Rejected("unsupported platform")
        self.opener = build_opener(HTTPSHandler(context=ssl.create_default_context(cafile=config.get("ca_file"))), NoRedirect())
        self.marker = self.state / "current.json"
        approved=config.get("approved_releases")
        if not isinstance(approved,dict) or len(approved)>32 or any(not RELEASE_VERSION.fullmatch(v) for v in approved):
            raise Rejected("invalid local approved release inventory")
        if not isinstance(config["edge_units"], list) or not config["edge_units"] or not all(EDGE_UNIT.fullmatch(u) for u in config["edge_units"]):
            raise Rejected("explicit Edge unit inventory required")

    def request(self, action, data):
        url = self.origin + "/api/agent/" + action
        req = Request(url, data=json.dumps(data).encode(), headers={"Authorization":self.auth,
                      "Content-Type":"application/json","X-Central-Agent":"1"}, method="POST")
        with self.opener.open(req, timeout=15) as response:
            raw = response.read(65537)
            if len(raw) > 65536:
                raise Rejected("oversized server response")
            return json.loads(raw)

    def report(self, job, status):
        return self.request("report", {"id": job["id"], "state": status})

    def mark(self, job, state):
        atomic_write(self.marker, json.dumps({"id":job["id"], "state":state}).encode())

    def installed_version(self):
        match = VERSION.search(self.runner(["/usr/local/sbin/n2n-central-edge", "--version"]))
        if not match:
            raise Rejected("could not determine local version")
        return match.group(1)

    def units(self):
        output = self.runner(["systemctl", "list-units", "--type=service", "--state=active",
                              "--no-pager", "--no-legend", "--plain"])
        active = set()
        for line in output.splitlines():
            parts = line.split()
            if not parts:
                continue
            unit = parts[0]
            if unit == "n2n-central-supernode.service":
                raise Rejected("shared host has active Supernode; local manual upgrade required")
            if EDGE_UNIT.fullmatch(unit):
                active.add(unit)
        if active != set(self.config["edge_units"]):
            raise Rejected("running Edge units differ from locally approved host inventory")
        return sorted(active)

    def managed_artifact(self,version,directory):
        filename,native=package_info(version,self.kind,self.arch)
        result=self.request("artifact",{"version":version})
        directory.mkdir(mode=0o700)
        manifest=directory/"manifest.json";signature=directory/"manifest.sig";package=directory/filename
        manifest.write_bytes(base64.b64decode(result["manifest"],validate=True))
        signature.write_bytes(base64.b64decode(result["signature"],validate=True))
        req=Request(self.origin+"/api/agent/package",data=json.dumps({"version":version}).encode(),headers={"Authorization":self.auth,"Content-Type":"application/json","X-Central-Agent":"1"},method="POST")
        with self.opener.open(req,timeout=30) as response, package.open("xb") as out:
            if response.headers.get_content_type()!="application/octet-stream":
                raise Rejected("invalid package response")
            count=0
            while True:
                chunk=response.read(1024*1024)
                if not chunk:break
                count+=len(chunk)
                if count>MAX_PACKAGE:raise Rejected("package exceeds size limit")
                out.write(chunk)
        return {"manifest":str(manifest),"signature":str(signature),"package":str(package),"package_version":native}

    def artifact(self, version, directory):
        item = self.managed_artifact(version,directory) if self.config.get("central_managed") else self.config["approved_releases"].get(version)
        if not item:
            raise Rejected("target or rollback version not locally approved")
        for key in ("manifest", "signature", "package"):
            if not Path(item[key]).is_absolute():
                raise Rejected("approved paths must be absolute")
        target = verify(item["manifest"], item["signature"], self.config["public_key"], item["package"],
                        version, self.arch, self.kind, directory)
        # Verify internal package identity and exact locally approved native package version.
        if self.kind == "deb":
            fields = self.runner(["dpkg-deb","-f",str(target),"Package","Version","Architecture"])
            found = dict(line.split(": ",1) for line in fields.splitlines() if ": " in line)
            actual = (found.get("Package"), found.get("Version"), found.get("Architecture"))
        else:
            fields = self.runner(["rpm","-qp","--qf","%{NAME}\n%{VERSION}-%{RELEASE}\n%{ARCH}\n",str(target)])
            actual = tuple(fields.strip().splitlines())
        if actual != ("n2n-central", item["package_version"], self.arch):
            raise Rejected("native package metadata mismatch")
        return target

    def install(self, artifact):
        if self.kind == "deb":
            self.runner(["dpkg","-i",str(artifact)], timeout=180)
        else:
            self.runner(["rpm","-U","--oldpackage","--replacepkgs",str(artifact)], timeout=180)

    def restart(self, units, artifact, version):
        # One package per host; all running instances are handled together.
        self.runner(["systemctl","stop"]+units, timeout=90)
        self.install(artifact)
        if self.installed_version() != version:
            raise Rejected("installed binary version mismatch")
        self.runner(["systemctl","daemon-reload"])
        self.runner(["systemctl","start"]+units, timeout=90)
        for unit in units:
            self.runner(["systemctl","is-active","--quiet",unit])

    def execute(self, job):
        if job.get("host") != self.host:
            raise Rejected("wrong task target")
        name(job["id"])
        self.mark(job, "claimed")
        self.report(job, "verifying")
        old_version = self.installed_version()
        if job["version"] == old_version:
            raise Rejected("target is already installed; no reinstall")
        units = self.units()
        # Verify target and rollback artifacts before touching active services.
        with tempfile.TemporaryDirectory(dir=str(self.state)) as tmp:
            target = self.artifact(job["version"], Path(tmp)/"target")
            rollback = self.artifact(old_version, Path(tmp)/"rollback")
            self.mark(job, "installing")
            self.report(job, "installing")
            try:
                self.restart(units, target, job["version"])
                self.mark(job, "confirming")
                self.report(job, "confirming")
                deadline = time.monotonic()+120
                while time.monotonic() < deadline:
                    try:
                        self.request("verify", {"id":job["id"]})
                        break
                    except (OSError, HTTPError):
                        time.sleep(5)
                else:
                    raise Rejected("all expected Edge versions not confirmed")
            except (OSError, ValueError, subprocess.SubprocessError):
                # Run local rollback even when control network is unavailable.
                self.mark(job, "rollback")
                try:
                    self.restart(units, rollback, old_version)
                except (OSError, ValueError, subprocess.SubprocessError):
                    self.mark(job, "rollback-failed")
                    try:
                        self.report(job, "failed")
                    except OSError:
                        pass
                    raise
                self.mark(job, "rolled-back")
                try:
                    self.report(job, "rolled-back")
                    self.marker.unlink()
                except OSError:
                    # Keep journal; next invocation reports the already completed rollback.
                    pass
                return
            # Server verified connectivity. Persist before final acknowledgement.
            # A missing final response must never trigger a duplicate install or rollback.
            self.mark(job, "verified")
            self.report(job, "succeeded")
            self.marker.unlink()

    def heartbeat(self):
        approved=self.request("catalog",{}) if self.config.get("central_managed") else list(self.config["approved_releases"])
        if not isinstance(approved,list) or len(approved)>32 or any(not isinstance(v,str) or not RELEASE_VERSION.fullmatch(v) for v in approved):
            raise Rejected("invalid catalog response")
        self.request("heartbeat",{"version":self.installed_version(),"approved":approved})

    def once(self):
        # Persistent marker prevents duplicate installs after process crash.
        if self.marker.exists():
            current = json.loads(private_read(self.marker, 4096))
            phase = current["state"]
            if phase in ("rolled-back","verified"):
                self.report(current, "rolled-back" if phase=="rolled-back" else "succeeded")
                self.marker.unlink()
            else:
                raise Rejected("unfinished host task; inspect local installation/rollback before clearing marker and reviewing task")
            return
        self.heartbeat()
        job = self.request("claim", {})
        if job is None:
            return
        try:
            self.execute(job)
        except (OSError, ValueError, subprocess.SubprocessError):
            if self.marker.exists():
                current = json.loads(private_read(self.marker, 4096))
                if current.get("state") == "claimed":
                    try:
                        self.report(job, "failed")
                        self.marker.unlink()
                    except OSError:
                        pass
            raise

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", required=True)
    p.add_argument("--state-dir", required=True)
    p.add_argument("--execute", action="store_true", help="explicit opt-in to claim and install approved jobs")
    a = p.parse_args()
    if os.geteuid() != 0 or not a.execute:
        p.error("root and explicit --execute are required")
    state = private_dir(a.state_dir)
    config = json.loads(private_read(a.config, 128*1024))
    fd = os.open(str(state/"agent.lock"), os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "rb+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
        Agent(config, state).once()

if __name__ == "__main__":
    main()
