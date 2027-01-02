"""Persistent host-scoped upgrade queue. No arbitrary URLs or shell commands."""
import json
import base64
import secrets
from release_catalog import ReleaseCatalog, SUPPORTED, package_info
import re
import time
import uuid
from pathlib import Path

from control import Rejected, private_read, atomic_write, name

VERSION = re.compile(r"v[0-9]+\.[0-9]+-central\.[0-9]+(?:-dev\.[0-9]+|-rc\.[0-9]+)?\Z")
STATES = ("queued", "claimed", "verifying", "installing", "confirming", "succeeded",
          "failed", "rolled-back", "interrupted", "cancelled")
TERMINAL = {"succeeded", "failed", "rolled-back", "interrupted", "cancelled"}
ACTIVE = {"claimed", "verifying", "installing", "confirming"}
TRANSITIONS = {"claimed": {"verifying", "failed", "interrupted"},
               "verifying": {"installing", "failed", "interrupted"},
               "installing": {"confirming", "rolled-back", "failed", "interrupted"},
               "confirming": {"succeeded", "rolled-back", "failed", "interrupted"}}

class UpgradeQueue:
    def __init__(self, controller, agents_file=None, origin=None):
        self.controller = controller
        self.path = controller.state / "upgrades.json"
        self.reports_path = controller.state / "upgrade-agents-status.json"
        self.origin=origin
        self.registry=controller.state/"upgrade-host-registry.json"
        self.catalog=ReleaseCatalog(controller) if origin else None
        if origin and self.registry.exists():
            self.agents=json.loads(private_read(self.registry,256*1024).decode())
        else:
            self.agents=json.loads(private_read(agents_file,128*1024).decode()) if agents_file else {}
        if not isinstance(self.agents, dict) or len(self.agents) > 256:
            raise Rejected("invalid agent inventory")
        edge_ids = set()
        tokens = set()
        for host, data in self.agents.items():
            name(host)
            if not isinstance(data,dict) or not {"token","edges","arch","kind"} <= set(data) or set(data)-{"token","edges","arch","kind","managed","units","pending","expires","enabled"}:
                raise Rejected("invalid agent config")
            if not isinstance(data["token"], str) or not re.fullmatch(r"[!-~]{32,128}", data["token"]) or data["token"] in tokens:
                raise Rejected("invalid or duplicate agent token")
            tokens.add(data["token"])
            if (data["kind"], data["arch"]) not in (("deb","amd64"),("deb","arm64"),("rpm","x86_64"),("rpm","aarch64")):
                raise Rejected("unsupported package platform")
            if not isinstance(data["edges"], list) or not data["edges"] or len(data["edges"]) > 32:
                raise Rejected("invalid host edge inventory")
            for edge in data["edges"]:
                if name(edge) in edge_ids:
                    raise Rejected("edge listed on multiple hosts")
                edge_ids.add(edge)
        if origin and not self.registry.exists():
            self.save_agents(self.agents)

    def save_agents(self, agents):
        atomic_write(self.registry,json.dumps(agents,separators=(",",":")).encode())
        self.agents=agents

    def auth(self, supplied):
        import hmac
        for host,data in self.agents.items():
            if data.get("enabled",True) and hmac.compare_digest(("agent-"+host+":"+data["token"]).encode("ascii"),supplied):
                return ("enroll:" if data.get("pending") else "agent:")+host
        return None

    def no_pending(self, host):
        if any(r["host"]==host and r["state"] not in TERMINAL for r in self.records()):
            raise Rejected("cancel queued tasks and finish active tasks first")

    def register(self, body):
        if not self.origin or body.get("confirm") is not True:
            raise Rejected("HTTPS and explicit confirmation required")
        host=name(body.get("host"))
        if host in (".",".."):
            raise Rejected("invalid host")
        kind,arch=body.get("kind"),body.get("arch")
        if (kind,arch) not in SUPPORTED:
            raise Rejected("only published AMD64 DEB and RPM packages supported")
        edges=body.get("edges");units=body.get("units")
        if not isinstance(edges,list) or not 1<=len(edges)<=32 or not isinstance(units,list) or len(units)!=len(edges):
            raise Rejected("select Edge IDs and matching local service units")
        edges=[name(e) for e in edges]
        if len(set(edges))!=len(edges) or any(not isinstance(u,str) or not re.fullmatch(r"n2n-central-edge(?:@[A-Za-z0-9_.-]{1,63})?\.service",u) for u in units) or len(set(units))!=len(units):
            raise Rejected("invalid or duplicate Edge unit")
        with self.controller.lock():
            if host in self.agents or len(self.agents)>=256:
                raise Rejected("host already registered or limit reached")
            configured={n["edge"] for n in self.controller.read("nodes")}
            if not set(edges)<=configured or any(set(edges)&set(d["edges"]) for d in self.agents.values()):
                raise Rejected("unknown or already assigned Edge")
            public=self.catalog.signing_key()
            data={"token":secrets.token_hex(32),"edges":edges,"kind":kind,"arch":arch,"managed":True,
                  "units":units,"pending":True,"expires":int(time.time())+900,"enabled":True}
            self.save_agents(dict(self.agents,**{host:data}))
            self.controller.audit("agent-register",host,"confirmed"," ".join(edges))
            return self.bootstrap(host,data,public)

    def bootstrap(self, host, data, public):
        from agent_bootstrap import deploy_script
        return {"host":host,"expires":data["expires"],"bootstrap":deploy_script(self.origin,host,data,public)}

    def rotate(self, body):
        if not self.origin or body.get("confirm") is not True:
            raise Rejected("explicit confirmation required")
        host=name(body.get("host"))
        with self.controller.lock():
            self.no_pending(host)
            previous=self.agents.get(host)
            if not previous or not previous.get("managed"):
                raise Rejected("only Web-managed agents can be re-enrolled")
            data=dict(previous,token=secrets.token_hex(32),pending=True,expires=int(time.time())+900,enabled=True)
            public=self.catalog.signing_key()
            self.save_agents(dict(self.agents,**{host:data}))
            reports=self.agent_reports();reports.pop(host,None)
            atomic_write(self.reports_path,json.dumps(reports).encode())
            self.controller.audit("agent-rotate",host,"confirmed","credential revoked")
            return self.bootstrap(host,data,public)

    def toggle(self,body):
        if not self.origin or body.get("confirm") is not True or type(body.get("enabled")) is not bool:
            raise Rejected("explicit confirmation required")
        host=name(body.get("host"))
        with self.controller.lock():
            self.no_pending(host)
            data=self.agents.get(host)
            if not data or data.get("pending"):
                raise Rejected("only enrolled agents can be suspended or resumed")
            enabled=body["enabled"]
            self.save_agents(dict(self.agents,**{host:dict(data,enabled=enabled)}))
            reports=self.agent_reports();reports.pop(host,None)
            atomic_write(self.reports_path,json.dumps(reports).encode())
            self.controller.audit("agent-enable" if enabled else "agent-disable",host,"confirmed","upgrade access only")
        return {"result":"Agent enabled" if enabled else "Agent disabled; Edge services unchanged"}

    def remove(self, body):
        if not self.origin or body.get("confirm") is not True:
            raise Rejected("explicit confirmation required")
        host=name(body.get("host"))
        with self.controller.lock():
            self.no_pending(host)
            if host not in self.agents:
                raise Rejected("unknown host")
            agents=dict(self.agents)
            del agents[host]
            self.save_agents(agents)
            reports=self.agent_reports();reports.pop(host,None)
            atomic_write(self.reports_path,json.dumps(reports).encode())
            self.controller.audit("agent-remove",host,"confirmed","credential revoked")
        return {"result":"Agent removed; existing Edge services unchanged"}

    def enroll(self,host):
        with self.controller.lock():
            data=self.agents.get(host)
            if not data or not data.get("pending") or data.get("expires",0)<time.time():
                raise Rejected("enrollment expired or already used")
            data=dict(data,token=secrets.token_hex(32),pending=False,expires=0)
            self.save_agents(dict(self.agents,**{host:data}))
            self.controller.audit("agent-enroll",host,"confirmed","bootstrap exchanged")
            return {"token":data["token"]}

    def managed(self,host):
        data=self.agents.get(host)
        if not data or not data.get("managed") or data.get("pending") or not self.catalog:
            raise Rejected("managed agent enrollment required")
        return data

    def approved(self,host):
        data=self.managed(host)
        return self.catalog.versions(data["kind"],data["arch"])

    def artifact(self,host,body):
        data=self.managed(host)
        return self.catalog.manifest(body.get("version"),data["kind"],data["arch"])

    def package(self,host,body):
        data=self.managed(host)
        return self.catalog.package(body.get("version"),data["kind"],data["arch"])

    def records(self):
        if not self.path.exists():
            return []
        return json.loads(private_read(self.path, 2*1024*1024).decode())

    def save(self, rows):
        data = json.dumps(rows, separators=(",", ":")).encode()
        if len(data) > 2*1024*1024:
            raise Rejected("upgrade history full; archive terminal jobs")
        atomic_write(self.path, data)

    def agent_reports(self):
        if not self.reports_path.exists():
            return {}
        return json.loads(private_read(self.reports_path, 512*1024).decode())

    def heartbeat(self, host, body):
        version, approved = body.get("version"), body.get("approved")
        if (not isinstance(version, str) or not VERSION.fullmatch(version) or
            not isinstance(approved, list) or len(approved)>32 or
            any(not isinstance(v,str) or not VERSION.fullmatch(v) for v in approved) or
            len(set(approved))!=len(approved)):
            raise Rejected("invalid agent version inventory")
        with self.controller.lock():
            reports=self.agent_reports()
            reports={h:r for h,r in reports.items() if h in self.agents}
            reports[host]={"version":version,"approved":sorted(approved),"seen":int(time.time())}
            atomic_write(self.reports_path,json.dumps(reports,separators=(",",":")).encode())
        return {"recorded":True}

    def inventory(self):
        reports=self.agent_reports()
        now=int(time.time())
        result=[]
        for host,data in self.agents.items():
            report=reports.get(host,{})
            fresh=bool(report) and 0<=now-report["seen"]<=180
            result.append({"host":host,"edges":data["edges"],"arch":data["arch"],"kind":data["kind"],
                "agent_state":"disabled" if not data.get("enabled",True) else "pending" if data.get("pending") else "ready" if fresh else "stale" if report else "unknown",
                "managed":bool(data.get("managed")),"units":data.get("units",[]),
                "enrollment_expires":data.get("expires",0),
                "installed_version":report.get("version","UNKNOWN"),
                "approved_versions":report.get("approved",[]),"last_seen":report.get("seen")})
        return result

    def schedule(self, body):
        return self.schedule_batch({"hosts": [body.get("host")], "version": body.get("version"),
                                    "confirm": body.get("confirm")})[0]

    def schedule_batch(self, body):
        hosts, version = body.get("hosts"), body.get("version")
        if not isinstance(hosts, list) or not hosts or len(hosts) > 256:
            raise Rejected("select at least one host")
        hosts = [name(host) for host in hosts]
        if len(set(hosts)) != len(hosts) or any(host not in self.agents for host in hosts):
            raise Rejected("unknown or duplicate host")
        if not isinstance(version, str) or not VERSION.fullmatch(version):
            raise Rejected("invalid version")
        if body.get("confirm") is not True:
            raise Rejected("explicit confirmation required")
        with self.controller.lock():
            rows = self.records()
            for entry in self.inventory():
                if entry["host"] not in hosts:
                    continue
                if entry["agent_state"]=="disabled":
                    raise Rejected("host agent disabled")
                if entry["managed"] and entry["agent_state"]!="ready":
                    raise Rejected("managed host has not reported a fresh enrolled Agent")
                if entry["agent_state"]=="ready":
                    if version==entry["installed_version"]:
                        raise Rejected("target already installed on "+entry["host"])
                    if version not in entry["approved_versions"] or entry["installed_version"] not in entry["approved_versions"]:
                        raise Rejected("target or rollback not locally approved on "+entry["host"])
                    if entry["managed"] and not {version,entry["installed_version"]}<=set(self.approved(entry["host"])):
                        raise Rejected("target or rollback not approved by central catalog")
            if any(row["host"] in hosts and row["state"] not in TERMINAL for row in rows):
                raise Rejected("host already has a pending or active task")
            now = int(time.time())
            jobs = [{"id": uuid.uuid4().hex, "host": host, "version": version,
                     "edges": self.agents[host]["edges"], "state": "queued",
                     "created": now, "updated": now} for host in hosts]
            for job in jobs:
                self.controller.audit("upgrade-schedule", job["host"], "requested", version)
            self.save(rows + jobs)
            return jobs

    def cancel(self, body):
        if body.get("confirm") is not True:
            raise Rejected("explicit confirmation required")
        job = name(body.get("id"))
        with self.controller.lock():
            rows = self.records()
            for row in rows:
                if row["id"] == job and row["state"] == "queued":
                    self.controller.audit("upgrade-cancel", row["host"], "requested", job)
                    row.update(state="cancelled", updated=int(time.time()))
                    self.save(rows)
                    return row
        raise Rejected("only queued tasks can be cancelled")

    def claim(self, host):
        with self.controller.lock():
            rows = self.records()
            # Global concurrency 1: a failed/interrupted or rolled-back
            # canary blocks further automatic claims until reviewed locally.
            if any(row["state"] in ACTIVE or
                   row["state"] in ("failed", "interrupted", "rolled-back") and not row.get("reviewed")
                   for row in rows):
                return None
            for row in rows:
                if row["state"] == "queued":
                    if row["host"] != host:
                        return None
                    row.update(state="claimed", updated=int(time.time()))
                    self.controller.audit("upgrade-claim", host, "confirmed", row["id"], actor="agent-"+host)
                    self.save(rows)
                    return row
        return None

    def confirmed(self, row):
        data = self.controller.read("nodes")
        actual = {n["edge"]: n for n in data}
        return all(actual.get(e, {}).get("state") == "online" and
                   actual.get(e, {}).get("version") == row["version"] for e in row["edges"])

    def verify_running(self, host, body):
        job = name(body.get("id"))
        with self.controller.lock():
            for row in self.records():
                if row["id"] == job and row["host"] == host and row["state"] == "confirming":
                    if self.confirmed(row):
                        return {"confirmed": True}
                    raise Rejected("server has not confirmed all expected Edge versions")
        raise Rejected("unknown or non-confirming job")

    def report(self, host, body):
        job = name(body.get("id"))
        state = body.get("state")
        if state not in STATES:
            raise Rejected("invalid task state")
        with self.controller.lock():
            rows = self.records()
            for row in rows:
                if row["id"] != job or row["host"] != host:
                    continue
                if state == row["state"]:
                    return row
                if state not in TRANSITIONS.get(row["state"], set()):
                    raise Rejected("invalid task transition")
                if state == "succeeded":
                    # Agent's local installation success is insufficient.
                    if not self.confirmed(row):
                        raise Rejected("server has not confirmed all expected Edge versions")
                self.controller.audit("upgrade-report", host, state, job, actor="agent-"+host)
                row.update(state=state, updated=int(time.time()))
                self.save(rows)
                return row
        raise Rejected("unknown task")

    def review(self, body):
        if body.get("confirm") is not True:
            raise Rejected("explicit confirmation required")
        job = name(body.get("id"))
        with self.controller.lock():
            rows = self.records()
            for row in rows:
                if row["id"] == job and row["state"] in ("failed", "interrupted", "rolled-back"):
                    self.controller.audit("upgrade-review", row["host"], "confirmed", job)
                    row["reviewed"] = True
                    self.save(rows)
                    return row
        raise Rejected("task is not reviewable")

    def interrupt(self, body):
        """Operator must first independently verify agent stopped; never resend automatically."""
        if body.get("confirm") is not True:
            raise Rejected("explicit confirmation required")
        job = name(body.get("id"))
        with self.controller.lock():
            rows = self.records()
            for row in rows:
                if row["id"] == job and row["state"] in ACTIVE:
                    self.controller.audit("upgrade-interrupt", row["host"], "operator-confirmed", job)
                    row.update(state="interrupted", updated=int(time.time()))
                    self.save(rows)
                    return row
        raise Rejected("task is not active")

