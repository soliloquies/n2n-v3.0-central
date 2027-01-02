"""Generate a one-use, root-authorized shell deployment script; no SSH required."""
import base64
import json
from pathlib import Path

FILES=("upgrade_agent.py","control.py","verify_upgrade.py","upgrades.py","release_catalog.py")

def deploy_script(origin, host, data, public):
    here=Path(__file__).parent
    payload={"config":{"host":host,"origin":origin,"token":data["token"],"arch":data["arch"],"kind":data["kind"],
             "edge_units":data["units"],"public_key":"/etc/n2n-central/upgrade-trusted.pem","approved_releases":{},"central_managed":True},
             "public":base64.b64encode(public).decode("ascii"),
             "files":{n:base64.b64encode((here/n).read_bytes()).decode("ascii") for n in FILES}}
    encoded=base64.b64encode(json.dumps(payload).encode()).decode("ascii")
    return """#!/bin/sh
# Sensitive one-use bootstrap. Inspect before executing; requires root.
set -eu
[ "$(id -u)" = 0 ] || { echo "Root required"; exit 1; }
umask 077
exec python3 -I - <<'CENTRAL_BOOTSTRAP_PY'
import base64, fcntl, json, os, pathlib, re, ssl, subprocess, sys
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
p=json.loads(base64.b64decode('"""+encoded+"""'))
c=p["config"]
def run(args):
    return subprocess.check_output(args,universal_newlines=True,stderr=subprocess.DEVNULL).strip()
assert sys.version_info >= (3,6), "Python 3.6+ required"
assert os.geteuid()==0
edge=pathlib.Path("/usr/local/sbin/n2n-central-edge")
assert edge.is_file(), "Install Edge first"
run([str(edge),"--version"])
run(["openssl","version"])
units=run(["systemctl","list-units","--type=service","--state=active","--no-pager","--no-legend","--plain"])
active={l.split()[0] for l in units.splitlines() if l.split()}
assert "n2n-central-supernode.service" not in active, "Supernode hosts excluded"
assert {u for u in active if re.fullmatch(r"n2n-central-edge(?:@[A-Za-z0-9_.-]{1,63})?\\.service",u)}==set(c["edge_units"]), "Active Edge units do not match WebUI selection"
arch=run(["dpkg","--print-architecture"]) if c["kind"]=="deb" else run(["rpm","--eval","%{_arch}"])
assert arch==c["arch"], "Host architecture mismatch"
state=pathlib.Path("/var/lib/n2n-central-upgrade")
state.mkdir(mode=0o700,exist_ok=True)
assert not state.is_symlink() and state.stat().st_uid==0 and not state.stat().st_mode&0o077
fd=os.open(str(state/"agent.lock"),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
lock=os.fdopen(fd,"rb+")
fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
assert not (state/"current.json").exists(), "Unfinished upgrade: inspect before re-enrolling"
conf=pathlib.Path("/etc/n2n-central/upgrade-agent.json")
if conf.exists():
    assert not conf.is_symlink() and conf.stat().st_uid==0 and not conf.stat().st_mode&0o077
    old=json.loads(conf.read_text())
    assert old.get("host")==c["host"] and old.get("central_managed"), "Existing manually configured or different Agent; migrate explicitly"
assert not pathlib.Path("/usr/local/lib/n2n-central/managed-agent").is_symlink()
auth="Basic "+base64.b64encode(("agent-"+c["host"]+":"+c["token"]).encode()).decode()
req=Request(c["origin"]+"/api/agent/enroll",data=b"{}",headers={"Authorization":auth,"Content-Type":"application/json","X-Central-Agent":"1"},method="POST")
with build_opener(HTTPSHandler(context=ssl.create_default_context()),NoRedirect()).open(req,timeout=20) as res:
    c["token"]=json.loads(res.read(4096))["token"]
def put(path,data,mode=0o600):
    import tempfile
    fd,temp=tempfile.mkstemp(dir=str(path.parent))
    with os.fdopen(fd,"wb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    os.chmod(temp,mode);os.replace(temp,str(path))
root=pathlib.Path("/usr/local/lib/n2n-central/managed-agent")
root.mkdir(mode=0o700,parents=True,exist_ok=True)
assert root.stat().st_uid==0 and not root.stat().st_mode&0o077
for n,b in p["files"].items(): put(root/n,base64.b64decode(b))
put(pathlib.Path(c["public_key"]),base64.b64decode(p["public"]))
put(conf,json.dumps(c).encode())
service=("[Unit]\\nDescription=n2n Central managed upgrade Agent\\nAfter=network-online.target\\n"
         "[Service]\\nType=oneshot\\nUser=root\\nUMask=0077\\nExecStart="+sys.executable+" "+str(root/"upgrade_agent.py")+" --config "+str(conf)+" --state-dir "+str(state)+" --execute\\nTimeoutStartSec=15min\\n")
timer="[Unit]\\nDescription=Poll central upgrade queue\\n[Timer]\\nOnBootSec=2min\\nOnUnitInactiveSec=60s\\nUnit=n2n-central-upgrade-agent.service\\n[Install]\\nWantedBy=timers.target\\n"
put(pathlib.Path("/etc/systemd/system/n2n-central-upgrade-agent.service"),service.encode(),0o644)
put(pathlib.Path("/etc/systemd/system/n2n-central-upgrade-agent.timer"),timer.encode(),0o644)
lock.close()
subprocess.check_call(["systemctl","daemon-reload"])
subprocess.check_call(["systemctl","start","n2n-central-upgrade-agent.service"])
subprocess.check_call(["systemctl","enable","--now","n2n-central-upgrade-agent.timer"])
print("Agent enrolled. Edge services unchanged; return to WebUI.")
CENTRAL_BOOTSTRAP_PY
"""
