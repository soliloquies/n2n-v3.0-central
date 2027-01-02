"""Fixed-project HTTPS release catalog, centrally approved and locally signed.

The Web administrator explicitly authorizes the root package install trust
boundary. Never accept an arbitrary download URL or unsigned agent artifact.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler

from control import Rejected, atomic_write, private_dir, private_read
from verify_upgrade import MAX_PACKAGE

REPO = "https://github.com/soliloquies/n2n-v3.0-central/releases/download/"
SUPPORTED = {("deb","amd64"),("rpm","x86_64")}
RELEASE = re.compile(r"v3\.0-central\.3-dev\.([0-9]{1,3})\Z")

def package_info(version, kind, arch):
    m = RELEASE.fullmatch(version) if isinstance(version,str) else None
    if not m or (kind,arch) not in SUPPORTED:
        raise Rejected("unsupported published release or platform")
    n = m.group(1)
    if kind=="deb":
        return "n2n-central_3.0.3-dev."+n+"_amd64.deb","3.0.3~dev."+n
    return "n2n-central-3.0.3-0.dev."+n+".x86_64.rpm","3.0.3-0.dev."+n

class ReleaseRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u=urlsplit(newurl)
        if u.scheme!="https" or u.hostname not in ("github.com","release-assets.githubusercontent.com","objects.githubusercontent.com") or u.username or u.port not in (None,443):
            raise Rejected("unexpected release redirect")
        if u.hostname=="github.com" and not newurl.startswith(REPO):
            raise Rejected("unexpected GitHub release path")
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def fetch_release(url, limit):
    if not url.startswith(REPO):
        raise Rejected("unexpected release URL")
    with build_opener(ReleaseRedirect()).open(url,timeout=15) as response:
        # Bounded read, including redirects; no credentials forwarded.
        data=response.read(limit+1)
        if not data or len(data)>limit:
            raise Rejected("invalid release asset size")
        return data

class ReleaseCatalog:
    def __init__(self, controller, fetch=fetch_release):
        self.controller=controller
        self.root=controller.state/"upgrade-catalog"
        self.root.mkdir(mode=0o700,exist_ok=True)
        private_dir(self.root)
        self.index=self.root/"index.json"
        self.key=self.root/"signer.pem"
        self.public=self.root/"trusted.pem"
        self.fetch=fetch

    def signing_key(self):
        if self.key.exists() or self.public.exists():
            if not self.key.exists() or not self.public.exists():
                raise Rejected("incomplete signing identity; recover from backup")
            private_read(self.key,16384)
            return private_read(self.public,16384)
        # Key is not sent to the browser or Edge; generated only on enrollment/import.
        with tempfile.TemporaryDirectory(dir=str(self.root)) as tmp:
            key=Path(tmp)/"key"
            subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:3072","-out",str(key)],check=True,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            public=subprocess.check_output(["openssl","pkey","-in",str(key),"-pubout"],timeout=10)
            atomic_write(self.key,key.read_bytes())
            atomic_write(self.public,public)
        return public

    def records(self):
        if not self.index.exists():
            return []
        return json.loads(private_read(self.index,262144).decode())

    def versions(self, kind, arch):
        return sorted({r["version"] for r in self.records() if (r["kind"],r["arch"])==(kind,arch)})

    def lookup(self, version, kind, arch):
        package_info(version,kind,arch)
        for r in self.records():
            if (r["version"],r["kind"],r["arch"])==(version,kind,arch):
                return r
        raise Rejected("release not approved")

    def preview(self, body):
        version,kind,arch=body.get("version"),body.get("kind"),body.get("arch")
        filename,native=package_info(version,kind,arch)
        sums=self.fetch(REPO+version+"/SHA256SUMS",65536).decode("ascii")
        values=[line.split()[0] for line in sums.splitlines() if len(line.split())==2 and line.split()[1].lstrip("*")==filename]
        if len(values)!=1 or not re.fullmatch(r"[a-f0-9]{64}",values[0]):
            raise Rejected("release checksum entry missing or ambiguous")
        return {"version":version,"kind":kind,"arch":arch,"filename":filename,"package_version":native,"sha256":values[0]}

    def approve(self, body):
        if body.get("confirm") is not True:
            raise Rejected("explicit install trust approval required")
        version,kind,arch=body.get("version"),body.get("kind"),body.get("arch")
        filename,native=package_info(version,kind,arch)
        expected=body.get("sha256")
        if not isinstance(expected,str) or not re.fullmatch(r"[a-f0-9]{64}",expected):
            raise Rejected("enter the exact release SHA256 from the published checksum file")
        url=REPO+version+"/"
        sums=self.fetch(url+"SHA256SUMS",65536).decode("ascii")
        hashes=[line.split()[0] for line in sums.splitlines() if len(line.split())==2 and line.split()[1].lstrip("*")==filename]
        if hashes!=[expected]:
            raise Rejected("published checksum does not match the approval")
        package=self.fetch(url+filename,MAX_PACKAGE)
        if hashlib.sha256(package).hexdigest()!=expected:
            raise Rejected("downloaded package checksum mismatch")
        with self.controller.lock():
            rows=self.records()
            existing=next((r for r in rows if (r["version"],r["kind"],r["arch"])==(version,kind,arch)),None)
            if existing:
                if existing["sha256"]!=expected:
                    raise Rejected("approved release is immutable")
                return existing
            if len(rows)>=32 or sum(r["size"] for r in rows)+len(package)>512*1024*1024:
                raise Rejected("release catalog storage limit")
            self.signing_key()
            atomic_write(self.root/(expected+"."+kind),package)
            row={"version":version,"kind":kind,"arch":arch,"filename":filename,"package_version":native,"sha256":expected,"size":len(package),"approved":int(time.time())}
            self.controller.audit("release-approve",version,"confirmed",expected)
            atomic_write(self.index,json.dumps(rows+[row],separators=(",",":")).encode())
            return row

    def manifest(self, version, kind, arch):
        row=self.lookup(version,kind,arch)
        # Short-lived signature issued only for immutable approved bytes.
        with self.controller.lock():
            self.signing_key()
            data=json.dumps({k:row[k] for k in ("version","kind","arch","filename","sha256","size")},separators=(",",":"))
            obj=json.loads(data);obj["expires"]=int(time.time())+1800
            manifest=json.dumps(obj,separators=(",",":")).encode()
            signature=subprocess.check_output(["openssl","dgst","-sha256","-sign",str(self.key)],input=manifest,timeout=10)
        return {"manifest":base64.b64encode(manifest).decode("ascii"),"signature":base64.b64encode(signature).decode("ascii")}

    def package(self,version,kind,arch):
        row=self.lookup(version,kind,arch)
        return private_read(self.root/(row["sha256"]+"."+kind),MAX_PACKAGE)
