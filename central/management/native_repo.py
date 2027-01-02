"""Opt-in immutable repository of externally signed native packages."""
import base64
import binascii
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

from control import Rejected, syncdir

MAX_PACKAGE = 64 * 1024 * 1024
VERSION = re.compile(r"v3\.0-central\.3-dev\.(?:[7-9]|[1-9][0-9])\Z")
PLATFORMS = ("debian-11-amd64-deb", "debian-12-amd64-deb", "centos-7-amd64-rpm")
MANIFEST = re.compile(rb"N2N-CENTRAL-PACKAGE-1\nversion=([^\n]+)\nplatform=([^\n]+)\nsize=([1-9][0-9]{0,8})\nsha256=([0-9a-f]{64})\n\Z")

def secure_dir(path):
    p = Path(path)
    st = p.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise Rejected("owned non-writable repository directory required")
    return p

def verify_manifest(manifest, signature, pubkey):
    if len(manifest) > 511 or not 0 < len(signature) < 8192:
        raise Rejected("manifest/signature size invalid")
    m = MANIFEST.fullmatch(manifest)
    if not m:
        raise Rejected("invalid canonical manifest")
    try:
        version, platform = m[1].decode("ascii"), m[2].decode("ascii")
    except UnicodeError:
        raise Rejected("invalid manifest fields")
    size, digest = int(m[3]), m[4].decode()
    if not VERSION.fullmatch(version) or platform not in PLATFORMS or size > MAX_PACKAGE:
        raise Rejected("version, platform or size not supported")
    with tempfile.TemporaryDirectory() as d:
        msg, sig = Path(d)/"manifest", Path(d)/"signature"
        msg.write_bytes(manifest); sig.write_bytes(signature)
        p = subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-verify", str(pubkey),
                            "-signature", str(sig), str(msg)], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=8)
        if p.returncode:
            raise Rejected("release signature invalid")
    return version, platform, size, digest

class NativeRepository:
    def __init__(self, root, key):
        self.root = secure_dir(root)
        self.key = Path(key)
        st = self.key.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022 or st.st_size > 16384:
            raise Rejected("trusted public key must be a protected regular file")

    def inventory(self):
        rows = []
        for platform in PLATFORMS:
            p = self.root/platform
            if not p.exists():
                continue
            secure_dir(p)
            for d in sorted(p.iterdir()):
                if not VERSION.fullmatch(d.name):
                    continue
                secure_dir(d)
                body = (d/"package.manifest").read_bytes()
                sig = (d/"package.sig").read_bytes()
                v, plat, sz, digest = verify_manifest(body, sig, self.key)
                if v == d.name and plat == platform and (d/"package.pkg").stat().st_size == sz:
                    rows.append({"version":v,"platform":plat,"size":sz,"sha256":digest})
        return rows

    def verified_package(self, version, platform):
        """Revalidate stored bytes immediately before scheduling; no trust in size alone."""
        if not isinstance(version, str) or not VERSION.fullmatch(version) or platform not in PLATFORMS:
            raise Rejected("unsupported release version or platform")
        d = secure_dir(secure_dir(self.root/platform)/version)
        manifest, sig = (d/"package.manifest").read_bytes(), (d/"package.sig").read_bytes()
        v, plat, size, digest = verify_manifest(manifest, sig, self.key)
        if v != version or plat != platform:
            raise Rejected("release metadata mismatch")
        pkg = d/"package.pkg"
        st = pkg.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022 or st.st_size != size:
            raise Rejected("invalid stored package")
        h = hashlib.sha256()
        with pkg.open("rb") as f:
            for block in iter(lambda: f.read(65536), b""):
                h.update(block)
        if h.hexdigest() != digest:
            raise Rejected("stored package digest mismatch")
        return True

    def check_schedule(self, nodes, host, installation, target):
        rows = [n for n in nodes if n.get("host_id") == host]
        if not rows or any(n.get("installation_id") != installation or n.get("state") != "online" or n.get("native_upgrade") is not True for n in rows):
            raise Rejected("host unavailable or ambiguous")
        versions = {n.get("version") for n in rows}
        platforms = {"{}-{}-amd64-{}".format(n.get("distribution"), n.get("distribution_version"), n.get("install_kind")) for n in rows}
        if len(versions) != 1 or len(platforms) != 1 or any(n.get("platform") != "linux-amd64" for n in rows):
            raise Rejected("host version or platform conflict")
        current, platform = versions.pop(), platforms.pop()
        if not isinstance(current, str) or not VERSION.fullmatch(current) or not isinstance(target, str) or not VERSION.fullmatch(target) or int(target.rsplit(".",1)[1]) <= int(current.rsplit(".",1)[1]):
            raise Rejected("upgrade target must be newer")
        self.verified_package(current, platform)
        self.verified_package(target, platform)

    def import_stream(self, stream, length, manifest64, signature64):
        if not 0 < length <= MAX_PACKAGE:
            raise Rejected("invalid package size")
        try:
            manifest = base64.b64decode(manifest64, validate=True)
            signature = base64.b64decode(signature64, validate=True)
        except (ValueError, binascii.Error, TypeError):
            raise Rejected("invalid package metadata encoding")
        version, platform, size, digest = verify_manifest(manifest, signature, self.key)
        if size != length:
            raise Rejected("signed size mismatch")
        p = self.root/platform
        p.mkdir(mode=0o755, exist_ok=True)
        secure_dir(p)
        target = p/version
        if target.exists() or target.is_symlink():
            raise Rejected("release already exists; versions are immutable")
        stage = Path(tempfile.mkdtemp(prefix=".import-", dir=str(p)))
        try:
            h = hashlib.sha256()
            with (stage/"package.pkg").open("xb") as out:
                remaining = size
                while remaining:
                    data = stream.read(min(65536, remaining))
                    if not data:
                        raise Rejected("truncated package")
                    h.update(data); out.write(data); remaining -= len(data)
                out.flush(); os.fsync(out.fileno())
            if h.hexdigest() != digest:
                raise Rejected("signed package digest mismatch")
            for filename, data in (("package.manifest", manifest), ("package.sig", signature)):
                with (stage/filename).open("xb") as out:
                    out.write(data); out.flush(); os.fsync(out.fileno())
            # Repository stores an atomic version directory. HTTPS presents
            # /<platform>/<version>/package.pkg and its sidecar files.
            for f in stage.iterdir():
                f.chmod(0o644)
            stage.chmod(0o755); syncdir(stage)
            if target.exists() or target.is_symlink():
                raise Rejected("release already exists")
            os.rename(str(stage), str(target)); syncdir(p)
            return {"version":version,"platform":platform,"size":size,"sha256":digest}
        finally:
            if stage.exists():
                shutil.rmtree(str(stage))
