#!/usr/bin/env python3
"""Offline, fail-closed release verification; deliberately never installs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

MAX_PACKAGE = 128 * 1024 * 1024
MAX_MANIFEST = 16 * 1024

def read_bounded(path, limit):
    with open(path, 'rb') as stream:
        data = stream.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError("invalid file size")
    return data

def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate manifest field")
        result[key] = value
    return result

def verify(manifest, signature, public_key, package, version, arch, kind, destination):
    """Verify detached SHA256 signature over exact JSON bytes then stage bytes.
    Trust anchor and approved version/platform must come from local policy.
    The staging root must be private and administered by the caller.
    """
    content = read_bounded(manifest, MAX_MANIFEST)
    sig = read_bounded(signature, MAX_MANIFEST)
    key = read_bounded(public_key, MAX_MANIFEST)
    root = Path(destination)
    root.mkdir(mode=0o700, parents=False, exist_ok=True)
    if root.is_symlink() or root.stat().st_uid != os.geteuid() or root.stat().st_mode & 0o077:
        raise ValueError("private staging directory required")
    with tempfile.TemporaryDirectory(dir=str(root)) as temp:
        temp = Path(temp)
        for name, data in (("manifest.json", content), ("signature", sig), ("key.pem", key)):
            (temp / name).write_bytes(data)
        subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(temp / "key.pem"),
                        "-signature", str(temp / "signature"), str(temp / "manifest.json")],
                       check=True, timeout=10, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        m = json.loads(content, object_pairs_hook=unique)
        fields = {"version", "arch", "kind", "filename", "size", "sha256", "expires"}
        if not isinstance(m, dict) or set(m) != fields:
            raise ValueError("invalid manifest schema")
        if not re.fullmatch(r"v[0-9]+\.[0-9]+-central\.[0-9]+(?:-dev\.[0-9]+|-rc\.[0-9]+)?", version):
            raise ValueError("invalid approved version")
        if (m["version"], m["arch"], m["kind"]) != (version, arch, kind):
            raise ValueError("release does not match local approval")
        if arch not in ("amd64", "arm64", "x86_64", "aarch64") or kind not in ("deb", "rpm"):
            raise ValueError("unsupported platform")
        if not isinstance(m["filename"], str) or not re.fullmatch(r"[a-zA-Z0-9._+-]+\."+kind, m["filename"]):
            raise ValueError("invalid package filename")
        if type(m["expires"]) is not int or not time.time() < m["expires"]:
            raise ValueError("expired manifest")
        if type(m["size"]) is not int or not 0 < m["size"] <= MAX_PACKAGE:
            raise ValueError("invalid package size")
        if not isinstance(m["sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", m["sha256"]):
            raise ValueError("invalid digest")
        staged = temp / "package"
        digest = hashlib.sha256()
        count = 0
        fd = os.open(package, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as src, staged.open("xb") as dst:
            st = os.fstat(src.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size != m["size"]:
                raise ValueError("package is not a regular file of approved size")
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                count += len(chunk)
                if count > m["size"]:
                    raise ValueError("package size mismatch")
                digest.update(chunk)
                dst.write(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        if count != m["size"] or digest.hexdigest() != m["sha256"]:
            raise ValueError("package digest mismatch")
        staged.chmod(0o400)
        target = root / (m["sha256"] + "." + kind)
        # Do not overwrite an already staged artifact.
        os.link(staged, target)
        return target

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("manifest", "signature", "public-key", "package", "version", "arch", "kind", "destination"):
        parser.add_argument("--" + arg, required=True)
    a = parser.parse_args()
    try:
        target = verify(a.manifest, a.signature, a.public_key, a.package, a.version, a.arch, a.kind, a.destination)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, "Verification failed: " + type(exc).__name__ + "\n")
    print("VERIFIED_STAGED", target)

if __name__ == "__main__":
    main()
