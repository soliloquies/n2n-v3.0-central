#!/usr/bin/env python3
"""Offline signing utility. The private key must never be uploaded to WebUI."""
import argparse
import hashlib
from pathlib import Path
import subprocess
from native_repo import MAX_PACKAGE, PLATFORMS, VERSION

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("package", type=Path); p.add_argument("version")
    p.add_argument("platform", choices=PLATFORMS)
    p.add_argument("--key", required=True, type=Path)
    a = p.parse_args()
    if not VERSION.fullmatch(a.version):
        p.error("native-capable version required")
    size = a.package.stat().st_size
    if not 0 < size <= MAX_PACKAGE:
        p.error("invalid package size")
    h = hashlib.sha256()
    with a.package.open("rb") as f:
        for block in iter(lambda:f.read(65536), b""):
            h.update(block)
    manifest = Path(str(a.package)+".manifest"); sig = Path(str(a.package)+".sig")
    if manifest.exists() or sig.exists():
        p.error("sidecars already exist; refuse overwrite")
    with manifest.open("xb") as out:
        out.write(("N2N-CENTRAL-PACKAGE-1\nversion={}\nplatform={}\nsize={}\nsha256={}\n".format(
            a.version,a.platform,size,h.hexdigest())).encode("ascii"))
    subprocess.run(["/usr/bin/openssl","dgst","-sha256","-sign",str(a.key),"-out",str(sig),str(manifest)],check=True)
    print(str(manifest));print(str(sig))

if __name__ == "__main__":
    main()
