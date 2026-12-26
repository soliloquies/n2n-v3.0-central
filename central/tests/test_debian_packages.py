#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Disposable target userland; missing security pool files come from Debian's
snapshot archive, verified against the SHA256 in Debian's signed APT indexes.
No package downgrade, disabled signature checks, or unauthenticated install."""
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile
from urllib.parse import quote

def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)

def output(*args):
    return run(*args, stdout=subprocess.PIPE).stdout

image = sys.argv[1]
if image not in ("debian:bullseye-slim", "debian:bookworm-slim"):
    raise SystemExit("unexpected target")
container = output("docker", "create", "-v", f"{pathlib.Path.cwd()}:/src:ro",
                   "-e", "DEBIAN_FRONTEND=noninteractive", image, "sleep", "infinity").strip()

def guest(*args, **kwargs):
    return run("docker", "exec", container, *args, **kwargs)

try:
    run("docker", "start", container)
    guest("apt-get", "update")
    install = ("apt-get", "install", "-y", "--no-install-recommends",
               "systemd", "passwd", "util-linux")
    result = subprocess.run(("docker", "exec", container, *install))
    if result.returncode:
        if image != "debian:bullseye-slim":
            result.check_returncode()
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for pkg in ("systemd", "libcap2"):
                policy = guest("apt-cache", "policy", pkg, stdout=subprocess.PIPE).stdout
                candidate = re.search(r"^\s*Candidate:\s*(\S+)", policy, re.M)
                if not candidate or candidate[1] == "(none)":
                    raise RuntimeError(f"No authenticated candidate for {pkg}")
                version = candidate[1]
                metadata = guest("apt-cache", "show", f"{pkg}={version}",
                                 stdout=subprocess.PIPE).stdout
                digest = re.search(r"^SHA256: ([0-9a-f]{64})$", metadata, re.M)
                if not digest:
                    raise RuntimeError(f"No signed SHA256 metadata for {pkg} {version}")
                path = pathlib.Path(tmp) / f"{pkg}.deb"
                api = f"https://snapshot.debian.org/mr/binary/{pkg}/{quote(version,safe='')}/binfiles"
                items = json.loads(output("curl", "--fail", "--location", "--retry", "3", api))["result"]
                hashes = [x["hash"] for x in items if x["architecture"] == "amd64"]
                for filehash in hashes:
                    if not re.fullmatch(r"[0-9a-f]{40}", filehash):
                        continue
                    run("curl", "--fail", "--location", "--retry", "3",
                        "-o", str(path), f"https://snapshot.debian.org/file/{filehash}")
                    if hashlib.sha256(path.read_bytes()).hexdigest() == digest[1]:
                        break
                else:
                    raise RuntimeError(f"Snapshot does not match signed APT metadata for {pkg}")
                dest = f"/tmp/{pkg}.deb"
                run("docker", "cp", str(path), f"{container}:{dest}")
                paths.append(dest)
                print(f"Verified Debian snapshot dependency: {pkg} {version}", flush=True)
            guest(*install, *paths)
    guest("sh", "/src/central/tests/test_package_lifecycle.sh",
          "deb", "/src/delivery-packages", "/src/compat-output/bin")
    # Clear only disposable test credentials; repeat same lifecycle with tar.
    guest("rm", "-rf", "/etc/n2n-central")
    guest("sh", "/src/central/tests/test_package_lifecycle.sh",
          "tar", "/src/delivery-packages", "/src/compat-output/bin")
finally:
    run("docker", "rm", "-f", container)
