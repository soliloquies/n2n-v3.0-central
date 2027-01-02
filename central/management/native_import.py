#!/usr/bin/env python3
"""Import a maintainer-signed mirror bundle without extracting paths or trusting archive metadata."""
import argparse
import base64
import hashlib
import json
import tarfile
from pathlib import Path

from native_repo import NativeRepository, PLATFORMS, VERSION, MAX_PACKAGE, verify_manifest, Rejected

MAX_BUNDLE = 8 * MAX_PACKAGE
NAMES = {"package.pkg": MAX_PACKAGE, "package.manifest": 511, "package.sig": 8191}


def import_bundle(repo, path):
    path = Path(path)
    if not 0 < path.stat().st_size <= MAX_BUNDLE:
        raise Rejected("bundle size invalid")
    with tarfile.open(str(path), "r:gz") as archive:
        groups = {}
        members = 0
        total = 0
        for member in archive:
            members += 1
            if members > 128:
                raise Rejected("too many archive entries")
            parts = member.name.split("/")
            if parts[0] == ".":
                parts = parts[1:]
            if member.isdir():
                if len(parts) == 0 or parts == [""] or (len(parts) == 1 and parts[0] in PLATFORMS) or (len(parts) == 2 and parts[0] in PLATFORMS and VERSION.fullmatch(parts[1])):
                    continue
                raise Rejected("invalid bundle directory")
            if not member.isfile() or len(parts) != 3 or parts[0] not in PLATFORMS or not VERSION.fullmatch(parts[1]) or parts[2] not in NAMES:
                raise Rejected("invalid bundle entry")
            if not 0 < member.size <= NAMES[parts[2]]:
                raise Rejected("bundle entry too large")
            total += member.size
            if total > MAX_BUNDLE:
                raise Rejected("expanded bundle exceeds limit")
            group = groups.setdefault(tuple(parts[:2]), {})
            if parts[2] in group:
                raise Rejected("duplicate bundle entry")
            group[parts[2]] = member
        if not groups:
            raise Rejected("empty bundle")
        # Verify the complete bundle before committing any immutable member.
        prepared = []
        for (platform, version), g in groups.items():
            if set(g) != set(NAMES):
                raise Rejected("incomplete signed release")
            manifest = archive.extractfile(g["package.manifest"]).read()
            sig = archive.extractfile(g["package.sig"]).read()
            v, p, size, digest = verify_manifest(manifest, sig, repo.key)
            if (v, p) != (version, platform) or size != g["package.pkg"].size:
                raise Rejected("bundle manifest mismatch")
            h = hashlib.sha256()
            with archive.extractfile(g["package.pkg"]) as f:
                for block in iter(lambda: f.read(65536), b""):
                    h.update(block)
            if h.hexdigest() != digest:
                raise Rejected("bundle package digest mismatch")
            dest = repo.root / platform / version
            if dest.exists() or dest.is_symlink():
                repo.verified_package(version, platform)
                existing = (dest / "package.manifest").read_bytes()
                if existing != manifest:
                    raise Rejected("immutable release conflict")
                continue
            prepared.append((g, manifest, sig))
        results = []
        for g, manifest, sig in prepared:
            with archive.extractfile(g["package.pkg"]) as f:
                results.append(repo.import_stream(f, g["package.pkg"].size, base64.b64encode(manifest), base64.b64encode(sig)))
        return results


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle")
    p.add_argument("--repository", required=True)
    p.add_argument("--key", required=True)
    args = p.parse_args()
    print(json.dumps(import_bundle(NativeRepository(args.repository, args.key), args.bundle)))
