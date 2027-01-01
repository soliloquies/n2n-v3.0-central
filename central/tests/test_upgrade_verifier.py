#!/usr/bin/env python3
"""Synthetic fixtures only; no privileged install or network access."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "management"))
from verify_upgrade import verify

class VerificationTests(unittest.TestCase):
    def test_signature_digest_platform_expiry(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            key, pub, manifest, signature, package = [root / p for p in
                ("private.pem", "public.pem", "manifest.json", "signature", "example.deb")]
            subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(key)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub)], check=True)
            package.write_bytes(b"synthetic package fixture")
            m = {"filename":"example.deb", "version":"v3.0-central.3-dev.2", "arch":"amd64", "kind":"deb",
                "size":package.stat().st_size, "sha256":hashlib.sha256(package.read_bytes()).hexdigest(), "expires":int(time.time())+60}
            def sign():
                manifest.write_text(json.dumps(m))
                subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(key), "-out", str(signature), str(manifest)], check=True)
            def run(arch="amd64"):
                return verify(manifest, signature, pub, package, m["version"], arch, "deb", root/"staged")
            sign()
            artifact = run()
            self.assertEqual(artifact.read_bytes(), package.read_bytes())
            with self.assertRaises(ValueError): run("arm64")
            package.write_bytes(b"tampered")
            with self.assertRaises(ValueError): run()
            manifest.write_bytes(manifest.read_bytes()+b" ")
            with self.assertRaises(subprocess.CalledProcessError): run()
            m["expires"]=int(time.time())-1
            sign()
            with self.assertRaises(ValueError): run()

if __name__ == "__main__":
    unittest.main()
