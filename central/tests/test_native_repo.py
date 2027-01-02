import base64
import hashlib
import io
import pathlib
import subprocess
import sys
import tempfile
import tarfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]/"management"))
from native_repo import NativeRepository, Rejected
from native_import import import_bundle

class NativeRepoTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.d=pathlib.Path(self.tmp.name)
        self.root=self.d/"repo";self.root.mkdir()
        self.key=self.d/"key.pem";self.pub=self.d/"pub.pem"
        subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",str(self.key)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        subprocess.run(["openssl","pkey","-in",str(self.key),"-pubout","-out",str(self.pub)],check=True)
        self.repo=NativeRepository(self.root,self.pub)
        self.package=b"signed-test-package-data"
    def tearDown(self):
        self.tmp.cleanup()
    def signed(self, version="v3.0-central.3-dev.7",platform="debian-12-amd64-deb"):
        m=("N2N-CENTRAL-PACKAGE-1\nversion={}\nplatform={}\nsize={}\nsha256={}\n".format(
            version,platform,len(self.package),hashlib.sha256(self.package).hexdigest())).encode()
        body=self.d/"m";sig=self.d/"s";body.write_bytes(m)
        subprocess.run(["openssl","dgst","-sha256","-sign",str(self.key),"-out",str(sig),str(body)],check=True)
        return base64.b64encode(m),base64.b64encode(sig.read_bytes())
    def test_signed_import_immutable(self):
        m,s=self.signed()
        r=self.repo.import_stream(io.BytesIO(self.package),len(self.package),m,s)
        target=self.root/r["platform"]/r["version"]
        self.assertEqual((target/"package.pkg").read_bytes(),self.package)
        self.assertEqual(self.repo.inventory(),[r])
        with self.assertRaises(Rejected):self.repo.import_stream(io.BytesIO(self.package),len(self.package),m,s)
    def test_schedule_requires_verified_current_and_new(self):
        v7,v8="v3.0-central.3-dev.7","v3.0-central.3-dev.8"
        platform="debian-12-amd64-deb"
        nodes=[dict(host_id="a",installation_id="b",state="online",native_upgrade=True,
                    version=v7,platform="linux-amd64",distribution="debian",distribution_version="12",install_kind="deb")]
        for v in (v7,v8):
            m,s=self.signed(v)
            self.repo.import_stream(io.BytesIO(self.package),len(self.package),m,s)
        self.repo.check_schedule(nodes,"a","b",v8)
        with self.assertRaises(Rejected):self.repo.check_schedule(nodes,"a","b",v7)
        (self.root/platform/v8/"package.pkg").write_bytes(b"x"*len(self.package))
        with self.assertRaises(Rejected):self.repo.check_schedule(nodes,"a","b",v8)
    def test_bundle_import_and_path_rejection(self):
        version, platform="v3.0-central.3-dev.7","debian-12-amd64-deb"
        m,s=self.signed(version,platform)
        path=self.d/"bundle.tar.gz"
        with tarfile.open(str(path),"w:gz") as t:
            for name,data in [("package.pkg",self.package),("package.manifest",base64.b64decode(m)),("package.sig",base64.b64decode(s))]:
                info=tarfile.TarInfo("./"+platform+"/"+version+"/"+name);info.size=len(data);t.addfile(info,io.BytesIO(data))
        self.assertEqual(len(import_bundle(self.repo,path)),1)
        self.assertEqual(import_bundle(self.repo,path),[])
        with tarfile.open(str(path),"w:gz") as t:
            info=tarfile.TarInfo("../escape");info.size=1;t.addfile(info,io.BytesIO(b"x"))
        with self.assertRaises(Rejected):import_bundle(self.repo,path)
    def test_reject_wrong_content_and_bad_signature(self):
        m,s=self.signed()
        with self.assertRaises(Rejected):self.repo.import_stream(io.BytesIO(b"x"*len(self.package)),len(self.package),m,s)
        with self.assertRaises(Rejected):self.repo.import_stream(io.BytesIO(self.package),len(self.package),m,base64.b64encode(b"x"))
        self.assertEqual(self.repo.inventory(),[])
    def test_reject_paths_and_downgrade_to_legacy(self):
        for v,p in [("v3.0-central.3-dev.6","debian-12-amd64-deb"),("v3.0-central.3-dev.7","../bad")]:
            m,s=self.signed(v,p)
            with self.assertRaises(Rejected):self.repo.import_stream(io.BytesIO(self.package),len(self.package),m,s)
if __name__=="__main__":unittest.main()
