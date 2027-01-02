#!/usr/bin/env python3
"""Management tests, no real installation or production network."""
import argparse
import base64
import http.client
import hashlib
import ssl
import time
import shutil
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import HTTPServer
from unittest import mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"management"))
from control import Controller, edit, digest, Rejected, Uncertain
from web import handler, bind_address
from upgrades import UpgradeQueue
from upgrade_agent import Agent

CONFIG = b"# comments stay\n[community:test]\nsubnet=192.0.2.0/24\n[edge:one]\ncommunity=test\nip=192.0.2.2\nkey=nca1.fake\nenabled=true\n"
class BindValidation(unittest.TestCase):
    def test_specific_ipv4_only(self):
        self.assertEqual(bind_address("192.0.2.10"), "192.0.2.10")
        self.assertEqual(bind_address("127.0.0.1"), "127.0.0.1")
        for value in ("0.0.0.0", "255.255.255.255", "224.0.0.1", "localhost", "::1"):
            with self.assertRaises(argparse.ArgumentTypeError):
                bind_address(value)

class Management(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = self.root/"state"
        self.state.mkdir(mode=0o700)
        self.edges = self.root/"edges.conf"
        self.edges.write_bytes(CONFIG)
        self.edges.chmod(0o600)
        self.server = self.root/"server.conf"
        self.server.write_text("edge-config={}\nserver-key-file={}/identity\n".format(self.edges,self.root))
        self.server.chmod(0o600)
        self.c=Controller("fake",self.server,self.state)
        self.active=digest(CONFIG)
        self.fail=False
        self.uncertain=False
        self.calls=[]
        def call(cmd):
            self.calls.append(cmd)
            if cmd=="config-revision":
                return self.active
            if cmd=="reload":
                if self.fail:
                    raise Rejected("ERROR invalid candidate")
                if self.uncertain:
                    raise OSError("timeout")
                self.active=digest(self.edges.read_bytes())
            return "OK"
        self.c.call=call
        self.c.validate=mock.Mock()
    def body(self,action="apply"):
        return {"action":action,"confirm":True,"kind":"edge","id":"one","verb":"update",
                "fields":{"health-optional":True},"revision":digest(CONFIG)}
    def test_history_commands(self):
        output=mock.Mock(stdout=b"UNIX_TIME EVENT EDGE COMMUNITY PROTO GENERATION PLANNED REASON\n123 connect one test udp 1 0 registration\n")
        with mock.patch("control.subprocess.run",return_value=output) as call:
            self.assertEqual(self.c.read("events")[0]["edge"],"one")
            self.assertEqual(call.call_args[0][0][1:],["events","--period","24h","--last","200"])
        output.stdout=b'[{"edge":"one","coverage_percent":25}]'
        with mock.patch("control.subprocess.run",return_value=output):
            self.assertEqual(self.c.read("stability")[0]["coverage_percent"],25)
    def test_transaction(self):
        self.assertIn("validated",self.c.mutate(self.body("preview"))["result"])
        self.assertEqual(self.edges.read_bytes(),CONFIG)
        self.c.mutate(self.body())
        self.assertIn(b"health-optional=true",self.edges.read_bytes())
        self.assertEqual(self.active,digest(self.edges.read_bytes()))
        self.assertEqual((self.state/"previous-edges.conf").read_bytes(),CONFIG)
        sanitized=self.c.read("configuration")
        self.assertNotIn("nca1.fake",json.dumps(sanitized))
        edge=next(r for r in sanitized["resources"] if r["kind"]=="edge")
        self.assertEqual(edge["key_fingerprint"],digest(b"nca1.fake"))
        self.assertNotIn("nca1.fake",json.dumps(self.c.read("audit")))
        with self.assertRaises(Rejected):
            self.c.mutate(self.body())
    def test_key_lifecycle(self):
        body=self.body()
        body["fields"]={"enabled":False}
        self.c.mutate(body)
        self.assertIn(b"enabled=false",self.edges.read_bytes())
        fingerprint=next(r for r in self.c.read("configuration")["resources"] if r["kind"]=="edge")["key_fingerprint"]
        self.assertEqual(fingerprint,digest(b"nca1.fake"))
        body.update(revision=self.active,verb="rotate",fields={})
        with mock.patch.object(self.c,"generation",return_value=("nca1.new","nce1.test","key=nce1.test")):
            preview=self.c.mutate(dict(body,action="preview"))
            self.assertNotIn("edge_config",preview)
            self.assertNotIn("edge_key",preview)
            self.assertNotIn("edge_grant",preview)
            result=self.c.mutate(body)
            self.assertEqual(result["edge_config"],"key=nce1.test")
            self.assertEqual(result["edge_key"],"nce1.test")
            self.assertEqual(result["edge_grant"],"nca1.new")
        self.assertNotIn("nca1.fake",self.edges.read_text())
        self.assertNotIn("nce1.test",json.dumps(self.c.read("audit")))
        self.assertNotIn("nce1.test",json.dumps(self.c.read("configuration")))
        body.update(revision=self.active,verb="delete")
        self.c.mutate(body)
        self.assertNotIn("[edge:one]",self.edges.read_text())
    def test_endpoint_validation(self):
        for bad in (None, "", "https://server:57654", "vpn.example.invalid:57654", "vendor:0",
                    "bad..host:123", "-bad:123", "0.0.0.0:57654", "host:65536", "host:1\nkey=evil"):
            with self.assertRaises(Rejected):
                self.c.enrollment_endpoint(bad)
        self.assertEqual(self.c.enrollment_endpoint("192.0.2.12:57654"),"192.0.2.12:57654")
        self.assertEqual(self.c.enrollment_endpoint("vpn.example.com:57654"),"vpn.example.com:57654")
    @unittest.skipUnless(os.environ.get("CENTRAL_TEST_BINARY_DIR"),"requires built core binaries")
    def test_real_keygen_and_grant_assignment(self):
        binary_dir=Path(os.environ["CENTRAL_TEST_BINARY_DIR"]).resolve()
        self.c.binary_dir=binary_dir
        self.server.write_text("listen=127.0.0.1\nport=57654\nedge-config={}\nserver-key-file={}\nallow-tcp=true\nallow-udp=true\n".format(self.edges,self.c.identity))
        self.c.server_config_bytes=self.server.read_bytes()
        subprocess.run([str(binary_dir/"n2n-central-keygen"),"--init-server",str(self.c.identity)],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        old_grant,_,_=self.c.generation("one","vpn.example.com:57654")
        self.edges.write_bytes(CONFIG.replace(b"nca1.fake",old_grant.encode()))
        self.active=digest(self.edges.read_bytes())
        self.c.validate=Controller.validate.__get__(self.c,Controller)
        body={"action":"preview","kind":"edge","id":"two","verb":"create",
              "fields":{"community":"test","ip":"192.0.2.3","enabled":True},"revision":self.active,
              "enrollment_server":"vpn.example.com:57654"}
        preview=self.c.mutate(body)
        self.assertNotIn("edge_key",preview)
        self.assertNotIn("[edge:two]",self.edges.read_text())
        result=self.c.mutate(dict(body,action="apply",confirm=True))
        self.assertTrue(result["edge_key"].startswith("nce1"))
        self.assertTrue(result["edge_grant"].startswith("nca1"))
        self.assertIn("key="+result["edge_key"],result["edge_config"])
        self.assertIn("server=vpn.example.com:57654",result["edge_config"])
        self.assertIn("key="+result["edge_grant"],self.edges.read_text())
        self.assertNotIn(result["edge_key"],self.edges.read_text())
        self.assertNotIn(result["edge_key"],json.dumps(self.c.read("audit")))
        self.assertNotIn(result["edge_grant"],json.dumps(self.c.read("configuration")))
        keyfile=self.root/"two.conf";keyfile.write_text(result["edge_config"]);keyfile.chmod(0o600)
        self.assertEqual(self.active,digest(self.edges.read_bytes()))
    def test_explicit_reject_rollback(self):
        self.fail=True
        with self.assertRaises(Rejected):
            self.c.mutate(self.body())
        self.assertEqual(self.edges.read_bytes(),CONFIG)
        self.assertEqual(self.c.read("audit")[-1]["phase"],"rolled-back")
    def test_unknown_reload_retains_candidate(self):
        self.uncertain=True
        with self.assertRaises(Uncertain):
            self.c.mutate(self.body())
        self.assertNotEqual(self.edges.read_bytes(),CONFIG)
        with self.assertRaises(Rejected):
            self.c.mutate(self.body())
    def test_injections(self):
        for kind,ident,fields in [("edge","one\n[edge:x]",{}),("edge","one",{"ip":"1.2.3.4\nkey=evil"}),
                                  ("edge","one",{"key":"evil"}),("edge","one",{"enabled":"true"})]:
            with self.assertRaises(Rejected):
                edit(CONFIG,kind,ident,"update",fields)
        candidate=edit(CONFIG,"edge","one","update",{"enabled":False,"planned-offline":"00:00-05:00"})
        self.assertIn(b"enabled=false",candidate)
        self.assertIn(b"# comments stay",candidate)
        self.assertIn(b"key=nca1.fake",candidate)
    def test_queue(self):
        agents=self.root/"agents.json"
        agents.write_text(json.dumps({"host-a":{"token":"a"*40,"edges":["one"],"arch":"amd64","kind":"deb"},
                                      "host-b":{"token":"b"*40,"edges":["two"],"arch":"amd64","kind":"deb"}}))
        agents.chmod(0o600)
        q=UpgradeQueue(self.c,agents)
        self.assertNotIn("a"*40,json.dumps(q.inventory()))
        with self.assertRaises(Rejected):
            q.schedule_batch({"hosts":["host-a","missing"],"version":"v3.0-central.3-dev.4","confirm":True})
        self.assertEqual(q.records(),[])
        a,b=q.schedule_batch({"hosts":["host-a","host-b"],"version":"v3.0-central.3-dev.4","confirm":True})
        self.assertIsNone(q.claim("host-b"))
        with self.assertRaises(Rejected):
            q.schedule_batch({"hosts":["host-a","host-b"],"version":"v3.0-central.3-dev.4","confirm":True})
        self.assertEqual(q.claim("host-a")["id"],a["id"])
        self.assertIsNone(q.claim("host-b"))
        with self.assertRaises(Rejected):
            q.report("host-b",{"id":a["id"],"state":"verifying"})
        for phase in ("verifying","installing","confirming"):
            q.report("host-a",{"id":a["id"],"state":phase})
        self.c.read=lambda key: [{"edge":"one","state":"online","version":"old"}]
        with self.assertRaises(Rejected):
            q.report("host-a",{"id":a["id"],"state":"succeeded"})
        q.report("host-a",{"id":a["id"],"state":"rolled-back"})
        self.assertIsNone(q.claim("host-b"))
        q.review({"id":a["id"],"confirm":True})
        self.assertEqual(q.claim("host-b")["id"],b["id"])
    def test_queue_success(self):
        agents=self.root/"agents.json"
        agents.write_text(json.dumps({"h":{"token":"x"*40,"edges":["one"],"arch":"amd64","kind":"deb"}}))
        agents.chmod(0o600)
        q=UpgradeQueue(self.c,agents)
        a=q.schedule({"host":"h","version":"v3.0-central.3-dev.3","confirm":True})
        q.claim("h")
        for phase in ("verifying","installing","confirming"):
            q.report("h",{"id":a["id"],"state":phase})
        self.c.read=lambda key: [{"edge":"one","state":"online","version":a["version"]}]
        self.assertEqual(q.verify_running("h",{"id":a["id"]}),{"confirmed":True})
        for _ in range(2):
            self.assertEqual(q.report("h",{"id":a["id"],"state":"succeeded"})["state"],"succeeded")
    @unittest.skipUnless(shutil.which("dpkg-deb"),"native Debian metadata tool required")
    def test_https_web_to_agent_signed_upgrade_and_rollback(self):
        self._https_upgrade(False)

    @unittest.skipUnless(shutil.which("dpkg-deb"),"native Debian metadata tool required")
    def test_managed_enrollment_catalog_upgrade_and_rollback(self):
        self._https_upgrade(True)

    def _https_upgrade(self, managed):
        # Real HTTPS/authentication, signed actual deb archives, metadata check,
        # queue and agent. Only privileged systemctl/dpkg installation simulated.
        root=self.root
        old="v3.0-central.3-dev.5"; new="v3.0-central.3-dev.6"
        agents=root/"agents.json"
        agents.write_text(json.dumps({"h":{"token":"x"*40,"edges":["one"],"arch":"amd64","kind":"deb"}}))
        agents.chmod(0o600)
        q=UpgradeQueue(self.c,None,"https://test") if managed else UpgradeQueue(self.c,agents)
        private=root/"signing.pem"; public=root/"public.pem"
        def openssl(*args):
            subprocess.run(["openssl"]+list(map(str,args)),check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        openssl("genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",private)
        openssl("pkey","-in",private,"-pubout","-out",public)
        approved={}
        for v,num in [(old,5),(new,6)]:
            tree=root/("deb"+str(num));(tree/"DEBIAN").mkdir(parents=True)
            native="3.0.3~dev."+str(num)
            (tree/"DEBIAN/control").write_text("Package: n2n-central\nVersion: "+native+"\nArchitecture: amd64\nMaintainer: Test <test@example.invalid>\nDescription: test fixture\n")
            pkg=root/("test"+str(num)+".deb")
            subprocess.run(["dpkg-deb","--build",str(tree),str(pkg)],check=True,stdout=subprocess.DEVNULL)
            manifest=root/("manifest"+str(num)); sig=root/("sig"+str(num))
            manifest.write_text(json.dumps({"filename":pkg.name,"version":v,"kind":"deb","arch":"amd64",
                "size":pkg.stat().st_size,"sha256":hashlib.sha256(pkg.read_bytes()).hexdigest(),"expires":int(time.time())+600}))
            openssl("dgst","-sha256","-sign",private,"-out",sig,manifest)
            approved[v]={"package":str(pkg),"manifest":str(manifest),"signature":str(sig),"package_version":native}
        cert=root/"tls.pem"; tlskey=root/"tls.key"
        # Explicit SAN in self-signed disposable certificate.
        openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost",
                "-addext","subjectAltName=IP:127.0.0.1","-keyout",tlskey,"-out",cert)
        try:
            server=HTTPServer(("127.0.0.1",0),handler(self.c,b"a"*40,b"b"*40,"https://test",q))
        except OSError as exc:
            self.skipTest("loopback sockets unavailable: "+str(exc))
        origin="https://127.0.0.1:"+str(server.server_port)
        if managed:
            q.origin=origin
            from release_catalog import package_info,REPO
            def fake_release(url,limit):
                for v,item in approved.items():
                    filename,_=package_info(v,"deb","amd64")
                    prefix=REPO+v+"/"
                    raw=Path(item["package"]).read_bytes()
                    if url==prefix+"SHA256SUMS":return (hashlib.sha256(raw).hexdigest()+"  "+filename+"\n").encode()
                    if url==prefix+filename:return raw
                raise AssertionError("unexpected release request "+url)
            q.catalog.fetch=fake_release
        server.RequestHandlerClass=handler(self.c,b"a"*40,b"b"*40,origin,q)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(str(cert),str(tlskey))
        server.socket=ctx.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        actual={"version":old,"online":True,"fail":False}; calls=[]
        self.c.read=lambda key:[{"edge":"one","state":"online" if actual["online"] else "offline","version":actual["version"]}]
        unit="n2n-central-edge@one.service"
        def runner(args,timeout=60):
            calls.append(args)
            if args[0]=="dpkg-deb":return subprocess.check_output(args,universal_newlines=True)
            if args[0].endswith("n2n-central-edge"):return "Version: "+actual["version"]
            if args[:2]==["systemctl","list-units"]:return unit+" loaded active running Edge"
            if args[:2]==["dpkg","-i"]:
                native=subprocess.check_output(["dpkg-deb","-f",args[2],"Version"],universal_newlines=True).strip()
                actual["version"]=new if native.endswith(".6") else old
            if args[:2]==["systemctl","start"] and actual["version"]==new and actual["fail"]:
                raise subprocess.CalledProcessError(1,args)
            return ""
        (root/"agent").mkdir(mode=0o700)
        config={"host":"h","origin":origin,"token":"x"*40,"kind":"deb","arch":"amd64",
                     "edge_units":[unit],"public_key":str(public),"ca_file":str(cert),"approved_releases":approved}
        def browser(method,path,body=None,csrf=None,role="admin"):
            headers={"Authorization":"Basic "+base64.b64encode((role+":"+("a" if role=="admin" else "b")*40).encode()).decode()}
            if body is not None:headers.update({"Origin":origin,"X-Central-CSRF":csrf or "", "Content-Type":"application/json"})
            conn=http.client.HTTPSConnection("127.0.0.1",server.server_port,context=ssl.create_default_context(cafile=str(cert)),timeout=5)
            try:
                conn.request(method,path,json.dumps(body) if body is not None else None,headers)
                res=conn.getresponse();return res.status,json.loads(res.read())
            finally:conn.close()
        csrf=browser("GET","/api/session")[1]["csrf"]
        if managed:
            def action(body,role="admin"):
                return browser("POST","/api/operation",body,csrf,role)
            registration={"action":"agent-register","host":"h","edges":["one"],"units":[unit],"arch":"amd64","kind":"deb","confirm":True}
            self.assertEqual(action(registration,"viewer")[0],403)
            self.assertEqual(action(dict(registration,edges=["missing"]))[0],409)
            code,issued=action(registration);self.assertEqual(code,200)
            self.assertIn("CENTRAL_BOOTSTRAP_PY",issued["bootstrap"])
            script=issued["bootstrap"];self.assertNotIn("curl -k",script)
            subprocess.run(["sh","-n"],input=script.encode(),check=True)
            compile(script.split("<<'CENTRAL_BOOTSTRAP_PY'\n",1)[1].rsplit("\nCENTRAL_BOOTSTRAP_PY",1)[0],"bootstrap.py","exec")
            embedded=script.split("base64.b64decode('",1)[1].split("'",1)[0]
            bootstrap=json.loads(base64.b64decode(embedded))
            self.assertEqual(bootstrap["config"]["host"],"h")
            self.assertEqual(action(dict(registration,host="other"))[0],409)
            self.assertEqual(browser("GET","/api/upgrade-hosts")[1][0]["agent_state"],"pending")
            pending=bootstrap["config"]["token"]
            config.update(token=pending,central_managed=True,approved_releases={},public_key=str(q.catalog.public))
            agent=Agent(config,root/"agent",runner)
            with self.assertRaises(OSError): agent.request("claim",{})
            token=agent.request("enroll",{})["token"]
            with self.assertRaises(OSError): agent.request("enroll",{})
            config["token"]=token
            for v in (old,new):
                code,preview=action({"action":"release-preview","version":v,"kind":"deb","arch":"amd64"});self.assertEqual(code,200)
                self.assertEqual(action(dict(preview,action="release-approve",sha256="0"*64,confirm=True))[0],409)
                self.assertEqual(action(dict(preview,action="release-approve",confirm=True))[0],200)
            self.assertEqual(len(browser("GET","/api/upgrade-releases")[1]),2)
            self.assertEqual(len(UpgradeQueue(self.c,None,origin).agents),1)
        agent=Agent(config,root/"agent",runner)
        agent.heartbeat()
        inventory=browser("GET","/api/upgrade-hosts")[1][0]
        self.assertEqual(inventory["installed_version"],old)
        self.assertEqual(inventory["agent_state"],"ready")
        self.assertNotIn(config["token"],json.dumps(inventory))
        def queue(v):
            return browser("POST","/api/operation",{"action":"upgrade-schedule","host":"h","version":v,"confirm":True},csrf)
        self.assertEqual(queue(old)[0],409)
        self.assertEqual(queue("v3.0-central.3-dev.99")[0],409)
        self.assertEqual(browser("GET","/api/upgrade-hosts",role="viewer")[0],403)
        self.assertEqual(queue(new)[0],200)
        agent.once()
        self.assertEqual(browser("GET","/api/upgrades")[1][-1]["state"],"succeeded")
        self.assertEqual(actual["version"],new)
        agent.heartbeat()
        self.assertEqual(browser("GET","/api/upgrade-hosts")[1][0]["installed_version"],new)
        # Simulated downgrade then upgrade failing service start triggers signed rollback.
        self.assertEqual(queue(old)[0],200)
        agent.once()
        agent.heartbeat()
        self.assertEqual(queue(new)[0],200)
        actual["fail"]=True
        agent.once()
        self.assertEqual(browser("GET","/api/upgrades")[1][-1]["state"],"rolled-back")
        self.assertEqual(actual["version"],old)
        self.assertFalse(agent.marker.exists())
        self.assertEqual(sum(c[:2]==["dpkg","-i"] for c in calls),4)
        if managed:
            self.assertEqual(action({"action":"agent-toggle","host":"h","enabled":False,"confirm":True})[0],200)
            with self.assertRaises(OSError): agent.heartbeat()
            self.assertEqual(action({"action":"agent-toggle","host":"h","enabled":True,"confirm":True})[0],200)
            agent.heartbeat()
            code,rotated=action({"action":"agent-rotate","host":"h","confirm":True});self.assertEqual(code,200)
            with self.assertRaises(OSError): agent.heartbeat()
            self.assertEqual(browser("GET","/api/upgrade-hosts")[1][0]["agent_state"],"pending")
            self.assertEqual(action({"action":"agent-remove","host":"h","confirm":True})[0],200)
            self.assertEqual(browser("GET","/api/upgrade-hosts")[1],[])

    def test_http_roles_csrf(self):
        # Real loopback HTTP socket, fake local management transport.
        try:
            server=HTTPServer(("127.0.0.1",0),handler(self.c,b"a"*40,b"b"*40,"http://test"))
        except OSError as exc:
            self.skipTest("loopback HTTP sockets unavailable: "+str(exc))
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        def request(role,method,path,body=None,csrf=None,origin=None):
            h={"Host":"test"}
            if role:
                h["Authorization"]="Basic "+base64.b64encode((role+":"+("a" if role=="admin" else "b")*40).encode()).decode()
            if body is not None:
                h["Content-Type"]="application/json"
            if csrf:
                h["X-Central-CSRF"]=csrf
            if origin:
                h["Origin"]=origin
            with_close=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=5)
            try:
                with_close.request(method,path,json.dumps(body) if body is not None else None,h)
                res=with_close.getresponse()
                return res.status,json.loads(res.read())
            finally:
                with_close.close()
        status,session=request("admin","GET","/api/session")
        self.assertEqual(status,200)
        csrf=session["csrf"]
        self.assertTrue(session["enrollment_enabled"])
        self.assertEqual(session["enrollment_server"],"")
        viewer_session=request("viewer","GET","/api/session")[1]
        self.assertFalse(viewer_session["enrollment_enabled"])
        self.assertNotIn("enrollment_server",viewer_session)
        self.assertEqual(request(None,"GET","/api/session")[0],401)
        self.assertEqual(request("viewer","GET","/api/configuration")[0],403)
        self.assertEqual(request("viewer","POST","/api/operation",self.body(),csrf,"http://test")[0],403)
        self.assertEqual(request("admin","POST","/api/operation",self.body(),csrf,"http://other")[0],403)
        self.assertEqual(request("admin","POST","/api/operation",self.body(),None,"http://test")[0],403)
        self.assertEqual(request("admin","POST","/api/operation",self.body(),csrf,"http://test")[0],200)

if __name__=="__main__":
    unittest.main()

