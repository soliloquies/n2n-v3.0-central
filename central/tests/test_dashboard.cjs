// SPDX-License-Identifier: GPL-3.0-or-later
// Browser smoke against deterministic synthetic API responses, not a live VPN.
const {chromium}=require("playwright");
const assert=require("node:assert/strict"),fs=require("node:fs"),path=require("node:path");
const html=fs.readFileSync(path.join(__dirname,"../management/dashboard.html"),"utf8");
const nodes=[{edge:"ci-one",community:"test",virtual_ip:"192.0.2.2",state:"online",transport:"udp",version:"v3.0-central.3-dev.4",health_policy:"required",platform:"linux-amd64"},{edge:"ci-two",community:"test",virtual_ip:"192.0.2.3",state:"offline",transport:"-",version:"UNKNOWN",health_policy:"optional"}];
const data={session:{role:"admin",write_enabled:true,config_enabled:true,enrollment_enabled:true,enrollment_server:"",upgrades_enabled:true,agent_management:true,csrf:"fake-csrf"},status:"running version=v3.0-central.3-dev.4 uptime=120 communities=1 edges=2 online=1 tcp=0 udp=1 reload=ok",health:{health:"HEALTHY",online:1,enabled:2,exempt:1,unexpected_offline:0},nodes,communities:[{community:"test",subnet:"192.0.2.0/24",online:1,edges:2,allow_p2p:true}],paths:[{edge_a:"ci-one",edge_b:"ci-two",community:"test",path:"RELAY_FALLBACK",lease_seconds:10}],candidates:"EDGE COMMUNITY ENDPOINT VERIFIED_AGE(s) ACTIVE VALIDITY\nci-one test 192.0.2.5:1234 3 yes verified",p2p:"EDGE COMMUNITY REGISTRATION ENDPOINT PROOF AGE(s)\nci-one test REGISTERED 192.0.2.5:1234 challenge_verified 3",routes:[{community:"test",prefix:"198.51.100.0/24",next_hop:"192.0.2.2",owner:"ci-one",state:"ACTIVE"}],acl:"ID COMMUNITY PRIORITY SRC DST SRC_EDGE DST_EDGE ACTION HITS\nrule1 test 1 192.0.2.0/24 198.51.100.0/24 - - allow 3",statistics:"rx_bytes=100 tx_bytes=200 queue_drops=0 authentication_failures=0",stability:[{edge:"ci-one",community:"test",health:"STABLE",coverage_percent:98,availability_percent:100,effective_availability_percent:100}],events:[{time:"1798761600",event:"connect",edge:"ci-one",community:"test",reason:"registered"}],audit:[],upgrades:[],"upgrade-releases":[],"upgrade-hosts":[{host:"ci-host",edges:["ci-one"],arch:"amd64",kind:"deb",agent_state:"ready",installed_version:"v3.0-central.3-dev.5",approved_versions:["v3.0-central.3-dev.5","v3.0-central.3-dev.6"]}],configuration:{revision:"test",active_revision:"test",resources:[{kind:"community",id:"test",fields:{subnet:"192.0.2.0/24"}},{kind:"edge",id:"ci-one",key_fingerprint:"0123456789abcdef".repeat(4),fields:{community:"test",ip:"192.0.2.2",enabled:true}}]},"reload-preview":"OK"};
(async()=>{
 const browser=await chromium.launch({headless:true,...(process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH}:{}),args:["--no-sandbox"]});
 try{
 const page=await browser.newPage({viewport:{width:1440,height:900}});
 const errors=[];page.on("pageerror",e=>errors.push(String(e)));
 await page.route("http://central.test/**",async route=>{const u=new URL(route.request().url());if(u.pathname==="/icon.svg")return route.fulfill({contentType:"image/svg+xml",body:fs.readFileSync(path.join(__dirname,"../management/icon.svg"),"utf8")});if(u.pathname==="/")return route.fulfill({contentType:"text/html",body:html});const key=u.pathname.slice(5);if(key==="operation"){const body=route.request().postDataJSON();if(body.action==="agent-register"){assert.equal(body.host,"ci-agent");assert.deepEqual(body.edges,["ci-two"]);assert.deepEqual(body.units,["n2n-central-edge@ci-two.service"]);assert.equal(body.confirm,true);data["upgrade-hosts"].push({host:body.host,edges:body.edges,kind:"deb",arch:"amd64",managed:true,agent_state:"pending"});return route.fulfill({json:{host:body.host,expires:1800000000,bootstrap:"#!/bin/sh\necho fixture"}})}if(body.action==="release-preview"){return route.fulfill({json:{version:body.version,kind:body.kind,arch:body.arch,filename:"fixture.deb",sha256:"a".repeat(64)}})}if(body.action==="release-approve"){assert.equal(body.sha256,"a".repeat(64));assert.equal(body.confirm,true);data["upgrade-releases"].push(body);return route.fulfill({json:body})}if(body.action==="upgrade-schedule"){assert.equal(body.host,"ci-host");assert.equal(body.version,"v3.0-central.3-dev.6");assert.equal(body.confirm,true);data.upgrades.push({host:body.host,version:body.version,state:"queued",edges:["ci-one"],id:"fixture-job"});return route.fulfill({json:data.upgrades[0]})}if(body.action==="apply"&&["create","rotate"].includes(body.verb))return route.fulfill({json:{result:"applied",edge_key:"nce1.fixture",edge_grant:"nca1.fixture",edge_config:"server=vpn.example.com:57654\nkey=nce1.fixture\ntransport=auto\ninterface=auto\n"}});return route.fulfill({json:{result:"validated; no changes applied"}})}if(!(key in data))return route.fulfill({status:404,json:{error:"not found"}});return route.fulfill({json:data[key]})});
 await page.goto("http://central.test/");await page.waitForFunction(()=>document.querySelector("#connection").textContent==="Connected");
 assert.equal(await page.evaluate(()=>typeof window.history.replaceState),"function");
 assert.equal(await page.evaluate(()=>location.hash),"#overview");
 for(const key of ["overview","nodes","communities","paths","candidates","routes","acl","health","statistics","keys","deployment","upgrades","audit","settings"]){
  await page.locator('nav button[data-key="'+key+'"]').click();
  await page.waitForFunction(()=>document.querySelector("#state").textContent.startsWith("Updated"));
  assert.equal(await page.locator("#content .notice.error").count(),0,key);
  assert.equal(await page.evaluate(()=>location.hash),"#"+key,key);
  assert.ok(await page.locator("#content .panel, #content .metric").count(),key);
 }
 await page.locator('nav button[data-key="upgrades"]').click();
 await page.getByRole("button",{name:"Register host agent",exact:true}).click();
 await page.locator('input[name="agent-host"]').fill("ci-agent");
 await page.locator('input[name="pick-ci-two"]').check();
 await page.getByRole("button",{name:"Register and generate script",exact:true}).click();
 await page.getByRole("button",{name:"Download deployment script",exact:true}).waitFor();
 const download=page.waitForEvent("download");await page.getByRole("button",{name:"Download deployment script",exact:true}).click();
 assert.equal((await download).suggestedFilename(),"n2n-agent-ci-agent.sh");
 await page.getByRole("button",{name:"Done",exact:true}).click();
 await page.getByRole("button",{name:"Approve GitHub Release",exact:true}).click();
 await page.locator('input[name="release-version"]').fill("v3.0-central.3-dev.6");
 await page.getByRole("button",{name:"Fetch release checksum",exact:true}).click();
 await page.waitForFunction(()=>Array.from(document.querySelectorAll("#dialogActions button")).some(b=>b.textContent==="Approve and cache package"&&!b.disabled));
 await page.getByRole("button",{name:"Approve and cache package",exact:true}).click();
 await page.getByText("fixture.deb",{exact:true}).waitFor();
 await page.locator('select[name="host"]').selectOption("ci-host");
 await page.locator('select[name="approved"]').selectOption("v3.0-central.3-dev.6");
 await page.getByRole("button",{name:"Queue upgrade",exact:true}).click();
 await page.getByRole("button",{name:"Confirm",exact:true}).click();
 await page.getByText("fixture-job",{exact:true}).waitFor();
 await page.locator('nav button[data-key="keys"]').click();
 await page.getByRole("button",{name:"Issue key / add Edge"}).waitFor();
 await page.getByRole("button",{name:"Disable key"}).click();
 await page.getByRole("button",{name:"Confirm",exact:true}).waitFor();
 await page.locator("#closeDialog").click();
 await page.getByRole("button",{name:"Rotate key",exact:true}).click();
 await page.locator('input[name="enrollment_server"]').fill("vpn.example.com:57654");
 await page.getByRole("button",{name:"Validate preview"}).click();
 await page.waitForFunction(()=>Array.from(document.querySelectorAll("#dialogActions button")).some(b=>b.textContent==="Apply"&&!b.disabled));
 assert.equal(await page.getByRole("button",{name:"Apply",exact:true}).isEnabled(),true);
 await page.getByRole("button",{name:"Apply",exact:true}).click();
 await page.getByText("Customer private key (nce1)",{exact:true}).waitFor();
 assert.equal(await page.locator("#dialogBody textarea").count(),3);
 assert.equal(await page.locator("#dialogBody textarea").first().inputValue(),"nce1.fixture");
 await page.getByRole("button",{name:"Download ci-one.grant",exact:true}).waitFor();
 await page.getByRole("button",{name:"Done",exact:true}).click();
 await page.locator('nav button[data-key="settings"]').click();
 await page.waitForFunction(()=>document.querySelector("#state").textContent.startsWith("Updated"));
 await page.locator("#lang").selectOption("zh-CN");await page.waitForFunction(()=>document.querySelector("#title").textContent==="设置");
 await page.locator("#theme").selectOption("dark");assert.equal(await page.locator("html").getAttribute("data-theme"),"dark");
 await page.reload();await page.waitForFunction(()=>document.querySelector("#title").textContent==="设置");
 assert.equal(await page.locator("html").getAttribute("lang"),"zh-CN");
 assert.equal(await page.locator("html").getAttribute("data-theme"),"dark");
 await page.locator('nav button[data-key="nodes"]').click();await page.getByRole("button",{name:"新增节点"}).waitFor();
 await page.locator('input[type="search"]').fill("ci-one");
 await page.locator("#refresh").click();await page.waitForFunction(()=>document.querySelector("#state").textContent.startsWith("更新于"));
 assert.equal(await page.locator('input[type="search"]').inputValue(),"ci-one");
 await page.reload();await page.getByRole("button",{name:"新增节点"}).waitFor();
 assert.equal(await page.locator('input[type="search"]').inputValue(),"ci-one");
 assert.equal(await page.evaluate(()=>location.hash),"#nodes");
 await page.locator('nav button[data-key="paths"]').click();
 await page.waitForFunction(()=>document.querySelector("#state").textContent.startsWith("更新于"));
 assert.equal(await page.evaluate(()=>location.hash),"#paths");
 await page.goBack();await page.getByRole("button",{name:"新增节点"}).waitFor();
 assert.equal(await page.locator('input[type="search"]').inputValue(),"ci-one");
 await page.getByRole("button",{name:"新增节点"}).click();await page.locator("dialog[open]").waitFor();await page.locator("#closeDialog").click();
 await page.setViewportSize({width:390,height:844});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1));
 assert.deepEqual(errors,[]);
 if(process.env.DASHBOARD_SCREENSHOT)await page.screenshot({path:process.env.DASHBOARD_SCREENSHOT,fullPage:true});
 console.log("Dashboard: all 14 live-data pages (fixture API), bilingual, persistent page/hash, search, browser back, dark theme, modal and mobile overflow PASS");
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exit(1)});

