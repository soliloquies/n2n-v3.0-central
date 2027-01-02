// SPDX-License-Identifier: GPL-3.0-or-later
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict"),path=require("node:path");
const html=fs.readFileSync(path.join(__dirname,"../management/dashboard.html"),"utf8");
const start=html.indexOf("function nativeHostRows("),end=html.indexOf("function nativeHostInventory(",start);
assert.ok(start>=0&&end>start);
const c=vm.createContext({});vm.runInContext(html.slice(start,end),c);
const h="a".repeat(32),i="b".repeat(32),boot="c".repeat(32);
const a={edge:"one",state:"online",host_id:h,installation_id:i,boot_id:boot,distribution:"debian",distribution_version:"12",platform:"linux-amd64",install_kind:"deb",version:"v3.0-central.3-dev.7"};
let rows=c.nativeHostRows([a,{...a,edge:"two"}, {edge:"legacy",state:"online"}]);
assert.equal(rows.length,2);assert.equal(rows[0].edges,"one, two");assert.equal(rows[0].online,"2/2");assert.equal(rows[0].self_update,"Not available");
assert.equal(rows[1].inventory_state,"Identity unknown");
rows=c.nativeHostRows([a,{...a,edge:"two",boot_id:"d".repeat(32)}]);assert.equal(rows[0].inventory_state,"Host ID conflict");
rows=c.nativeHostRows([a,{...a,edge:"two",installation_id:"e".repeat(32)}]);assert.equal(rows.length,2);
rows=c.nativeHostRows([a,{...a,edge:"two",state:"offline"}]);assert.equal(rows[0].inventory_state,"Partial / stale");
rows=c.nativeHostRows([a,{...a,edge:"two",distribution:"centos"}]);assert.equal(rows[0].inventory_state,"Platform conflict");
console.log("Native host grouping, conflicts, stale records and legacy identity PASS");
