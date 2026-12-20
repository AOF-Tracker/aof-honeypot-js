import { test } from "node:test";
import assert from "node:assert/strict";
import { publicAddress, reportFor, submit, held } from "../worker/tracker.js";

// These resolver addresses are pure inputs. The fake fetch never contacts a service.
const event = {level:"alert", qualified:true, score:90, escalated:true, time:1767225600,
  unverified_product:"untrusted", source:"private"};
const key = "aof_"+"a".repeat(64);
test("only first alerts for a public IP qualify", () => {
  for (const ip of ["","invalid","10.0.0.1","192.0.2.1","198.18.2.1","::ffff:127.0.0.1",
    "100.64.0.1","224.0.0.1","::1","fc00::1","2001:db8::1","fe80::1","2a06:98c0:3600::103"]) {
    assert.equal(publicAddress(ip),undefined,ip);
  }
  assert.equal(reportFor("1.1.1.1",{...event,qualified:false},"test"),undefined);
  assert.equal(reportFor("157.55.39.1",event,"test"),undefined);
  assert.deepEqual(reportFor("1.1.1.1",{...event,behavior:"different",unverified_product:"artex"},"test"),reportFor("1.1.1.1",event,"test"));
  assert.equal(reportFor("1.1.1.1",{...event,escalated:false},"test"),undefined);
  assert.equal(reportFor("1.1.1.1",{...event,level:"review",score:35},"test"),undefined);
  assert.equal(reportFor("2606:4700:4700::1111",event,"test").type,"ipv6");
});
test("fixed endpoint, bearer auth, minimal fields, rate limit", async () => {
  const calls = [];
  const capture = async (url,options)=>{
    calls.push({url,options});
    return new Response(null,{status:429,headers:{"Retry-After":"90"}});
  };
  for (const k of ["",key,key]) await submit(k,"::ffff:1.1.1.1",event,"test",capture);
  assert.equal(calls.length,1);
  const {url,options} = calls[0];
  assert.equal(url,"https://aoftracker.org/api/v1/reports");
  assert.equal(options.headers.Authorization,"Bearer "+key);
  assert.equal(options.headers["Content-Type"],"application/json");
  assert.equal(options.redirect,"manual");
  assert.equal(options.method,"POST");
  assert.deepEqual(JSON.parse(options.body),{reports:[{
    type:"ipv4",value:"1.1.1.1",framework:"AOF",confidence:90,
    observed_at:"2026-01-01T00:00:00.000Z",tags:["hunt-only","behavioral","test"]
  }]});
});

test("hold verified bots and operator networks without trusting browser assertions",()=>{
  const request={headers:new Headers(),cf:{botManagement:{verifiedBot:true}}};
  assert(held(request,{},"1.1.1.1"));
  request.cf={};
  request.headers.set("User-Agent","artex-enrich/1.0");
  assert(!held(request,{},"1.1.1.1"));
  assert(held(request,{AOF_EXCLUDE_CIDRS:"1.1.1.0/24"},"1.1.1.1"));
  assert(held(request,{AOF_EXCLUDE_CIDRS:"broken"},"1.1.1.1"));
});

test("Worker inventory is deployment-specific and independent of IP, order and API credentials",async()=>{
  const {syncSites}=await import("../scripts/sites.mjs");
  const snapshots=[];
  const send=async(url,options)=>{
    assert.equal(url,"https://aoftracker.org/api/v1/js-sites");
    assert.equal(options.redirect,"error");
    assert.equal(options.method,"POST");
    assert.match(options.headers.Authorization,/^Bearer aof_[ab]{64}$/);
    const payload=JSON.parse(options.body);
    assert.deepEqual(Object.keys(payload).sort(),["collector_token","site_tokens"]);
    for(const token of [payload.collector_token,...payload.site_tokens]) assert.match(token,/^[a-f0-9]{64}$/);
    snapshots.push(payload);
    return Response.json({sites:payload.site_tokens.length});
  };
  const config={key,send,name:"sensor-worker",secret:"fixture-secret"};
  const first="https://shop.example",second="https://blog.example";
  await syncSites({...config,origins:[first,second,first]});
  await syncSites({...config,key:"aof_"+"b".repeat(64),origins:[second,"https://SHOP.example"]});
  assert.deepEqual(snapshots[0],snapshots[1]);
  assert.equal(snapshots[0].site_tokens.length,2);
  await syncSites({...config,origins:[second]});
  assert.equal(snapshots[2].collector_token,snapshots[0].collector_token);
  assert.ok(snapshots[0].site_tokens.includes(snapshots[2].site_tokens[0]));
  await syncSites({...config,name:"second-worker",origins:[second]});
  assert.notEqual(snapshots[3].collector_token,snapshots[2].collector_token);
  assert.deepEqual(snapshots[3].site_tokens,snapshots[2].site_tokens);
  await assert.rejects(syncSites({...config,origins:[first+"/path"]}));
  await assert.rejects(syncSites({...config,origins:[first],send:async()=>new Response(null,{status:401})}));
});
