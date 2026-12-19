import { test } from "node:test";
import assert from "node:assert/strict";
import { publicAddress, reportFor, submit } from "../worker/tracker.js";

// These resolver addresses are pure inputs. The fake fetch never contacts a service.
const event = {level:"alert", score:70, escalated:true, time:1767225600,
  unverified_product:"untrusted", source:"private"};
const key = "aof_"+"a".repeat(64);
test("only first alerts for a public IP qualify", () => {
  for (const ip of ["","invalid","10.0.0.1","192.0.2.1","198.18.2.1","::ffff:127.0.0.1",
    "100.64.0.1","224.0.0.1","::1","fc00::1","2001:db8::1","fe80::1","2a06:98c0:3600::103"]) {
    assert.equal(publicAddress(ip),undefined,ip);
  }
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
    type:"ipv4",value:"1.1.1.1",framework:"AOF",confidence:70,
    observed_at:"2026-01-01T00:00:00.000Z",tags:["hunt-only","behavioral","test"]
  }]});
});
