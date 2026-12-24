import { test } from "node:test";
import assert from "node:assert/strict";
import { zstdDecompressSync } from "node:zlib";
import { eventFor, fingerprinting, frame, observe, sourceId } from "../worker/fingerprint.js";

const env = {AOF_API_KEY:"aof_"+"a".repeat(64)};
const request = (path="/login", init={}) => Object.assign(new Request("https://shop.example"+path,init),{cf:init.cf});

test("nothing is sent without a key, in shadow mode, or when turned off",async()=>{
  assert(fingerprinting(env));
  for (const off of [{},{AOF_API_KEY:"aof_short"},{...env,AOF_MODE:"shadow"},{...env,AOF_FINGERPRINT_ENABLED:"false"},{...env,AOF_FINGERPRINT_ENABLED:"Off"}]) {
    assert(!fingerprinting(off));
    assert.equal(await sourceId(off,"198.51.100.7"),undefined);
  }
  await observe(env,undefined,[eventFor(request())],()=>assert.fail("sent"));
});

test("events hold client traits, never what was submitted",()=>{
  const event = eventFor(request("/a%2Fb?token=private",{method:"POST",body:"private",
    headers:{"User-Agent":"agent/1.0",Cookie:"private",Authorization:"private","X-Custom":"private","Accept-Encoding":"gzip, br"},
    cf:{clientAcceptEncoding:"gzip",tlsClientCiphersSha1:"GXSPDLP4G3X+prK73a4wBuOaHRc="}}),1000);
  assert(!JSON.stringify(event).includes("private"));
  assert.deepEqual(event.headers.authorization,[]);
  assert.deepEqual(event.headers["accept-encoding"],["gzip"]);
  assert.equal(event.path,"/a/b");
  assert.equal(event.tls_ciphers_sha1,"GXSPDLP4G3X+prK73a4wBuOaHRc=");
  assert.equal(eventFor(request("/%c0%ae")).path,"/%c0%ae");
});

test("frames of any size are valid Zstandard",()=>{
  for (const size of [0,1,65535,65536,65537,200000]) {
    const data = new Uint8Array(size).map((_,i)=>i*7);
    assert(Buffer.from(data).equals(zstdDecompressSync(frame(data))),String(size));
  }
});

test("a burst becomes one upload, and a session ends with its answer",async()=>{
  const calls=[];
  const send=async(url,options)=>{
    calls.push({url,options,lines:zstdDecompressSync(options.body).toString().trim().split("\n").map(l=>JSON.parse(l))});
    return Response.json({stop:calls.length===2});
  };
  const source = await sourceId(env,"198.51.100.7");
  assert.match(source,/^[a-f0-9]{32}$/);
  assert.notEqual(source,await sourceId({AOF_API_KEY:"aof_"+"b".repeat(64)},"198.51.100.7"));
  await Promise.all(Array.from({length:300},()=>observe(env,source,[eventFor(request())],send)));
  assert.equal(calls.length,1);
  assert.equal(calls[0].lines.length,256);
  assert.match(calls[0].url,new RegExp("^https://fingerprint\\.aoftracker\\.org/v1/sessions/"+source+"\\.[0-9]+/events$"));
  assert.equal(calls[0].options.headers.Authorization,"Bearer "+env.AOF_API_KEY);
  assert(!JSON.stringify(calls[0].lines).includes("198.51.100.7"));
  await observe(env,source,[eventFor(request())],send);
  await observe(env,source,[eventFor(request())],send);
  assert.equal(calls.length,2);
  // A failed upload never reaches the visitor.
  await observe(env,"f".repeat(32),[eventFor(request())],async()=>{ throw new Error("offline"); });
});
