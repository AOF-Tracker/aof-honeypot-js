import { test } from "node:test";
import assert from "node:assert/strict";
import { zstdDecompressSync } from "node:zlib";
import { build } from "esbuild";

const { outputFiles:[{text}] } = await build({entryPoints:["worker/site.js"],bundle:true,format:"esm",write:false,loader:{".txt":"text"}});
const { remember, touched, remembered } = await import("data:text/javascript;base64,"+Buffer.from(text).toString("base64"));
const env = {AOF_API_KEY:"aof_"+"a".repeat(64)};
const request = path => new Request("https://shop.example"+path);
const never = () => assert.fail("sent");

test("what is remembered stays within the memory of a Worker",async()=>{
  let now = Date.now();
  const crowd = async(from,to,each)=>{
    for (let i=from; i<to; i++) for (let j=0; j<each; j++) await remember(request("/"+j),env,"10.0."+(i>>8)+"."+(i&255),now,never);
  };
  await crowd(0,10,100);
  assert.deepEqual(remembered(),{addresses:10,requests:640});
  await crowd(0,3000,1);
  assert.equal(remembered().addresses,2048);
  await crowd(3000,3600,64);
  assert(remembered().requests<=16_384 && remembered().requests>16_000,JSON.stringify(remembered()));

  // The address seen last is still complete, and is counted out once sent.
  const before = remembered().requests;
  let lines;
  await touched(env,"10.0.14.15",now,async(_,{body})=>{
    lines = zstdDecompressSync(body).toString().trim().split("\n");
    return Response.json({stop:false});
  });
  assert.equal(lines.length,64);
  // One more address made room for this one, as the table was full.
  assert.equal(remembered().requests,before-128);

  // Visitors who left are forgotten as soon as anyone else arrives.
  now += 300_001;
  await remember(request("/"),env,"192.0.2.1",now,never);
  assert.deepEqual(remembered(),{addresses:1,requests:1});
});
