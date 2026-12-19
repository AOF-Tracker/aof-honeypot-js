// Exercise the actual Wrangler bundle. Miniflare captures every outbound request.
import { Miniflare, Response, convertV4MiniflareOptions } from "miniflare";
import { readFileSync, readdirSync } from "node:fs";
import assert from "node:assert/strict";
import { setTimeout as pause } from "node:timers/promises";
import { randomBytes } from "node:crypto";

const folder = "dist/worker/";
const key = "aof_"+randomBytes(32).toString("hex");
const posts = [];
const mf = new Miniflare(convertV4MiniflareOptions({
  cf:false, workers:[{name:"sensor",modulesRoot: folder, compatibilityDate:"2026-06-01",
  modules:[{type:"ESModule",path:folder+"worker.js"},
    ...readdirSync(folder).filter(f=>f.endsWith("-client.txt"))
      .map(f=>({type:"Text",path:folder+f}))],
  durableObjects:{PAGES:{className:"PageSensor",useSQLite:true}},
  bindings:{AOF_API_KEY:key,AOF_ORIGIN:"https://shop.example"},
  outboundService:async req=>{
    posts.push({method:req.method,url:req.url,auth:req.headers.get("authorization"),body:await req.json()});
    return new Response("{}",{status:202});
  }
  }]
}));
const ip = "1.1.1.1"; // Synthetic metadata only. No request goes to this address.
async function request(path,status=200,method="GET",peer=ip,extra={}){
  const res = await mf.dispatchFetch("https://shop.example"+path,{
    method,headers:{"CF-Connecting-IP":peer,"X-Real-IP":"8.8.8.8",...extra}
  });
  const text = await res.text();
  assert.equal(res.status,status,path+" "+text.slice(0,100));
  assert(!text.includes(key) && !text.includes("escalated") && !text.includes("hunt-only"));
  return text;
}

try {
  const root="/_signals/";
  assert.equal(await request(root+"v1.js"),readFileSync("client.min.js","utf8"));
  await request("/",404);
  await request(root+"open",403,"POST");
  await request(root+"open",403,"POST",ip,{"X-Page-Event":"1",Origin:"https://other.example"});
  const open=async()=>JSON.parse(await request(root+"open",200,"POST",ip,{"X-Page-Event":"1"}));
  const {link,misses,activity}=await open();
  assert.match(link,/^[a-f0-9]{64}$/);
  for(const path of ["misses/"+misses,"activity/"+activity]){
    await request(root+path,204,"POST",ip,{"X-Page-Event":"1"});
  }
  const ref=root+"links/"+link;
  await request(ref,204,"HEAD");
  await request(ref,204,"GET",ip,{Purpose:"prefetch"});
  const {manifest}=JSON.parse(await request(ref));
  await request(manifest,200,"GET","8.8.8.8");
  await request(manifest);
  const next=await open();
  const second=JSON.parse(await request(root+"links/"+next.link));
  assert.equal(posts.length,0);
  await request(second.manifest);
  await request(second.manifest);
  for(let i=0;i<50 && !posts.length;i++) await pause(20);
  assert.equal(posts.length,1);
  const post=posts[0];
  assert.equal(post.method,"POST");
  assert.equal(post.url,"https://aoftracker.org/api/v1/reports");
  assert(post.auth==="Bearer "+key);
  const {observed_at,sensor_token,...report}=post.body.reports[0];
  assert.match(sensor_token,/^[a-f0-9]{64}$/);
  assert(Number.isFinite(Date.parse(observed_at)));
  assert.deepEqual(report,{type:"ipv4",value:ip,confidence:70,framework:"AOF",tags:["hunt-only","behavioral","aof-js"]});
  console.log("Verified first-alert submission, privacy and replay suppression with intercepted fetch.");
} finally { await mf.dispose(); }
