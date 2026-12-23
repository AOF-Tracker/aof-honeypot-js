// Exercise the actual Wrangler bundle. Miniflare captures every outbound request.
import { Miniflare, Response, convertV4MiniflareOptions } from "miniflare";
import { readFileSync, readdirSync } from "node:fs";
import assert from "node:assert/strict";
import { setTimeout as pause } from "node:timers/promises";
import { randomBytes } from "node:crypto";

const folder = "dist/worker/";
const key = "aof_"+randomBytes(32).toString("hex");
const posts = [];
const build=mode=>new Miniflare(convertV4MiniflareOptions({
  cf:false, workers:[{name:"sensor",modulesRoot: folder, compatibilityDate:"2026-06-01",
  modules:[{type:"ESModule",path:folder+"worker.js"},
    ...readdirSync(folder).filter(f=>f.endsWith("-client.txt"))
      .map(f=>({type:"Text",path:folder+f}))],
  durableObjects:{PAGES:{className:"PageSensor",useSQLite:true}},
  bindings:{AOF_MODE:mode,AOF_EXCLUDE_CIDRS:"8.8.8.0/24",AOF_API_KEY:key,AOF_ORIGIN:"https://shop.example"},
  outboundService:async req=>{
    posts.push({method:req.method,url:req.url,auth:req.headers.get("authorization"),body:await req.json()});
    return new Response("{}",{status:202});
  }
  }]
}));
let mf=build("live");
const ip = "1.1.1.1"; // Synthetic metadata only. No request goes to this address.
async function request(path,status=200,method="GET",peer=ip,extra={},body){
  const res = await mf.dispatchFetch("https://shop.example"+path,{
    method,body,headers:{"CF-Connecting-IP":peer,"X-Real-IP":"8.8.8.8",...extra}
  });
  const text = await res.text();
  assert.equal(res.status,status,path+" "+text.slice(0,100));
  assert(!text.includes(key) && !text.includes("escalated") && !text.includes("hunt-only"));
  return text;
}

async function read(peer,headers={}) {
  const h={...headers,"X-Page-Event":"1"};
  const {link,runtime}=JSON.parse(await request("/_signals/open",200,"POST",peer,h));
  const path="/_signals/links/"+link;
  await request(path,204,"HEAD",peer,h);
  await request(path,204,"GET",peer,{...h,Purpose:"prefetch"});
  const {manifest}=JSON.parse(await request(path,200,"GET",peer,h));
  await request(manifest,404,"GET","9.9.9.10",h);
  const {record}=JSON.parse(await request(manifest,200,"GET",peer,h));
  await request(manifest,200,"GET",peer,h);
  const code=await request(runtime,200,"GET",peer,h);
  assert.match(record,/^[a-f0-9]{64}$/);
  const token=code.match(/const t="([\w.-]+)"/)[1];
  const preview=code.match(/fetch\("(\/[^"]*preview\/[^"]+)"/)[1];
  return {h,token,record,preview};
}
async function exercise(peer,headers,finish=true) {
  const {h,token,record,preview}=await read(peer,headers);
  const auth={...h,"X-Catalog-Token":token};
  await request(preview,403,"POST",peer,{...h,"X-Catalog-Token":"invalid"});
  const next=JSON.parse(await request(preview,200,"POST",peer,auth));
  assert.equal(next.access,"operator-only");
  if(!finish) return;
  // Concurrent and repeated submissions must yield a single decision.
  await Promise.all([1,2,3].map(()=>request(next.export,403,"POST",peer,{...auth,"X-Record-ID":record})));
}
const rewrite=(token,change)=>{
  const [head,body,signature]=token.split(".");
  const claims={...JSON.parse(Buffer.from(body,"base64url")),...change};
  return [head,Buffer.from(JSON.stringify(claims)).toString("base64url"),signature].join(".");
};
// The same table of behavior as TestEvidence in the Go collector.
async function placements() {
  const cases={
    "1.0.0.1":async({token,preview},peer)=>request(preview,403,"POST",peer,{"X-Catalog-Token":rewrite(token,{scope:"admin"})}),
    "1.0.0.2":async({token},peer)=>request("/_signals/admin",404,"GET",peer,{Authorization:"Bearer "+token}),
    "1.0.0.3":async({token},peer)=>request("/_signals/records?token="+token,404,"GET",peer),
    "1.0.0.4":async({token},peer)=>request("/_signals/login",404,"POST",peer,{"Content-Type":"application/json"},JSON.stringify({token})),
    "1.0.0.5":async({record,preview},peer)=>request(preview+"?id="+record+"'%20OR%20'1'='1",405,"GET",peer),
  };
  for(const [peer,run] of Object.entries(cases)) await run(await read(peer),peer);
  const quiet={
    "1.0.0.21":async({token,preview},peer)=>request(preview,200,"POST",peer,{"X-Catalog-Token":token.slice(0,-7)}),
    "1.0.0.22":async({preview},peer)=>request(preview,403,"POST",peer,{},"<script>alert(1)</script>"),
    "1.0.0.23":async({token},peer)=>request("/_signals/runtime/"+token,404,"GET",peer),
    "1.0.0.24":async({token,preview})=>request(preview,404,"POST","1.0.0.25",{"X-Catalog-Token":rewrite(token,{scope:"admin"})}),
    "1.0.0.26":async({token},peer)=>request("/_signals/admin",404,"GET",peer,{Cookie:"a="+token,Referer:"https://shop.example/?"+token}),
    "1.0.0.27":async(_,peer)=>request("/_signals/admin",404,"GET",peer,{Authorization:"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefgh"}),
  };
  for(const [peer,run] of Object.entries(quiet)) await run(await read(peer),peer);
  await request("/_signals/open?x=1",404,"POST",ip,{"X-Page-Event":"1"});
  await request("/_signals/open",413,"POST",ip,{"X-Page-Event":"1"},"private");
}
try {
  assert.equal(await request("/_signals/v1.js"),readFileSync("client.min.js","utf8"));
  await request("/",404);
  await request("/_signals/open",403,"POST");
  await request("/_signals/open",403,"POST",ip,{"X-Page-Event":"1",Origin:"https://other.example"});
  const x=JSON.parse(await request("/_signals/open",200,"POST",ip,{"X-Page-Event":"1"}));
  for(const k of ["misses","activity"])await request("/_signals/"+k+"/"+x[k],204,"POST",ip,{"X-Page-Event":"1"});
  await exercise("9.9.9.9",{"User-Agent":"private-agent/1.0"},false);
  await exercise("157.55.39.1",{"User-Agent":"Mozilla/5.0"});
  await exercise("8.8.4.4",{"cf-worker":"fixture.example"});
  await pause(80);
  assert.equal(posts.length,0);
  await exercise(ip,{"User-Agent":"private-agent/1.0"});
  for(let i=0;i<50 && !posts.length;i++) await pause(20);
  assert.equal(posts.length,1);
  await mf.dispose();
  mf=build("shadow");
  await exercise(ip,{"User-Agent":"Mozilla/5.0"});
  await exercise("8.8.8.8",{});
  await placements();
  await pause(80);
  assert.equal(posts.length,1);
  const post=posts[0];
  assert.equal(post.method,"POST");
  assert.equal(post.url,"https://aoftracker.org/api/v1/reports");
  assert(post.auth==="Bearer "+key);
  const {observed_at,sensor_token,...report}=post.body.reports[0];
  assert.match(sensor_token,/^[a-f0-9]{64}$/);
  assert(Number.isFinite(Date.parse(observed_at)));
  assert.deepEqual(report,{type:"ipv4",value:ip,confidence:90,framework:"AOF",tags:["hunt-only","behavioral","aof-js"]});
  console.log("Verified joined evidence, exclusions, shadow mode, privacy and replay suppression with intercepted fetch.");
} finally { await mf.dispose(); }
