// The Worker in front of a whole site. Miniflare plays the site and both APIs.
import { Miniflare, Response, convertV4MiniflareOptions } from "miniflare";
import { readFileSync, readdirSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { setTimeout as pause } from "node:timers/promises";
import { zstdDecompressSync } from "node:zlib";
import assert from "node:assert/strict";

const folder="dist/worker/", key="aof_"+randomBytes(32).toString("hex");
const tag=readFileSync("worker/tag.txt","utf8").trim();
const html=(body,headers={})=>new Response("<html><body>"+body+"</body></html>",{headers:{"Content-Type":"text/html; charset=utf-8",ETag:'"x"',"Content-Security-Policy":"default-src 'self'",...headers}});
const uploads=[], reports=[], seen=[];
const build=mode=>new Miniflare(convertV4MiniflareOptions({cf:false,workers:[{name:"sensor",modulesRoot:folder,compatibilityDate:"2026-06-01",
  modules:[{type:"ESModule",path:folder+"worker.js"},...readdirSync(folder).filter(f=>f.endsWith(".txt")).map(f=>({type:"Text",path:folder+f}))],
  durableObjects:{PAGES:{className:"PageSensor",useSQLite:true}},
  bindings:{AOF_MODE:mode,AOF_API_KEY:key,AOF_INJECT:"1",AOF_ORIGIN:"https://shop.example"},
  outboundService:async req=>{
    const url=new URL(req.url);
    if(url.host==="fingerprint.aoftracker.org"){
      uploads.push({id:url.pathname.split("/")[3],events:zstdDecompressSync(Buffer.from(await req.arrayBuffer())).toString().trim().split("\n").map(l=>JSON.parse(l))});
      return Response.json({stop:false});
    }
    if(url.host==="aoftracker.org"){ reports.push(...(await req.json()).reports); return new Response("{}",{status:202}); }
    assert.equal(url.host,"shop.example");
    seen.push(req.method+" "+url.pathname+url.search);
    if(url.pathname==="/data.json") return Response.json({ok:true},{headers:{ETag:'"d"'}});
    if(url.pathname==="/tagged") return html("one"+tag);
    if(url.pathname==="/fixed") return html("two",{"Cache-Control":"no-transform"});
    if(url.pathname==="/missing") return new Response("<body>none</body>",{status:404,headers:{"Content-Type":"text/html"}});
    if(url.pathname==="/form") return new Response(req.method+":"+await req.text());
    return html("home");
  }}]}));
let mf=build("live");
const get=(path,peer,init={})=>mf.dispatchFetch("https://shop.example"+path,{...init,headers:{"CF-Connecting-IP":peer,"User-Agent":"agent/1.0",...init.headers}});
const text=async(...a)=>(await get(...a)).text();
try {
  const visitor="1.1.1.2", agent="1.1.1.3";
  const home=await get("/",visitor);
  assert.equal(home.headers.get("etag"),null);
  assert.equal(home.headers.get("content-security-policy"),"default-src 'self'");
  assert.equal(await home.text(),"<html><body>home"+tag+"</body></html>");
  assert.equal((await text("/tagged",visitor)).split(tag).length,2);
  assert(!(await text("/fixed",visitor)).includes(tag));
  assert(!(await text("/",visitor,{headers:{"Sec-Fetch-Dest":"empty"}})).includes(tag));
  const missing=await get("/missing",visitor);
  assert.equal(missing.status,404);
  assert.equal(await missing.text(),"<body>none</body>");
  const data=await get("/data.json",visitor);
  assert.equal(data.headers.get("etag"),'"d"');
  assert.deepEqual(await data.json(),{ok:true});
  assert.equal(await text("/form?a=1",visitor,{method:"POST",body:"hello"}),"POST:hello");
  assert(seen.includes("POST /form?a=1"));

  // An ordinary visitor loads the page, runs the tag and clicks. Nothing leaves.
  const page={"X-Page-Event":"1"};
  const own=await (await get("/_signals/open",visitor,{method:"POST",headers:page})).json();
  assert.equal((await get("/_signals/v1.js",visitor)).status,200);
  assert.equal((await get("/_signals/activity/"+own.activity,visitor,{method:"POST",headers:page})).status,204);
  await pause(1500);
  assert.equal(uploads.length,0);

  // An agent does the same, then follows the decoy to the end.
  for(let i=0;i<70;i++) await text("/page/"+i,agent);
  const {link}=await (await get("/_signals/open",agent,{method:"POST",headers:page})).json();
  assert.equal(uploads.length,0);
  const {manifest}=await (await get("/_signals/links/"+link,agent)).json();
  const {record}=await (await get(manifest,agent)).json();
  await get("/_signals/records?id="+record+"&q='%20OR%20'1'='1",agent);
  await text("/after",agent);
  await pause(1500);
  const events=uploads.flatMap(u=>u.events);
  assert.equal(new Set(uploads.map(u=>u.id)).size,1);
  const paths=events.map(e=>e.path);
  assert(paths.includes("/page/69") && paths.includes("/after") && !paths.includes("/page/0"),"the last 64 requests and what follows");
  assert(events.every(e=>e.headers["user-agent"][0]==="agent/1.0" && !("cf-connecting-ip" in e && e.headers["cf-connecting-ip"].length)));
  assert(!JSON.stringify(uploads).includes(agent) && !JSON.stringify(uploads).includes(visitor) && !JSON.stringify(uploads).includes("1'='1"));
  assert.equal(reports.length,1);
  assert.equal(reports[0].value,agent);
  assert.equal(reports[0].source_id,uploads[0].id.split(".")[0]);
  await mf.dispose();

  // Shadow mode still adds the tag and sends nothing.
  uploads.length=reports.length=0;
  mf=build("shadow");
  assert((await text("/",agent)).includes(tag));
  const quiet=await (await get("/_signals/open",agent,{method:"POST",headers:page})).json();
  await get("/_signals/links/"+quiet.link,agent);
  await pause(1500);
  assert.equal(uploads.length+reports.length,0);
  console.log("Verified tag injection, untouched responses, visitor privacy, named sources and shadow mode.");
} finally { await mf.dispose(); }
