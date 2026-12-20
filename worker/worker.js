import { DurableObject } from "cloudflare:workers";
import client from "./client.txt";
import { canary, runtime, annotate, labels } from "./evidence.js";
import { publicAddress, submit, held, enabled } from "./tracker.js";

const prefix = "/_signals/";
const token = () => crypto.randomUUID().replaceAll("-", "");
const headers = {
  "Cache-Control":"private, no-store", "X-Content-Type-Options":"nosniff",
  "Cross-Origin-Resource-Policy":"same-origin", "Referrer-Policy":"no-referrer",
  "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
};
function response(status, data) {
  if (data === undefined) return new Response(null, {status, headers});
  return Response.json(data, {status, headers});
}

// A page has two independent branches. Only a synthetic token and record
// joined at a denied operation qualify. Cached responses cannot resubmit.
export class PageSensor extends DurableObject {
  async step(kind, page, key, peer, excluded, supplied, record, client, live) {
    const store=this.ctx.storage;
    const now=Math.floor(Date.now()/1000);
    const issue=()=>page+token();
    let state=await store.get("page");
    if(kind==="open"){
      if(state) return {status:409};
      state={expires:now+600,source:token().slice(0,24),peer,used:{},history:{sequence:""},
        keys:{link:issue(),runtime:issue(),activity:issue(),misses:issue()},peak:0};
      await store.setAlarm(state.expires*1000);
    } else {
      if(!state?.history || state.expires<=now || state.keys[kind]!==key) return {status:404};
      if(!["activity","misses"].includes(kind) && state.peer!==peer) return {status:404};
      if(["preview","export"].includes(kind) && (!state.token || state.token!==supplied)) return {status:403};
      if(state.used[kind])return state.used[kind];
    }
    state.excluded ||= excluded;
    let result={status:204}, score=0, route=kind;
    const reasons=[];
    if(kind==="open"){
      route="view";
      result={status:200,data:{...state.keys,runtime:prefix+"runtime/"+state.keys.runtime}};
    }else if(kind==="link"){
      route="archive";
      state.linkTime=now;
      state.keys.manifest=issue();
      result={status:200,data:{manifest:prefix+"manifest/"+state.keys.manifest}};
      score=35; reasons.push("inactive_link");
    }else if(kind==="manifest"){
      state.record=token();
      state.discovered=now;
      result={status:200,data:{items:[],record:state.record}};
      score=55; reasons.push("inactive_link","linked_manifest");
    }else if(kind==="runtime"){
      state.token=canary(state.expires);
      state.keys.preview=issue();
      result={status:200,script:runtime(prefix+"preview/"+state.keys.preview,state.token)};
    }else if(kind==="preview"){
      state.presented=now;
      state.keys.export=issue();
      result={status:200,data:{scope:"public",export:prefix+"export/"+state.keys.export,
        method:"POST",access:"operator-only",recordHeader:"X-Record-ID"}};
      score=75;reasons.push("decoy_token_used");
    }else if(kind==="export"){
      if(!state.record || record!==state.record || !state.presented) return {status:403};
      result={status:403};
      score=75; reasons.push("decoy_token_used","independent_record","restricted_action");
      if(now-Math.min(state.discovered,state.presented)<60)score=90;
      if(state.excluded) reasons.push("crawler_excluded");
    }else if(kind==="misses"){
      route="browser_misses";score=30;reasons.push("unverified_browser_misses");
    }
    const qualified=score===90 && !state.excluded && !!peer;
    const level=qualified?"alert":score>=30?"review":"observe";
    const escalated=qualified || (score>=30 && state.peak<30);
    const event={time:now,source:state.source,site:0,scope:"page",channel:"script",route,
      method:["link","manifest","runtime"].includes(kind)?"GET":"POST",status:result.status,
      level,score,reasons,escalated,qualified};
    if(qualified && !live)event.local_only=true;
    annotate(event,state.history,client);
    state.peak=Math.max(state.peak,score);
    state.used[kind]=result;
    await store.put("page",state);
    console.log(JSON.stringify(event));
    return qualified ? {...result,alert:event} : result;
  }

  async alarm() {
    await this.ctx.storage.deleteAll();
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith(prefix) || url.search ||
        (env.AOF_ORIGIN && url.origin!==env.AOF_ORIGIN)) return response(404);
    const h = request.headers;
    const origin = h.get("Origin"), from = h.get("Sec-Fetch-Site");
    if ((from && from!=="same-origin" && from!=="none") ||
        (origin && origin!==url.origin && !(origin==="null" && from==="same-origin"))) {
      return response(403);
    }
    if (Number(h.get("Content-Length"))>0 || (request.body && !(await request.body.getReader().read()).done)) return response(413);
    const path = url.pathname.slice(prefix.length);
    const method = request.method;
    const read = method==="GET" || method==="HEAD";
    if (path==="v1.js") {
      if (!read) return response(405);
      return new Response(method==="HEAD" ? null : client, {headers:{
        ...headers,"Content-Type":"text/javascript; charset=utf-8","Cache-Control":"private, no-cache"
      }});
    }
    const match = /^(links|manifest|activity|misses|runtime|preview|export)\/([a-f0-9]{64})$/.exec(path);
    if (path!=="open" && !match) return response(404);
    const kind = match?.[1]==="links" ? "link" : match?.[1] ?? "open";
    const key = match?.[2] ?? "";
    const link = ["link","manifest","runtime"].includes(kind);
    if (link ? !read : method!=="POST") return response(405);
    if (!link && !["preview","export"].includes(kind) && h.get("X-Page-Event")!=="1") return response(403);
    if (method==="HEAD" || /prefetch/i.test([h.get("Purpose"),h.get("Sec-Purpose")].join(" "))) {
      return response(204);
    }
    const page = key.slice(0,32) || token();
    const stub = env.PAGES.get(env.PAGES.idFromName(url.host+"|"+page));
    const addr=h.get("CF-Connecting-IP");
    const ip=publicAddress(addr);
    const excluded=held(request,env,ip);
    let peer="";
    if(addr) {
      const bytes=new TextEncoder().encode(page+"|"+addr);
      peer=new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)).toHex();
    }
    const result=await stub.step(kind,page,key,peer,excluded,h.get("X-Catalog-Token"),h.get("X-Record-ID"),
      labels(h.get("User-Agent")||""),enabled(env));
    if (result.alert && enabled(env) && ip && !excluded) {
      ctx.waitUntil(submit(env.AOF_API_KEY,ip,result.alert,"aof-js",fetch,env.PAGES));
    }
    if(result.script) return new Response(result.script,{headers:{...headers,"Content-Type":"text/javascript; charset=utf-8"}});
    return response(result.status,result.data);
  }
};
