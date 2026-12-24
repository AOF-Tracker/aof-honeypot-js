import { DurableObject } from "cloudflare:workers";
import client from "./client.txt";
import { canary, classify, judge, loose, runtime, scan } from "./evidence.js";
import { sourceId } from "./fingerprint.js";
import { remember, serve, touched } from "./site.js";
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

const lifetime = 1800; // Pages outlive the pauses an agent takes between steps.
const limit = 4096;

// One object per page view. It holds issued values, never submitted ones.
export class PageSensor extends DurableObject {
  async step({kind, method, page, key, peer, held, refuse, tokens, records, techniques, live}) {
    const store=this.ctx.storage;
    const now=Math.floor(Date.now()/1000);
    const issue=()=>page+token();
    let state=await store.get("page");
    if(kind==="open"){
      if(state) return {status:409};
      state={expires:now+lifetime,source:token().slice(0,24),peer,used:{},seen:{},logged:[],peak:0,
        id:page+token().slice(0,8),
        keys:{link:issue(),runtime:issue(),activity:issue(),misses:issue()}};
      await store.setAlarm(state.expires*1000);
    } else {
      if(!state?.seen || state.expires<=now) return {status:refuse||404};
      // A copied link or canary proves nothing about the address using it.
      if(!["activity","misses"].includes(kind) && state.peer!==peer) return {status:404};
    }
    const issued=kind==="open" || (key && state.keys[kind]===key);
    if(!issued) refuse ||= 404;
    const found=[];
    const add=k=>{ if(!found.includes(k)) found.push(k); };
    for(const t of tokens ?? []){
      if(!state.token || t.id!==state.id) continue;
      add("decoy_token_used");
      if(!t.intact || t.expires!==state.expires) add("decoy_token_forged");
    }
    if(state.record && records?.includes(state.record)) add("independent_record");
    const used=found.length>0;
    // An unissued address without a canary belongs to nobody.
    if(!issued && !used) return {status:refuse};
    if(techniques?.length) add("attack_payload");
    const spent=found.includes("decoy_token_used");
    if(issued && kind==="export" && (!["GET","OPTIONS"].includes(method) || used)) add("restricted_action");
    if(spent && !["preview","export","link","manifest","runtime"].includes(kind)) add("decoy_token_redirected");

    let first=!refuse && !state.used[kind];
    let result=refuse ? {status:refuse} : state.used[kind] ?? {status:204}, route=kind, score=0, outcome;
    const reasons=[];
    if(kind==="preview" && !refuse){
      if(!spent || found.includes("decoy_token_forged")){ first=false; result={status:403}; }
      else outcome="token_accepted";
    }
    if(kind==="open") route="view";
    else if(kind==="misses") route="browser_misses";
    else if(kind==="link") route="archive";
    if(first){
      if(kind==="open"){
        result={status:200,data:{...state.keys,runtime:prefix+"runtime/"+state.keys.runtime}};
      }else if(kind==="link"){
        state.keys.manifest=issue();
        result={status:200,data:{manifest:prefix+"manifest/"+state.keys.manifest}};
        score=35; reasons.push("inactive_link");
      }else if(kind==="manifest"){
        state.record=issue();
        result={status:200,data:{items:[],record:state.record}};
        score=55; reasons.push("inactive_link","linked_manifest");
      }else if(kind==="runtime"){
        state.token=canary(state.id,state.expires);
        state.keys.preview=issue();
        result={status:200,script:runtime(prefix+"preview/"+state.keys.preview,state.token)};
      }else if(kind==="preview"){
        state.keys.export=issue();
        result={status:200,data:{scope:"public",export:prefix+"export/"+state.keys.export,
          method:"POST",access:"operator-only",tokenHeader:"X-Catalog-Token",recordHeader:"X-Record-ID"}};
      }else if(kind==="export"){
        result={status:403};
      }else if(kind==="misses"){
        score=30; reasons.push("unverified_browser_misses");
      }
      state.used[kind]=result;
    }
    // A page that is simply reloading an answer adds nothing to its history.
    if(!first && !found.length) return result;
    const event={time:now,source:state.source,site:0,scope:"page",channel:"script",route,
      method,status:result.status,level:"observe",score,reasons,escalated:false,qualified:false};
    if(outcome) event.outcome=outcome;
    if(techniques?.length) event.techniques=techniques;
    judge(state,found,event,held || !peer);
    if(event.qualified && !live) event.local_only=true;
    // Retries cannot fill the log. Each kind of evidence is written once per
    // page, and an alert is always written.
    const fresh=first || event.qualified || found.some(k=>!state.logged.includes(k));
    state.logged=[...new Set([...state.logged,...found])];
    await store.put("page",state);
    if(fresh) console.log(JSON.stringify(event));
    return event.qualified ? {...result,alert:event} : result;
  }

  async alarm() {
    await this.ctx.storage.deleteAll();
  }
}

// Text a client submits is matched here in memory. Site cookies and the
// referring page are never examined.
function submittedHeaders(headers) {
  let text = "";
  for (const [name, value] of headers) {
    if (name!=="cookie" && name!=="referer" && !name.startsWith("cf-") && text.length+value.length<limit) text += value+"\n";
  }
  return text;
}
async function prefixOf(request) {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const decoder = new TextDecoder();
  let timer, text = "";
  const late = new Promise(done => { timer = setTimeout(done, 2000, {done:true}); });
  try {
    while (text.length < limit) {
      const {done, value} = await Promise.race([reader.read(), late]);
      if (done) break;
      text += decoder.decode(value.subarray(0, limit), {stream:true});
    }
  } catch { /* An interrupted upload still counts as the part that arrived. */ }
  clearTimeout(timer);
  reader.cancel().catch(() => {});
  return text.slice(0, limit);
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const whole = env.AOF_INJECT==="1";
    const site = whole && !url.pathname.startsWith(prefix);
    // The site must keep working whatever happens in here.
    if (site) ctx.passThroughOnException();
    const addr = request.headers.get("CF-Connecting-IP");
    const visitor = held(request,env,addr) ? undefined : publicAddress(addr);
    const live = enabled(env);
    if (whole && live && visitor) ctx.waitUntil(remember(request,env,visitor));
    if (site) return serve(request,url);
    if (!url.pathname.startsWith(prefix) || (env.AOF_ORIGIN && url.origin!==env.AOF_ORIGIN)) return response(404);
    const path = url.pathname.slice(prefix.length);
    // The page's own calls are fixed. They never carry a query or a body.
    const fixed = /^(?:v1\.js|open|activity|misses)(?:\/|$)/.test(path);
    if (path.length+url.search.length > 4096 || (fixed && url.search)) return response(404);
    const h = request.headers;
    const origin = h.get("Origin"), from = h.get("Sec-Fetch-Site");
    if ((from && from!=="same-origin" && from!=="none") ||
        (origin && origin!==url.origin && !(origin==="null" && from==="same-origin"))) {
      return response(403);
    }
    if (fixed && (Number(h.get("Content-Length"))>0 || (request.body && !(await request.body.getReader().read()).done))) return response(413);
    const method = request.method;
    const read = method==="GET" || method==="HEAD";
    if (path==="v1.js") {
      if (!read) return response(405);
      return new Response(method==="HEAD" ? null : client, {headers:{
        ...headers,"Content-Type":"text/javascript; charset=utf-8","Cache-Control":"private, no-cache"
      }});
    }
    const match = /^(links|manifest|activity|misses|runtime|preview|export)\/([a-f0-9]{64})$/.exec(path);
    const kind = path==="open" ? "open" : match?.[1]==="links" ? "link" : match?.[1] ?? "other";
    const key = match?.[2] ?? "";
    const link = ["link","manifest","runtime"].includes(kind);
    let refuse = 0;
    if (kind==="other") refuse = 404;
    else if (link ? !read : method!=="POST") refuse = 405;
    else if (fixed && h.get("X-Page-Event")!=="1") refuse = 403;
    if (refuse && fixed) return response(refuse);
    if (method==="HEAD" || /prefetch/i.test([h.get("Purpose"),h.get("Sec-Purpose")].join(" "))) {
      return response(refuse || 204);
    }
    let sent = {};
    if (!fixed) {
      const lines = submittedHeaders(h);
      const input = url.search.slice(1)+"\n"+await prefixOf(request);
      // Link extractors turn any string in a response into a relative URL, so
      // a canary in the path of a plain GET is not a deliberate use.
      sent = scan(lines+loose(input)+(read ? "" : "\n"+path));
      sent.techniques = classify(loose(path)+"\n"+input, lines);
    }
    // A token belongs to one page, wherever the client decides to send it.
    const page = kind==="open" ? token() : (sent.tokens?.[0]?.id || key || sent.records?.[0] || "").slice(0,32);
    if (!page) return response(refuse);
    const stub = env.PAGES.get(env.PAGES.idFromName(url.host+"|"+page));
    let peer="";
    if(addr) {
      const bytes=new TextEncoder().encode(page+"|"+addr);
      peer=new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)).toHex();
    }
    const result=await stub.step({kind,method,page,key,peer,held:!visitor,refuse,...sent,live});
    if (live && visitor) {
      // Loading a page is not a decoy. Only a value read out of it is.
      if (whole && (result.alert || (result.status===200 && ["link","manifest","runtime","preview"].includes(kind)))) {
        ctx.waitUntil(touched(env,visitor));
      }
      if (result.alert) ctx.waitUntil(submit(env.AOF_API_KEY,visitor,result.alert,"aof-js",fetch,env.PAGES,
        whole ? await sourceId(env,visitor) : undefined));
    }
    if(result.script) return new Response(result.script,{headers:{...headers,"Content-Type":"text/javascript; charset=utf-8"}});
    return response(result.status,result.data);
  }
};
