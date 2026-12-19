import { DurableObject } from "cloudflare:workers";
import client from "./client.txt";
import { publicAddress, submit } from "./tracker.js";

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

// One object per random page. Only a salted digest links the two resources.
// The page ID is the first half of each token and the second half is independent.
export class PageSensor extends DurableObject {
  async step(kind, page, key, peer) {
    const store = this.ctx.storage;
    const now = Math.floor(Date.now()/1000);
    let state = await store.get("page");
    const issue = () => page + token();
    if (kind === "open") {
      if (state) return {status:409};
      state = {expires:now+600, source:token().slice(0,24), used:{},
        keys:{link:issue(), activity:issue(), misses:issue()}, peak:0};
      await store.setAlarm(state.expires*1000);
    } else {
      if (!state || state.expires <= now || state.keys[kind] !== key) return {status:404};
      if (state.used[kind]) return state.used[kind];
    }
    let result = {status:204};
    let score = 0;
    let route = kind;
    let reasons = [];
    if (kind === "open") {
      route = "view";
      result = {status:200, data:{...state.keys}};
    } else if (kind === "link") {
      state.linkTime = now;
      state.peer = peer;
      state.keys.manifest = issue();
      result = {status:200, data:{manifest:prefix+"manifest/"+state.keys.manifest}};
      route = "archive";
    } else if (kind === "manifest") {
      state.manifestTime = now;
      result = {status:200, data:{items:[]}};
    } else if (kind === "misses") {
      route = "browser_misses";
      reasons.push("unverified_browser_misses");
    }
    if (now-state.linkTime < 60) reasons.push("inactive_link");
    if (now-state.manifestTime < 60) reasons.push("linked_manifest");
    score = Math.max(kind==="misses" ? 30 : 0,
      (now-state.linkTime < 60 ? 35 : 0) + (now-state.manifestTime < 60 ? 35 : 0));
    const level = score >= 60 ? "alert" : score >= 30 ? "review" : "observe";
    const escalated = (score>=60 && state.peak<60) || (score>=30 && state.peak<30);
    const event = {time:now,source:state.source,site:0,scope:"page",channel:"script",
      route,method:kind==="link"||kind==="manifest" ? "GET":"POST",
      status:result.status,level,score,reasons,escalated};
    state.peak = Math.max(state.peak,score);
    state.used[kind] = result;
    await store.put("page",state);
    console.log(JSON.stringify(event));
    if (kind==="manifest" && escalated && level==="alert" && peer && peer===state.peer) {
      return {...result, alert:event};
    }
    return result;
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
    const match = /^(links|manifest|activity|misses)\/([a-f0-9]{64})$/.exec(path);
    if (path!=="open" && !match) return response(404);
    const kind = match?.[1]==="links" ? "link" : match?.[1] ?? "open";
    const key = match?.[2] ?? "";
    const link = kind==="link" || kind==="manifest";
    if (link ? !read : method!=="POST") return response(405);
    if (!link && h.get("X-Page-Event")!=="1") return response(403);
    if (method==="HEAD" || /prefetch/i.test([h.get("Purpose"),h.get("Sec-Purpose")].join(" "))) {
      return response(204);
    }
    const page = key.slice(0,32) || token();
    const stub = env.PAGES.get(env.PAGES.idFromName(url.host+"|"+page));
    const ip = link && env.AOF_API_KEY && !h.has("cf-worker")
      ? publicAddress(h.get("CF-Connecting-IP")) : undefined;
    let peer = "";
    if (ip) {
      const bytes = new TextEncoder().encode(page+"|"+ip);
      peer = new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)).toHex();
    }
    const result = await stub.step(kind,page,key,peer);
    if (result.alert) ctx.waitUntil(submit(env.AOF_API_KEY,ip,result.alert,"aof-js", fetch, env.PAGES));
    return response(result.status,result.data);
  }
};
