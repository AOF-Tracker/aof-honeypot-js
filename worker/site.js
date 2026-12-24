// Used when the Worker runs on a whole site: adds the tag to its pages, and
// remembers recent requests so that a framework can be named once its address
// has used a decoy. Every other visitor's requests are forgotten.
import tag from "./tag.txt";
import { eventFor, observe, sourceId } from "./fingerprint.js";

const keep = 300_000;   // since an address was last seen
const each = 64;        // requests remembered per address
const addresses = 2048;
const all = 16_384;     // requests remembered in total, about 30 MB of the 128 MB limit
const recent = new Map();
let count = 0;

function forget(ip) {
  count -= recent.get(ip)?.events.length ?? 0;
  recent.delete(ip);
}

function entry(ip, now) {
  let seen = recent.get(ip);
  if (seen && now-seen.last > keep) { forget(ip); seen = undefined; }
  recent.delete(ip);    // Reinsert, so the oldest address is always first.
  seen ??= {events:[], touched:false};
  seen.last = now;
  recent.set(ip, seen);
  for (const [old, {last}] of recent) {
    if (old===ip || (now-last <= keep && recent.size <= addresses && count < all)) break;
    forget(old);
  }
  return seen;
}

// For tests.
export const remembered = () => ({addresses:recent.size, requests:count});

// Nothing leaves this Worker's memory until touched() is called for the address.
export async function remember(request, env, ip, now = Date.now(), send = fetch) {
  const seen = entry(ip, now);
  const event = eventFor(request, now);
  if (seen.touched) return observe(env, await sourceId(env, ip), [event], send);
  if (seen.events.push(event) > each) seen.events.shift();
  else count++;
}

export async function touched(env, ip, now = Date.now(), send = fetch) {
  const seen = entry(ip, now);
  seen.touched = true;
  const events = seen.events;
  count -= events.length;
  seen.events = [];
  if (events.length) await observe(env, await sourceId(env, ip), events, send);
}

export function eligible(request, url) {
  if (request.method!=="GET" || url.protocol!=="https:" || url.port) return false;
  if (request.headers.has("Range") || request.headers.has("Upgrade")) return false;
  if (/^\/(?:api|_signals|cdn-cgi|\.well-known)(?:\/|$)/.test(url.pathname)) return false;
  const dest = request.headers.get("Sec-Fetch-Dest");
  return !dest || dest==="document" || dest==="iframe";
}

export function page(response) {
  const h = response.headers;
  return response.status===200 && Boolean(response.body) && /^text\/html(?:\s*;|$)/i.test(h.get("Content-Type") ?? "") &&
    !/attachment/i.test(h.get("Content-Disposition") ?? "") && !/\bno-transform\b/i.test(h.get("Cache-Control") ?? "") &&
    !h.has("Content-Range");
}

export async function serve(request, url) {
  const original = await fetch(request);
  if (!eligible(request, url) || !page(original)) return original;
  let installed = false;
  const result = new HTMLRewriter()
    .on("script[src]", {element(el) {
      const src = el.getAttribute("src");
      if (src==="/_signals/v1.js" || src===url.origin+"/_signals/v1.js") installed = true;
    }})
    .on("body", {element(el) {
      el.onEndTag(end => {
        if (!installed) end.before(tag.trim(), {html:true});
        installed = true;
      });
    }}).transform(original);
  // The page is no longer the bytes these describe.
  for (const name of ["Content-Length","ETag","Last-Modified","Content-MD5","Content-Digest","Digest"]) result.headers.delete(name);
  return result;
}
