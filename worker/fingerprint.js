// Sends a filtered summary of observed requests to the AOF fingerprint API,
// which names the attack framework behind them. Best effort: it never delays or
// changes a response. No address, query string, cookie, credential or body leaves.
const endpoint = "https://fingerprint.aoftracker.org/v1/sessions";
const values = new Set(["user-agent","accept","accept-encoding","accept-language",
  "content-type","sec-fetch-mode","sec-fetch-dest"]);
const span = 300_000;   // one session
const pause = 1000;     // gather a burst into one upload
const batch = 256;      // events held per upload
const total = 2000;     // events per session, far more than a verdict needs
const sessions = new Map();

const hex = bytes => Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2,"0")).join("");

// Fingerprinting follows reporting: no key or shadow mode means nothing is sent.
export function fingerprinting(env) {
  return /^aof_[a-f0-9]{64}$/i.test(env.AOF_API_KEY ?? "") && (env.AOF_MODE===undefined || env.AOF_MODE==="live") &&
    !/^(?:false|0|no|off)$/i.test(String(env.AOF_FINGERPRINT_ENABLED ?? "").trim());
}

// Identifies one address to this installation only. Reports carry the same ID,
// which is how a name reaches the indicator it belongs to.
export async function sourceId(env, ip) {
  if (!ip || !fingerprinting(env)) return;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.AOF_API_KEY),
    {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode("aof-source|"+ip))).slice(0,32);
}

export function eventFor(request, now = Date.now()) {
  const url = new URL(request.url);
  const headers = {};
  for (const [name, value] of request.headers) headers[name] = values.has(name) ? [value.slice(0,512)] : [];
  // Cloudflare rewrites this one before the Worker sees it.
  if (request.cf?.clientAcceptEncoding) headers["accept-encoding"] = [request.cf.clientAcceptEncoding.slice(0,512)];
  let path;
  try { path = decodeURIComponent(url.pathname); } catch { path = url.pathname; }
  return {kind:"http_request", ts:now/1000, target:url.host, method:request.method, path:path.slice(0,1024),
    headers, tls_ciphers_sha1:request.cf?.tlsClientCiphersSha1 || undefined};
}

// A valid Zstandard frame of uncompressed blocks. Workers have no encoder.
export function frame(data) {
  const blocks = Math.max(1, Math.ceil(data.length/65536));
  const out = new Uint8Array(9+data.length+3*blocks);
  out.set([0x28,0xb5,0x2f,0xfd,0xa0]);
  new DataView(out.buffer).setUint32(5, data.length, true);
  for (let i=0, at=9; i<blocks; i++) {
    const part = data.subarray(i*65536,(i+1)*65536);
    const header = part.length<<3 | (i===blocks-1 ? 1 : 0);
    out.set([header&255, header>>>8&255, header>>>16&255], at);
    out.set(part, at+3);
    at += part.length+3;
  }
  return out;
}

async function flush(id, session, env, send) {
  await new Promise(done => setTimeout(done, pause));
  const events = session.pending;
  session.pending = [];
  session.sent += events.length;
  const body = frame(new TextEncoder().encode(events.map(e => JSON.stringify(e)+"\n").join("")));
  try {
    const res = await send(`${env.AOF_FINGERPRINT_URL || endpoint}/${id}/events`, {
      method:"POST", redirect:"manual", signal:AbortSignal.timeout(5000), body,
      headers:{"Content-Type":"application/octet-stream", Authorization:"Bearer "+env.AOF_API_KEY}
    });
    if (res.status===200) session.complete = Boolean((await res.json()).stop);
    else await res.body?.cancel();
  } catch { /* The next request starts another upload. */ }
}

// Queues events for one source. Resolves once the upload it started is done.
export async function observe(env, source, events, send = fetch) {
  if (!source || !events.length) return;
  const now = Date.now();
  const id = source+"."+Math.floor(now/span);
  let session = sessions.get(id);
  if (!session) {
    for (const [old, {expires}] of sessions) if (expires<=now) sessions.delete(old);
    if (sessions.size>=4096) sessions.delete(sessions.keys().next().value);
    sessions.set(id, session = {pending:[],sent:0,complete:false,expires:now+2*span});
  }
  if (session.complete || session.sent+session.pending.length>=total) return;
  const idle = !session.pending.length;
  session.pending.push(...events.slice(0,batch-session.pending.length));
  if (idle) await flush(id, session, env, send);
}
