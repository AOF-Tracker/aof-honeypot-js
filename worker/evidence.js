// The Worker port of internal/site. Both collectors must reach the same
// decision for the same request. Only synthetic, page-scoped data is issued.
import list from "../internal/site/techniques.json" with { type: "json" };

const techniques = list.map(t => ({...t, shape:new RegExp(t.pattern)}));
const b64 = value => btoa(value).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
const unb64 = value => JSON.parse(atob(value.replaceAll("-","+").replaceAll("_","/")));
const header = b64(JSON.stringify({alg:"HS256",typ:"JWT"}));
const audience = "catalog-preview", scope = "read:public";

// The identifier starts with the page, so an edited or relocated token still
// leads back to it. No signing key and no actual credentials.
export function canary(id, expires) {
  const claims = b64(JSON.stringify({aud:audience,scope,jti:id,exp:expires}));
  return [header,claims,b64(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))].join(".");
}

export function runtime(path,token) {
  return '(()=>{const t='+JSON.stringify(token)+';function preview(){return fetch('+JSON.stringify(path)+',{method:"POST",credentials:"omit",headers:{"X-Catalog-Token":t}})}})();';
}

export function loose(text) {
  return text.replaceAll("+"," ").replace(/%([0-9a-f]{2})/gi, (_,hex) => String.fromCharCode(parseInt(hex,16)));
}

export function classify(input, headers) {
  input = loose(loose(input)).toLowerCase();
  headers = headers.toLowerCase();
  const matches = (t, text) => t.needs.some(s => text.includes(s)) && t.shape.test(text);
  return techniques.filter(t => matches(t,input) || (t.headers && matches(t,headers))).map(t => t.name);
}

// Return only values that have the exact shape of a canary. A session token
// that belongs to the host site is dropped here and never reaches storage.
export function scan(text) {
  const tokens = [];
  for (const [token] of [...text.matchAll(/eyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?/g)].slice(0,8)) {
    try {
      const [head, claims] = token.split(".").map((part,i) => i<2 ? unb64(part) : null);
      if (/^[a-f0-9]{40}$/.test(claims?.jti)) tokens.push({id:claims.jti, expires:claims.exp,
        intact:head?.alg==="HS256" && claims.aud===audience && claims.scope===scope && Object.keys(claims).length===4});
    } catch { /* Not a token this collector could have issued. */ }
  }
  const records = [...text.matchAll(/[0-9a-f]{64,}/g)].slice(0,16).map(m => m[0]).filter(v => v.length===64).slice(0,8);
  return {tokens, records};
}

const reading = ["decoy_token_used","decoy_token_forged","independent_record"];
const attacking = ["decoy_token_forged","decoy_token_redirected","restricted_action","attack_payload"];
const together = 600;

// Join the evidence for one page. An alert needs a value the client could
// only have read here, and an attack. Neither half is enough.
export function judge(state, found, event, held) {
  const now = event.time;
  const add = kinds => { for (const k of kinds) if (!event.reasons.includes(k)) event.reasons.push(k); };
  state.held ||= held;
  for (const k of found) state.seen[k] = now;
  add(found);
  const used = found.some(k => k !== "attack_payload");
  if (used) event.score = 75;
  else if (found.length) event.score = 70;
  const recent = kinds => kinds.filter(k => k in state.seen && now-state.seen[k] < together);
  const read = recent(reading), attack = recent(attacking);
  if (!found.length || !read.length || !attack.length) {
    if (used) event.outcome ??= "evidence_incomplete";
  } else if (state.alerted && now-state.alerted < together) {
    if (used) event.outcome = "replay";
  } else {
    add(read);
    add(attack);
    state.alerted = now;
    state.seen = {};
    event.score = 90;
    event.outcome = state.held ? "suppressed" : "qualified";
    event.qualified = !state.held;
    if (state.held) add(["source_excluded"]);
  }
  event.level = event.qualified ? "alert" : event.score>=30 ? "review" : "observe";
  event.escalated = event.qualified || (event.level==="review" && state.peak<30 && event.outcome!=="suppressed");
  state.peak = Math.max(state.peak, event.score);
}
