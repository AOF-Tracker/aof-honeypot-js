// Only synthetic, page-scoped data. No signing key or actual credentials.
const random = () => crypto.randomUUID().replaceAll("-", "");
const b64 = value => btoa(value).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
export function canary(expires) {
  const header = b64(JSON.stringify({alg:"HS256",typ:"JWT"}));
  const claims = b64(JSON.stringify({aud:"catalog-preview",scope:"read:public",jti:random(),exp:expires}));
  return [header,claims,b64(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))].join(".");
}

export function runtime(path,token) {
  return '(()=>{const t='+JSON.stringify(token)+';function preview(){return fetch('+JSON.stringify(path)+',{method:"POST",credentials:"omit",headers:{"X-Catalog-Token":t}})}})();';
}

// Only annotate the local event, after detection. No raw user agent or stable identifier.
export function annotate(event, history, client) {
  const marker={runtime:"S",archive:"L",manifest:"M",preview:"T",export:"X"}[event.route];
  if (marker && !history.sequence.includes(marker)) {
    history.first ||= client.family;
    history.changed ||= history.first!==client.family;
    const elapsed=event.time-history.last;
    if (history.last) history.sequence+=elapsed>=10?"2":elapsed>=2?"1":"0";
    history.sequence+=marker;
    history.last=event.time;
  }
  if (history.sequence) event.behavior="v1/"+history.sequence+"/"+history.first+(history.changed?"+":"");
  if (client.claim) event.unverified_product=client.claim;
}

export function labels(ua="") {
  const value=ua.slice(0,1024).toLowerCase();
  const family=value.includes("mozilla/")?"browser":value.includes("python")?"python":
    value.includes("curl/")?"curl":value.includes("go-http-client")?"go":value?"other":"none";
  const claim=value.match(/(?:^|[\s(;])(artex(?:-pro|-enrich)?|strix(?:-agent)?|sapper|pentagi|redamon|cairn|norma)(?=\/|$|[\s);,])/)?.[1]?.split("-")[0];
  return {family,claim};
}
