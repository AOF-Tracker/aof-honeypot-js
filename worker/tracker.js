import ipaddr from "ipaddr.js";
import registry from "../internal/site/crawlers.json" with { type: "json" };

const networks = registry.prefixes.map(prefix => ipaddr.parseCIDR(prefix));
export function isCrawler(value) {
  if(!value || !ipaddr.isValid(value)) return false;
  const ip=ipaddr.process(value);
  return networks.some(([net,bits])=>net.kind()===ip.kind() && ip.match(net,bits));
}

// Operator-supplied monitor and test networks are server-only.
export function held(request,env,addr) {
  if (request.cf?.botManagement?.verifiedBot || request.headers.has("cf-worker") || !addr || isCrawler(addr)) return true;
  if (!env.AOF_EXCLUDE_CIDRS) return false;
  try {
    const ip=ipaddr.process(addr);
    return env.AOF_EXCLUDE_CIDRS.split(",").some(entry=>{
      const [network,prefix]=ipaddr.parseCIDR(entry.trim());
      return ip.kind()===network.kind() && ip.match(network,prefix);
    });
  } catch { return true; }
}

export function enabled(env){
  return Boolean(env.AOF_API_KEY && (env.AOF_MODE===undefined || env.AOF_MODE==="live"));
}

const endpoint = "https://aoftracker.org/api/v1/reports";
let pausedUntil = 0;

export function publicAddress(input) {
  if (typeof input !== "string" || input.includes("%")) return;
  try {
    if (!input.includes(":") && !ipaddr.IPv4.isValidFourPartDecimal(input)) return;
    const ip = ipaddr.process(input);
    if (ip.range() !== "unicast") return;
    if (ip.kind() === "ipv6" && ((ip.parts[0] >> 13) !== 1 ||
        ip.toString() === "2a06:98c0:3600::103")) return;
    return ip.toString();
  } catch { return; }
}

// Never pass request headers, target details or submitted values through.
export function reportFor(input, event, sensor) {
  if (event?.local_only || event?.qualified!==true || !event.escalated || event.level!=="alert" || event.score!==90) return;
  const value = publicAddress(input);
  if (!value || isCrawler(value)) return;
  return {
    type: value.includes(":") ? "ipv6" : "ipv4", value, framework: "AOF",
    observed_at: new Date(event.time * 1000).toISOString(), confidence: event.score,
    tags: ["hunt-only", "behavioral", sensor]
  };
}

export async function submit(key, ip, event, sensor, send = fetch, namespace, source) {
  if (!key || Date.now() < pausedUntil) return;
  const report = reportFor(ip, event, sensor);
  if (!report) return;
  if (source) report.source_id = source;
  if (!/^aof_[a-fA-F0-9]{64}$/.test(key)) {
    console.error("Invalid AOF_API_KEY format");
    return;
  }
  try {
    if (namespace) {
      // Stable within one deployment and one IP. Never send the namespace ID.
      const id = namespace.idFromName("aof-count:"+report.value).toString();
      const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(id));
      report.sensor_token = Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2,"0")).join("");
    }
    const res = await send(endpoint, {
      method: "POST", redirect: "manual", signal: AbortSignal.timeout(5000),
      headers: {"Content-Type": "application/json", Authorization: "Bearer " + key},
      body: JSON.stringify({reports: [report]})
    });
    if (res.status === 429) {
      const delay = Number(res.headers.get("Retry-After"));
      pausedUntil = Date.now() + (delay > 0 && delay <= 3600 ? delay : 60) * 1000;
    }
    if (res.status === 202) console.log("AOF submission received (202)");
    else console.error("AOF submission failed, HTTP", res.status);
    await res.body?.cancel();
  } catch {
    console.error("AOF submission failed, check connectivity");
  }
}
