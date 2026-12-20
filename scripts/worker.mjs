import {syncSites} from "./sites.mjs";
import ipaddr from "ipaddr.js";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";

const [, , mode, host] = process.argv;
const local = mode === "dev";
if (!local && (!["plan","deploy"].includes(mode) ||
    !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host ?? ""))) {
  throw new Error("Use plan or deploy with a lowercase proxied hostname, without a scheme or path");
}
const secrets = {};
const reportMode=process.env.AOF_MODE || "live";
if (!["live","shadow"].includes(reportMode)) throw new Error("AOF_MODE must be live or shadow");
if(local) secrets.AOF_MODE=reportMode;
if (process.env.AOF_EXCLUDE_CIDRS) {
  const ranges=process.env.AOF_EXCLUDE_CIDRS.split(",").map(s=>s.trim());
  if (ranges.some(s=>!ipaddr.isValidCIDR(s))) throw new Error("Invalid AOF_EXCLUDE_CIDRS");
  secrets.AOF_EXCLUDE_CIDRS=ranges.join(",");
}
if (process.env.AOF_API_KEY) {
  if (!/^aof_[a-fA-F0-9]{64}$/.test(process.env.AOF_API_KEY)) throw new Error("Invalid AOF_API_KEY format");
  secrets.AOF_API_KEY = process.env.AOF_API_KEY;
}
const temp = mkdtempSync(join(tmpdir(), "aof-"));
try {
  const file = join(temp, local ? ".env" : "secrets.json");
  writeFileSync(file, local ? Object.entries(secrets).map(([k,v])=>k+"="+v+"\n").join("") : JSON.stringify(secrets), {mode:0o600});
  const args = local
    ? ["dev","--local","--ip","127.0.0.1","--port","8787","--env-file",file]
    : ["deploy","--route",host+"/_signals/*","--var","AOF_ORIGIN:https://"+host,
      "--var","AOF_MODE:"+reportMode,
      ...(mode==="plan" ? ["--dry-run"] : Object.keys(secrets).length ? ["--secrets-file",file] : [])];
  const env = {...process.env,WRANGLER_SEND_METRICS:"false",WRANGLER_HIDE_BANNER:"true",CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV:local?"true":"false"};
  delete env.AOF_SENSOR_SECRET;
  delete env.AOF_SECRET;
  delete env.AOF_API_KEY;
  delete env.AOF_EXCLUDE_CIDRS;
  if (!local) console.error("Worker route",args[2],mode);
  const result = spawnSync("./node_modules/.bin/wrangler",args,{env,stdio:"inherit"});
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
  if (mode==="deploy" && result.status===0 && reportMode==="live" && secrets.AOF_API_KEY) {
    const {unstable_readConfig}=await import("wrangler");
    const {name}=unstable_readConfig({config:"wrangler.toml"});
    await syncSites({name,origins:["https://"+host],key:secrets.AOF_API_KEY});
  }
} finally {
  rmSync(temp,{recursive:true,force:true});
}
