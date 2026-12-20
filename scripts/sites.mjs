// Deployment tooling only. Nothing in the browser or request path registers a site.
import {createHmac, randomBytes} from "node:crypto";
import {mkdirSync,readFileSync,writeFileSync,lstatSync} from "node:fs";
import {homedir} from "node:os";
import {join} from "node:path";

export function inventorySecret(dir=join(process.env.XDG_CONFIG_HOME || join(homedir(),".config"),"aof-embed")) {
  mkdirSync(dir,{recursive:true,mode:0o700});
  const info=lstatSync(dir);
  if (!info.isDirectory() || (info.mode & 0o077)) throw new Error("Expected a private aof-embed config directory");
  const file=join(dir,"worker.key");
  try {
    writeFileSync(file,randomBytes(32).toString("hex"),{flag:"wx",mode:0o600});
  } catch (e) {
    if(e.code!=="EEXIST") throw e;
  }
  const meta=lstatSync(file);
  if (!meta.isFile() || (meta.mode & 0o077) || meta.size!==64) throw new Error("Expected a private worker.key");
  const value=readFileSync(file,"utf8");
  if (!/^[a-f0-9]{64}$/.test(value)) throw new Error("Invalid worker.key");
  return value;
}

// The caller supplies the complete set of configured sites after a successful
// deployment. Never use the incoming Host header or any visitor data here.
export async function syncSites({name,origins,key,secret=process.env.AOF_SENSOR_SECRET || inventorySecret(),send=fetch}) {
  if (!/^aof_[a-f0-9]{64}$/i.test(key) || !name || !secret) throw new Error("Missing site inventory credentials");
  const token=label=>createHmac("sha256",secret).update("aof-js/inventory/v1\0"+label).digest("hex");
  const sites=new Set();
  for (const origin of origins) {
    const url=new URL(origin);
    if (url.protocol!=="https:" || url.origin!==origin.toLowerCase()) throw new Error("Expected an exact HTTPS origin");
    sites.add(token("site\0"+url.origin));
  }
  const body=JSON.stringify({collector_token:token("worker\0"+name),site_tokens:[...sites].sort()});
  const response=await send("https://aoftracker.org/api/v1/js-sites",{
    method:"POST",redirect:"error",signal:AbortSignal.timeout(10000),
    headers:{"Content-Type":"application/json",Authorization:"Bearer "+key},body
  });
  if (!response.ok || (await response.json()).sites!==sites.size) {
    throw new Error("AOF site sync failed (HTTP "+response.status+"). Retry with the same configuration.");
  }
  console.log("AOF site sync complete, sites",sites.size);
}
