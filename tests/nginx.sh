#!/bin/sh
# Local integration fixture. Requires prebuilt Linux artifacts and nginx:alpine.
set -eu
cd "$(dirname "$0")/.."
dist="$(cd dist && pwd)"
dir="$(mktemp -d)"
web=""
collector=""
cleanup() {
  if [ -n "$collector" ]; then docker stop -t 2 "$collector" >/dev/null || true; fi
  if [ -n "$web" ]; then docker stop -t 2 "$web" >/dev/null || true; fi
  for f in default.conf index.html; do
    if [ -f "$dir/$f" ]; then unlink "$dir/$f"; fi
  done
  rmdir "$dir"
}
trap cleanup EXIT
case "$(docker info --format '{{.Architecture}}')" in
  aarch64|arm64) arch=arm64 ;;
  x86_64|amd64) arch=amd64 ;;
  *) echo "Unsupported architecture"; exit 1 ;;
esac
{
 echo 'server { listen 8080; listen 8081; root /usr/share/nginx/html;'
 cat nginx.conf
 echo '}'
} > "$dir/default.conf"
{
 echo '<!doctype html><title>Integration fixture</title><details><summary>Read more</summary>Still usable</details>'
 cat "$dist/snippet.html"
} > "$dir/index.html"
chmod 644 "$dir/index.html" "$dir/default.conf"
web=$(docker run --rm --pull=never -d -p 127.0.0.1::8080 -p 127.0.0.1::8081 \
 -v "$dir/default.conf:/etc/nginx/conf.d/default.conf:ro" \
 -v "$dir/index.html:/usr/share/nginx/html/index.html:ro" nginx:alpine)
url=http://$(docker port "$web" 8080/tcp)
second=http://localhost:$(docker port "$web" 8081/tcp | cut -d: -f2)
collector=$(docker run --rm --pull=never -d --network "container:$web" --read-only \
 --cap-drop=ALL --user 65532:65532 --security-opt=no-new-privileges \
 -v "$dist/aof-embed-linux-$arch:/sensor:ro" --entrypoint /sensor nginx:alpine -origin "$url" -origin "$second")
URL="$url" SECOND="$second" node --input-type=module <<'JS'
import { chromium } from "playwright-core";
import assert from "node:assert/strict";
const second=process.env.SECOND;
assert.match(second,/^http:\/\/localhost:\d+$/);
const sites=[process.env.URL,second];
assert.match(sites[0],/^http:\/\/127\.0\.0\.1:\d+$/);
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{channel:"chrome"});
try{
 for(const url of sites) {
  const other=sites.find(site=>site!==url);
  const p=await b.newPage();
  p.setDefaultTimeout(5000);
  const opened=p.waitForResponse(r=>r.url().endsWith("/_signals/open"));
  await p.goto(url,{waitUntil:"networkidle"});
  const {runtime}=await (await opened).json();
  assert.equal(await p.locator("template").count(),1);
  const ack=p.waitForResponse(r=>r.url().includes("/_signals/activity/"));
  await p.locator("summary").click();
  assert.equal((await ack).status(),204);
  assert.equal(await p.locator("details[open]").count(),1);
  const path=await p.evaluate(()=>document.querySelector("template").content.querySelector("a").pathname);
  const get=async path=>{
   assert.match(path,/^\/_signals\/(links|manifest)\/[a-f0-9]{32}$/);
   assert.equal((await fetch(other+path)).status,404);
   const r=await fetch(url+path);
   assert.equal(r.status,200);
   return r.json();
  };
  const {record}=await get((await get(path)).manifest);
  assert.match(record,/^[a-f0-9]{32}$/);
  assert.match(runtime,/^\/_signals\/runtime\/[a-f0-9]{32}$/);
  const code=await (await fetch(url+runtime)).text();
  const token=code.match(/const t="([\w.-]+)"/)[1];
  const preview=code.match(/fetch\("(\/_signals\/preview\/[a-f0-9]{32})"/)[1];
  const headers={"X-Catalog-Token":token};
  const r=await fetch(url+preview,{method:"POST",headers});
  assert.equal(r.status,200);
  const next=await r.json();
  assert.match(next.export,/^\/_signals\/export\/[a-f0-9]{32}$/);
  for(let i=0;i<2;i++){
    const attempt=await fetch(url+next.export,{method:"POST",headers:{...headers,"X-Record-ID":record}});
    assert.equal(attempt.status,403);
  }
  // Only the decoy token crosses the proxy as a bearer credential.
  const elsewhere=async token=>assert.equal((await fetch(url+"/_signals/admin",{headers:{Authorization:"Bearer "+token}})).status,404);
  await elsewhere("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefgh");
  await elsewhere(token);
  assert.equal((await fetch(url+next.export+"?q=1",{method:"POST",headers,body:"x".repeat(20000)})).status,403);
  assert.equal((await fetch(url+"/_signals/open",{
    method:"POST",headers:{"X-Page-Event":"1",Origin:other}
  })).status,403);
  await p.close();
 }
} finally { await b.close(); }
JS
docker logs "$collector" 2>/dev/null | node --input-type=module -e '
import assert from "node:assert/strict";
import fs from "node:fs";
const events=fs.readFileSync(0,"utf8").trim().split("\n").map(s=>JSON.parse(s));
const flow=["observe","observe","review","review","review","review","alert","review"];
assert.equal(events.filter(e=>e.qualified && e.local_only).length,2);
assert(!JSON.stringify(events).includes("eyJ"));
assert.deepEqual(events.map(e=>e.level),[...flow,...flow]);
assert.equal(events.filter(e=>e.reasons?.includes("decoy_token_redirected")).length,2);
console.log("Two Nginx origins shared one Linux collector. Browser, isolation and shadow credential tests passed.");'
