// This test exclusively uses a new loopback fixture with synthetic requests.
import { chromium } from "playwright-core";
import { spawn } from "node:child_process";
import { once } from "node:events";
import assert from "node:assert/strict";
import { setTimeout as pause } from "node:timers/promises";
import { writeFile } from "node:fs/promises";
// Chrome can round antialiased corners differently by one channel step.
// Compare actual pixels and dimensions before treating a PNG difference as layout drift.
async function compare(page, before, after) {
  if (before.equals(after)) return {pixels:0, delta:0};
  return await page.evaluate(async encoded=>{
    const [a,b]=await Promise.all(encoded.map(async str=>{
      const blob=new Blob([Uint8Array.from(atob(str),ch=>ch.charCodeAt(0))],{type:"image/png"});
      const bitmap=await createImageBitmap(blob);
      const g=new OffscreenCanvas(bitmap.width,bitmap.height).getContext("2d");
      g.drawImage(bitmap,0,0);
      return g.getImageData(0,0,bitmap.width,bitmap.height);
    }));
    if(a.width!==b.width||a.height!==b.height) throw new Error("Page dimensions changed");
    let pixels=0,delta=0;
    for (let i=0; i<a.data.length; i+=4) {
      let d=0;
      for(let j=i; j<i+4; j++) d=Math.max(d,Math.abs(a.data[j]-b.data[j]));
      if(d>0) pixels++;
      delta=Math.max(delta,d);
    }
    return {pixels,delta};
  },[before,after].map(b=>b.toString("base64")));
}
const out="dist/";
const browser=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{channel:"chrome"});
const server=spawn(out+"aof-embed",["-demo","-listen","127.0.0.1:0"]);
let log="";
server.stdout.on("data",b=>log+=b);
const events=()=>log.trim().split("\n").filter(Boolean).map(s=>JSON.parse(s));
try {
  const [line]=await once(server.stderr,"data");
  const url=String(line).match(/http:\/\/127\.0\.0\.1:\d+/)[0];
  const context=await browser.newContext();
  await context.addCookies([{url,name:"fixture",value:"private-test"}]);
  const page=await context.newPage();
  page.setDefaultTimeout(5000);
  const errors=[],requests=[];
  page.on("pageerror",e=>errors.push(e.message));
  page.on("request",r=>requests.push(r));
  // Wait for a full paint after resizing so Chrome cannot reuse stale
  // tiles from the previous viewport in the full-page screenshot.
  async function capture() {
    await page.evaluate(async () => {
      await document.fonts.ready;
      await new Promise(resolve => requestAnimationFrame(()=>requestAnimationFrame(resolve)));
    });
    return page.screenshot({fullPage:true});
  }
  for (const width of [1280,390]) {
    await page.setViewportSize({width,height:890});
    await page.goto(url+"/plain");
    const before=await capture();
    await page.goto(url+"/?q=private-test");
    await page.waitForFunction(()=>Boolean(document.querySelector("template")?.content.querySelector("a")));
    const after=await capture();
    const comparison=await compare(page,before,after);
    if(comparison.pixels>8 || comparison.delta>1) {
        await writeFile(out+"diff-before.png",before);
        await writeFile(out+"diff-after.png",after);
        throw new Error("Screenshots differ at "+width+"px");
    }
    await writeFile(out+"fixture-"+width+".png",after);
    assert.equal(await page.locator("a").count(),1);
    const ack=page.waitForResponse(r=>r.url().startsWith(url+"/_signals/activity/"));
    await page.locator("summary").click();
    assert.equal((await ack).status(),204);
    assert.equal(await page.locator("details[open]").count(),1);
    await page.keyboard.press("Tab");
    console.log(width,"px matched and controls worked.",comparison);
  }
  assert.deepEqual(events().map(e=>e.route),["view","activity","view","activity"]);
  assert(events().every(e=>e.score===0));
  for(const r of requests){
    assert.equal(new URL(r.url()).origin,url);
    if(!r.url().includes("/_signals/"))continue;
    const headers=await r.allHeaders();
    assert(!headers.referer);
    assert(!r.url().includes("private-test"));
    if(r.method()==="POST"){
      assert(!headers.cookie);
      assert.equal(r.postData(),null);
    }
  }
  const inert=await page.evaluate(()=>document.querySelector("template").content.querySelector("a").pathname);
  const first=await fetch(url+inert);
  const {manifest}=await first.json();
  assert.match(manifest,/^\/_signals\/manifest\/[a-f0-9]{32}$/);
  await (await fetch(url+manifest)).text();
  assert.deepEqual(events().slice(-2).map(e=>e.level),["review","review"]);
  await page.goto(url+"/server",{waitUntil:"networkidle"});
  assert.equal(await page.locator("template").count(),1);
  assert.equal(events().at(-1).channel,"html");
  const disabled=await browser.newPage({javaScriptEnabled:false});
  const count=events().length;
  await disabled.goto(url);
  assert.equal(await disabled.locator("template").count(),0);
  await disabled.goto(url+"/server");
  assert.equal(await disabled.locator("template").count(),1);
  assert.equal(events().length,count);
  const htmlPath=(await disabled.content()).match(/href="(\/_signals\/links\/[a-f0-9]{32})"/)[1];
  await (await fetch(url+htmlPath)).text();
  assert.equal(events().at(-1).level,"review");
  assert.equal(events().at(-1).channel,"html");
  await disabled.close();
  console.log("Issued chain, no-JS fallback, and normal no-JS behavior passed.");

  await page.goto(url,{waitUntil:"networkidle"});
  const initial=events().length;
  const loadFixture=idx=>page.evaluate(async id=>{
    const r=await fetch("/fixture-missing-"+id+"?q=private-test");
    await r.text();
    return r.status;
  },idx);
  for(const id of [0,0,0,1,2,3,4])assert.equal(await loadFixture(id),404);
  await pause(100);
  assert.equal(events().length,initial);
  const signal=page.waitForResponse(r=>r.url().startsWith(url+"/_signals/misses/"));
  assert.equal(await loadFixture(5),404);
  assert.equal((await signal).status(),204);
  for (let i=6;i<10;i++)await loadFixture(i);
  await pause(100);
  assert.equal(events().length,initial+1);
  assert.deepEqual(events().at(-1).reasons,["unverified_browser_misses"]);
  assert.equal(events().at(-1).level,"review");
  assert(!log.includes("private-test")&&!log.includes("fixture-missing"));
  console.log("Repeated first-party API errors produced exactly one unverified review.");

  await page.route("**/_signals/open",route=>route.abort());
  await page.goto(url,{waitUntil:"networkidle"});
  await page.locator("summary").click();
  assert.equal(await page.locator("details[open]").count(),1);
  assert.deepEqual(errors,[]);
  console.log("Collector outage left the site usable.");
} finally {
  server.kill();
  await browser.close();
}
