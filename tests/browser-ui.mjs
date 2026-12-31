import { chromium } from "playwright";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { resolve,extname } from "node:path";
import assert from "node:assert/strict";
const root=resolve(".");
const types={".html":"text/html",".css":"text/css",".mjs":"text/javascript"};
const allowed=new Set(["/index.html","/theme.css","/planner.mjs","/api/peer.mjs"]);
const server=createServer(async(req,res)=>{
 const p=new URL(req.url,"http://localhost").pathname;
 const file=p==="/"?"/index.html":p;
 if(!allowed.has(file)){res.writeHead(404);res.end();return;}
 try{const bytes=await readFile(resolve(root,"."+file));res.writeHead(200,{"Content-Type":types[extname(file)]});res.end(bytes);}catch{res.writeHead(404);res.end();}
});
await new Promise(r=>server.listen(0,"127.0.0.1",r));
const base="http://127.0.0.1:"+server.address().port;
const browser=await chromium.launch({headless:true});
try{
 for(const width of [1280,390]){
  const context=await browser.newContext({viewport:{width,height:844},isMobile:width===390,hasTouch:width===390});
  const page=await context.newPage();const suspicious=[],errors=[];
  page.on("request",r=>{if(!r.url().startsWith(base)||r.method()!=="GET")suspicious.push(r.url());});
  page.on("pageerror",e=>errors.push(e.message));
  await page.goto(base);
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth));
  await page.locator("#peerName").fill("phone");
  await page.locator("#peerKey").fill("bad");
  await page.getByRole("button",{name:"Check candidate"}).click();
  await page.locator("#peerResult").filter({hasText:"canonical WireGuard public key"}).waitFor();
  await page.locator("#peerKey").fill(Buffer.alloc(32,1).toString("base64"));
  await page.locator("#usedAddresses").fill("10.96.0.2, 10.96.0.3");
  await page.getByRole("button",{name:"Check candidate"}).click();
  await page.locator("#peerResult").filter({hasText:"10.96.0.4/32. Not reserved or provisioned"}).waitFor();
  assert.equal(await page.locator("#peerKey").inputValue(),"");
  assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
  assert.deepEqual(suspicious,[]);assert.deepEqual(errors,[]);
  await context.close();
 }
 console.log("VPN peer planner: desktop/mobile invalid-key refusal, local candidate, no network submission, no storage, no overflow passed");
}finally{await browser.close();server.close();}
