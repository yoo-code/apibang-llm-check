// Verify coverage hints and the no-spend unsupported-model path with a mock API.
import assert from 'node:assert/strict';
import http from 'node:http';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const base=process.env.LLM_CHECK_URL||'http://127.0.0.1:8098';
let calls=0;
const upstream=http.createServer(async(req,res)=>{
 calls++;let raw='';for await(const chunk of req)raw+=chunk;
 const marker=/ACK-[A-Z0-9]+/.exec(raw)?.[0]||'invalid';
 res.setHeader('Content-Type','text/event-stream');res.end(`data: ${JSON.stringify({choices:[{index:0,delta:{content:marker},finish_reason:'stop'}]})}\n\ndata: [DONE]\n\n`);
});
await new Promise(resolve=>upstream.listen(0,'127.0.0.1',resolve));
const launch={headless:true};if(process.env.CHROME_PATH)launch.executablePath=process.env.CHROME_PATH;
const browser=await chromium.launch(launch);
try{
 const page=await browser.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto(base+'/detection');
 for(const model of ['gpt-6.3-astra','openai/gpt-6.3-astra-20261211','deepseek-v4.1-flash','glm-5.4','kimi-k3.1-pro','qwen4-max','minimax-m3.1-flash','muse-spark-1.3','muse-ember','muse-wonder']){
  await page.locator('#model').fill(model);await page.locator('#model').press('Escape');
  await page.locator('#support-hint[data-level=supported]').waitFor();
 }
 await page.locator('#model').fill('minimax-m3');await page.locator('#model').press('Escape');
 await page.locator('#support-hint[data-level=partial]').waitFor();assert.ok((await page.locator('#support-hint').textContent()).includes('缺少独立指纹基线'));
 await page.locator('#model').fill('totally-unregistered-model');await page.locator('#model').press('Escape');
 await page.locator('#support-hint[data-level=unsupported]').waitFor();
 await page.locator('#base-url').fill(`http://127.0.0.1:${upstream.address().port}`);await page.locator('#api-key').fill('local-fixture-key');
 await page.locator('#start').click();await page.locator('#result-status').filter({hasText:'暂不支持真实性检测'}).waitFor();
 assert.equal(calls,0);assert.equal(await page.locator('#result-score').textContent(),'—');assert.ok((await page.locator('#result-meta').textContent()).includes('0 次请求'));
 await page.locator('[data-mode=connectivity]').click();await page.locator('#start').click();await page.locator('#result-status').filter({hasText:'连接成功'}).waitFor();assert.equal(calls,1);
 assert.deepEqual(errors,[]);
 console.log('Coverage UI passed: requested families, missing baseline, unsupported zero upstream calls, and connectivity fallback.');
}finally{await browser.close();upstream.closeAllConnections();await new Promise(resolve=>upstream.close(resolve));}
