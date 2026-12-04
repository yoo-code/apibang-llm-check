// Same prerequisites as check-ui.mjs. Only a local provider fixture is called.
import assert from 'node:assert/strict';
import http from 'node:http';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const base=process.env.LLM_CHECK_URL||'http://127.0.0.1:8098';
let calls=0,auditCalls=0,usageMode='contradiction';
const provider=http.createServer(async(req,res)=>{
 let raw='';for await(const c of req)raw+=c;calls++;
 const p=JSON.parse(raw);const nonce=/(?:ACK-[A-Z0-9]+|P[A-Z0-9]{15})/.exec(raw)?.[0];
 if(raw.includes('Reference text follows')){
  auditCalls++;
  const system=p.messages[0].content;
  const corpus=system.split('Reference text follows. Do not summarize it.\n')[1].replace('\nAdditional reference:\n',' ');
  const words=corpus.trim().split(/\s+/).length;
  let input=6000,cached=7000;
  if(usageMode==='inflated'){input=words*2+100;cached=auditCalls%2===0?input-100:0;}
  if(usageMode==='fixed-context'){input=Math.round(words*1.3)+1152;cached=0;}
  res.setHeader('Content-Type','text/event-stream');res.end(`data: ${JSON.stringify({model:'hy4',choices:[{index:0,delta:{content:nonce},finish_reason:'stop'}],usage:{prompt_tokens:input,completion_tokens:20,total_tokens:input+20,prompt_tokens_details:{cached_tokens:cached}}})}\n\ndata: [DONE]\n\n`);return;
 }
 if(!nonce){res.setHeader('Content-Type','application/json');res.end(JSON.stringify({choices:[{message:{content:'1 2 3'}}]}));return;}
 const response={id:'chatcmpl-fixture',object:'chat.completion',model:p.model,usage:{prompt_tokens:12,completion_tokens:10}};
 if(p.stream){response.object='chat.completion.chunk';response.choices=[{index:0,delta:{content:nonce},finish_reason:'stop'}];res.setHeader('Content-Type','text/event-stream');res.end(`data: ${JSON.stringify(response)}\n\ndata: [DONE]\n\n`);return;}
 const message={role:'assistant',content:nonce};let finish='stop';
 if(p.tools){message.tool_calls=[{id:'call_test',type:'function',function:{name:p.tools[0].function.name,arguments:JSON.stringify({nonce})}}];finish='tool_calls';}
 if(p.response_format)message.content=JSON.stringify({nonce});
 response.choices=[{index:0,message,finish_reason:finish}];res.setHeader('Content-Type','application/json');res.end(JSON.stringify(response));
});
await new Promise(resolve=>provider.listen(0,'127.0.0.1',resolve));
const launch={headless:true};if(process.env.CHROME_PATH)launch.executablePath=process.env.CHROME_PATH;
const browser=await chromium.launch(launch);
try{
 const page=await browser.newPage({viewport:{width:1440,height:1120}});const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto(base+'/detection');assert.ok(await page.locator('#usage-audit').isChecked());
 await page.locator('#base-url').fill(`http://127.0.0.1:${provider.address().port}`);await page.locator('#api-key').fill('local-test-credential');await page.locator('#model').fill('hy4');await page.locator('#model').press('Escape');
 const responsePromise=page.waitForResponse(r=>r.url().endsWith('/api/v1/check'));
 await page.locator('#start').click();const report=await (await responsePromise).json();await page.locator('#result-usage').filter({hasText:'基础真实性未形成评分'}).waitFor();
 assert.equal(auditCalls,6);assert.equal(calls,13);assert.equal(report.usage_deduction,10);assert.equal(report.score,null);assert.equal(report.usage_audit.status,'anomaly');
 assert.ok((await page.locator('#checks').textContent()).includes('用量字段'));
 await page.locator('#usage-samples summary').click();assert.ok((await page.locator('#usage-sample-data').textContent()).includes('cache_exceeds_input'));
 const exportedPromise=page.waitForEvent('download');await page.locator('#export').click();const stream=await (await exportedPromise).createReadStream();let exported='';for await(const c of stream)exported+=c;
 assert.ok(!exported.includes('local-test-credential'));assert.ok(!exported.includes('Reference text follows'));assert.ok(!exported.includes('ACK-'));
 // A passing-authenticity fixture verifies the score breakdown UI separately.
 await page.route('**/api/v1/check',route=>route.fulfill({contentType:'application/json',body:JSON.stringify({...report,status:'passed',base_score:100,score:90,protocol_status:'passed',fingerprint_status:'passed'})}));
 await page.locator('#start').click();await page.locator('#result-usage').filter({hasText:'基础检测 100 分 − 用量异常扣分 10 分 = 最终 90 分'}).waitFor();assert.equal(await page.locator('#result-score').textContent(),'90');assert.equal(await page.locator('#result-status').textContent(),'特征符合 · 用量异常');
 await page.unroute('**/api/v1/check');
 usageMode='inflated';
 const inflationResponse=page.waitForResponse(r=>r.url().endsWith('/api/v1/check'));
 await page.locator('#start').click();const inflation=await (await inflationResponse).json();
 await page.locator('#checks').filter({hasText:'疑似按比例膨胀'}).waitFor();
 assert.equal(inflation.usage_deduction,10);assert.equal(inflation.usage_audit.estimation_method,'controlled-english-range-v1');
 assert.equal(inflation.usage_audit.input_growth.length,2);
 assert.equal(await page.locator('#usage-estimate-rows tr').count(),6);
 assert.ok(!(await page.locator('#result').textContent()).includes('未配置独立'));
 assert.ok((await page.locator('#usage-estimates').textContent()).includes('上游总输入'));
 assert.ok(!inflation.usage_audit.findings.some(f=>f.code==='local_input_estimate'));
 assert.ok(!inflation.checks.some(c=>c.name==='local_input_estimate'));
 assert.ok(!(await page.locator('#checks').textContent()).includes('本地输入估算'));
 assert.ok((await page.locator('#usage-estimates').textContent()).includes('比较依据'));
 usageMode='fixed-context';
 const fixedResponse=page.waitForResponse(r=>r.url().endsWith('/api/v1/check'));
 await page.locator('#start').click();const fixed=await (await fixedResponse).json();
 await page.locator('#checks').filter({hasText:'疑似固定提示词注入'}).waitFor();assert.equal(fixed.usage_deduction,2);
 assert.ok((await page.locator('#checks').textContent()).includes('用量 · 微量注入或Token 膨胀'));
 const fixedFinding=fixed.usage_audit.findings.find(f=>f.code==='estimated_fixed_injection');
 assert.ok(fixedFinding.estimated_extra_min_tokens<=1024&&fixedFinding.estimated_extra_max_tokens>=1024);
 await page.route('**/api/v1/check',route=>route.fulfill({contentType:'application/json',body:JSON.stringify({...fixed,status:'passed',base_score:100,score:98,protocol_status:'passed',fingerprint_status:'passed'})}));
 await page.locator('#start').click();await page.locator('#result-usage').filter({hasText:'基础检测 100 分 − 用量异常扣分 2 分 = 最终 98 分'}).waitFor();assert.equal(await page.locator('#result-score').textContent(),'98');
 await page.unroute('**/api/v1/check');

 await page.locator('#usage-audit').uncheck();const before=calls,beforeAudits=auditCalls;await page.locator('#start').click();await page.locator('#result').waitFor();await page.locator('#start').waitFor({state:'visible'});await page.waitForFunction(()=>!document.getElementById('start').disabled);
 assert.equal(calls-before,7);assert.equal(auditCalls,beforeAudits);assert.ok(await page.locator('#result-usage').isHidden());
 await page.reload();assert.ok(!(await page.locator('#usage-audit').isChecked()));
 await page.locator('[data-mode=connectivity]').click();assert.ok(await page.locator('#usage-audit-field').isHidden());
 await page.locator('[data-mode=authenticity]').click();await page.locator('#usage-audit').check();await page.locator('#start').click();await page.waitForFunction(()=>!document.getElementById('start').disabled);
 await page.reload();assert.ok(await page.locator('#usage-audit').isChecked());
 await page.locator('#clear-local').click();
 await page.screenshot({path:'artifacts/detection-usage-desktop.png',fullPage:true});await page.setViewportSize({width:390,height:844});await page.screenshot({path:'artifacts/detection-usage-mobile.png',fullPage:true});
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));assert.deepEqual(errors,[]);
 console.log('Usage UI passed: default/remembered toggle, six extra requests, no-score report, 100-10=90 breakdown, local inflation estimate, fixed-context 2-point deduction, estimate table, export privacy, disabled audit, mobile layout.');
}finally{await browser.close();provider.closeAllConnections();await new Promise(resolve=>provider.close(resolve));}
