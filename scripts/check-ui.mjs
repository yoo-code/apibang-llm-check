// Install playwright-core locally, or point PLAYWRIGHT_MODULE at an existing package.
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdir } from 'node:fs/promises';
import { createRequire } from 'node:module';
const require=createRequire(import.meta.url);
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const base=process.env.LLM_CHECK_URL||'http://127.0.0.1:8098';
const errors=[];
let slow=false,cancelled=false,seenSecret=false;
const upstream=http.createServer(async(req,res)=>{
 let body='';for await(const chunk of req)body+=chunk;
 seenSecret ||= req.headers.authorization==='Bearer local-test-credential';
 res.setHeader('Content-Type','application/json');
 if(req.url==='/v1/models'){res.end(JSON.stringify({data:[{id:'fixture-model'}]}));return;}
 if(slow){res.on('close',()=>{cancelled=true;});return;}
 const payload=JSON.parse(body);
 if(body.includes('pelican riding a bicycle')) {
  const svg=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 100" onload="window.pelicanExecuted=true"><script>window.pelicanExecuted=true</script><image href="https://evil.invalid/x"/><circle cx="50" cy="60" r="25" fill="#087f6d"/><circle cx="150" cy="60" r="25" fill="#087f6d"/><path d="M50 60 L100 20 L150 60 Z" fill="none" stroke="#222"/><text>local-test-credential</text></svg>`;
  res.end(JSON.stringify({choices:[{message:{content:svg}}]}));return;
 }
 const nonce=/(?:ACK-[a-zA-Z0-9]+|P[A-Z0-9]{15})/.exec(body)?.[0];
 if(!nonce){res.end(JSON.stringify({choices:[{message:{content:'1 2 3'}}]}));return;}
 const usage={prompt_tokens:12,completion_tokens:10};
 const response={id:'chatcmpl-test',object:'chat.completion',model:payload.model,usage};
 if(payload.stream) {
  response.object='chat.completion.chunk';response.choices=[{delta:{content:nonce},finish_reason:'stop'}];
  res.setHeader('Content-Type','text/event-stream');res.end(`data: ${JSON.stringify(response)}\n\ndata: [DONE]\n\n`);return;
 }
 const message={role:'assistant',content:nonce};let finish='stop';
 if(payload.tools){message.tool_calls=[{id:'call_test',type:'function',function:{name:payload.tools[0].function.name,arguments:JSON.stringify({nonce})}}];finish='tool_calls';}
 if(payload.response_format)message.content=JSON.stringify({nonce});
 response.choices=[{message,finish_reason:finish}];res.end(JSON.stringify(response));
});
await new Promise(resolve=>upstream.listen(0,'127.0.0.1',resolve));
const endpoint=`http://127.0.0.1:${upstream.address().port}`;
const launch={headless:true};
if(process.env.CHROME_PATH)launch.executablePath=process.env.CHROME_PATH;
const browser=await chromium.launch(launch);
try{
 const page=await browser.newPage({viewport:{width:1440,height:1120}});
 page.on('pageerror',e=>errors.push(e.message));
 await page.goto(base+'/detection');
 await page.locator('#usage-audit').uncheck();
 await page.locator('#model-help').filter({hasText:/模型目录 \d+ 项/}).waitFor();
 assert.equal(await page.locator('select,datalist').count(),0);
 assert.ok(await page.evaluate(()=>Boolean(document.getElementById('model').compareDocumentPosition(document.getElementById('protocol')) & Node.DOCUMENT_POSITION_FOLLOWING)));
 for(const [model,expected] of [['claude-opus-5-5','anthropic_messages'],['gpt-6.3-astra','openai_responses'],['gpt-6.2-astra','openai_responses'],['openai/gpt-6.2-sol','openai_responses'],['models/o3','openai_responses'],['google/gemini-4-carbon','gemini'],['deepseek-v4-pro','openai_chat'],['unknown-custom-model','openai_chat']]) {
  await page.locator('#model').fill(model);await page.locator('#model').press('Escape');
  assert.equal(await page.locator('#protocol').getAttribute('data-value'),expected);
 }
 // A manual override remains until the user changes the model, and survives
 // switching modes and reloading a saved form.
 await page.locator('#model').fill('gpt-6.2-astra');await page.locator('#model').press('Escape');
 await page.locator('#protocol').click();await page.locator('#protocol-options [data-value=openai_chat]').click();
 await page.locator('[data-mode=connectivity]').click();
 assert.equal(await page.locator('#protocol').getAttribute('data-value'),'openai_chat');
 await page.locator('[data-mode=authenticity]').click();
 assert.equal(await page.locator('#protocol').getAttribute('data-value'),'openai_chat');

 for (const id of ['claude-fable-5-2','gpt-6.3-astra','gpt-6.2-astra','gpt-6.2-sol','gemini-4-carbon','gemini-4-argon','gemini-4-neon','gemini-4-hydrogen']) {
  await page.locator('#model').fill(id);
  await page.locator(`#model-options .combo-option[data-value="${id}"]`).waitFor();
  assert.equal(await page.locator('#model-options .combo-option').first().getAttribute('data-value'),id);
 }
 await page.locator('#model').fill('gpt');
 assert.ok((await page.locator('#model-options .combo-option').first().getAttribute('data-value')).startsWith('gpt-6.3-'));
 await page.locator('#model').press('Escape');

 assert.equal(await page.locator('#api-key').getAttribute('type'),'text');
 assert.equal(await page.locator('#api-key').getAttribute('autocomplete'),'off');
 assert.equal(await page.locator('#api-key').evaluate(el=>getComputedStyle(el).webkitTextSecurity),'disc');
 await page.locator('#model').fill('claude opus');
 await page.locator('#model-options .combo-option').first().waitFor();
 assert.ok((await page.locator('#model-options').textContent()).includes('claude-opus-5-5'));
 await page.locator('#model').press('ArrowDown');await page.locator('#model').press('Enter');
 assert.ok((await page.locator('#model').inputValue()).startsWith('claude-opus-'));
 assert.equal(await page.locator('#protocol').getAttribute('data-value'),'anthropic_messages');
 assert.equal(await page.locator('#history-count').textContent(),'0');
 await page.locator('#model').fill('my-custom-unlisted-model');
 assert.ok((await page.locator('#model-options').textContent()).includes('可直接使用当前输入'));
 await page.locator('#model').press('Escape');
 assert.equal(await page.locator('#model').inputValue(),'my-custom-unlisted-model');

 await page.locator('#base-url').fill(endpoint);await page.locator('#api-key').fill('local-test-credential');
 await page.locator('#protocol').click();
 await page.locator('#protocol').press('Home');await page.locator('#protocol').press('ArrowDown');await page.locator('#protocol').press('ArrowDown');await page.locator('#protocol').press('Enter');
 assert.equal(await page.locator('#protocol').getAttribute('data-value'),'openai_chat');
 assert.ok(await page.locator('#protocol-options').isHidden());
 await page.locator('#protocol').click();await page.locator('#protocol').press('Escape');
 assert.ok(await page.locator('#protocol-options').isHidden());
 await page.locator('#sync-models').click();await page.getByText('已同步 1 个模型',{exact:false}).waitFor();
 await page.locator('#model').fill('');await page.locator('#model').focus();
 assert.equal(await page.locator('#model-options .combo-option').first().getAttribute('data-value'),'fixture-model');
 await page.locator('#model-options .combo-option').first().click();
 assert.equal(await page.locator('#model').inputValue(),'fixture-model');
 await page.locator('[data-mode=connectivity]').click();await page.locator('#start').click();
 await page.locator('#result-status').filter({hasText:'连接成功'}).waitFor();
 assert.equal(await page.locator('#result-score').textContent(),'—');
 assert.ok(seenSecret,'mock did not receive test credential');
 assert.equal(await page.locator('#strategy').count(),0);
 await page.locator('#model').fill('deepseek-v3.2');
 await page.locator('[data-mode=authenticity]').click();await page.locator('#start').click();
 await page.locator('#result-status').filter({hasText:'证据不足'}).waitFor();
 assert.equal(await page.locator('#result-score').textContent(),'—');
 assert.equal(await page.locator('#history-count').textContent(),'2');
 assert.equal(await page.locator('.check-row[data-category=protocol]').count(),4);
 assert.equal(await page.locator('.check-row[data-category=fingerprint]').count(),4);
 const downloadPromise=page.waitForEvent('download');await page.locator('#export').click();const download=await downloadPromise;
 const stream=await download.createReadStream();let exported='';for await(const chunk of stream)exported+=chunk;
 assert.ok(!exported.includes('local-test-credential'));assert.ok(!exported.includes(endpoint));assert.equal(JSON.parse(exported).status,'unknown');
 const stored=await page.evaluate(()=>JSON.parse(localStorage.getItem('llm-check.form.v1')));
 assert.equal(stored.base_url,endpoint);assert.equal(stored.api_key,'local-test-credential');assert.equal(stored.model,'deepseek-v3.2');assert.equal(stored.protocol,'openai_chat');assert.equal(stored.mode,'authenticity');
 assert.equal(await page.evaluate(()=>sessionStorage.length),0);
 await page.locator('[data-mode=pelican]').click();await page.locator('#start').click();
 await page.locator('#result-status').filter({hasText:'绘图完成'}).waitFor();
 await page.locator('#pelican-preview').waitFor();
 assert.ok(await page.locator('#score-block').isHidden());
 await page.waitForFunction(()=>document.getElementById('pelican-image').naturalWidth>0);
 assert.equal(await page.evaluate(()=>window.pelicanExecuted),undefined);
 const imageSource=await page.locator('#pelican-image').getAttribute('src');
 assert.ok(!decodeURIComponent(imageSource).includes('script'));assert.ok(!decodeURIComponent(imageSource).includes('evil.invalid'));assert.ok(!decodeURIComponent(imageSource).includes('local-test-credential'));
 const imageDownload=page.waitForEvent('download');await page.locator('#export').click();
 const imageStream=await (await imageDownload).createReadStream();let imageReport='';for await(const chunk of imageStream)imageReport+=chunk;
 const drawing=JSON.parse(imageReport);assert.equal(drawing.mode,'pelican');assert.equal(drawing.score,null);assert.ok(drawing.output.includes('<svg'));assert.ok(!imageReport.includes('local-test-credential'));
 slow=true;await page.locator('[data-mode=connectivity]').click();await page.locator('#start').click();await page.locator('#progress').waitFor();
 await page.waitForTimeout(200);await page.locator('#cancel').click();await page.getByText('已取消检测。',{exact:false}).waitFor();
 await page.waitForTimeout(300);assert.ok(cancelled,'upstream request was not cancelled');
 await page.locator('#history-tab').click();assert.equal(await page.locator('.history-row').count(),3);
 await page.locator('#clear-history').click();assert.equal(await page.locator('#history-count').textContent(),'0');
 await page.locator('#new-tab').click();
 await page.locator('#toggle-key').click();
 assert.equal(await page.locator('#api-key').evaluate(el=>getComputedStyle(el).webkitTextSecurity),'none');
 await page.reload();
 await page.locator('#save-status').filter({hasText:'已恢复'}).waitFor();
 assert.equal(await page.locator('#api-key').inputValue(),'local-test-credential');
 assert.equal(await page.locator('#base-url').inputValue(),endpoint);
 assert.equal(await page.locator('#model').inputValue(),'deepseek-v3.2');
 assert.equal(await page.locator('#protocol').getAttribute('data-value'),'openai_chat');
 assert.equal(await page.locator('[data-mode=connectivity]').getAttribute('aria-pressed'),'true');
 assert.equal(await page.locator('#api-key').evaluate(el=>getComputedStyle(el).webkitTextSecurity),'disc');
 assert.equal(await page.locator('#history-count').textContent(),'0');
 await page.locator('#clear-key').click();assert.equal(await page.locator('#api-key').inputValue(),'');
 assert.equal(await page.evaluate(()=>JSON.parse(localStorage.getItem('llm-check.form.v1')).api_key),'');
 await page.reload();assert.equal(await page.locator('#api-key').inputValue(),'');
 assert.equal(await page.locator('#base-url').inputValue(),endpoint);
 await page.locator('#clear-local').click();
 assert.equal(await page.locator('#base-url').inputValue(),'');
 assert.equal(await page.evaluate(()=>localStorage.getItem('llm-check.form.v1')),null);
 await page.reload();assert.equal(await page.locator('#base-url').inputValue(),'');
 // Saving happens when a valid check starts, including failed upstream checks.
 await page.route('**/api/v1/check',route=>route.fulfill({status:502,contentType:'application/json',body:JSON.stringify({error:'fixture upstream error'})}));
 await page.locator('#base-url').fill(endpoint);await page.locator('#api-key').fill('failure-test-credential');await page.locator('#model').fill('gpt-6.2-astra');await page.locator('#model').press('Escape');await page.locator('#protocol').click();await page.locator('#protocol-options [data-value=openai_chat]').click();
 await page.locator('#token-field').evaluate(el=>{el.hidden=false;});await page.locator('#service-token').fill('fixture-service-token');
 await page.locator('#start').click();await page.locator('#error').filter({hasText:'fixture upstream error'}).waitFor();
 await page.reload();assert.equal(await page.locator('#model').inputValue(),'gpt-6.2-astra');assert.equal(await page.locator('#protocol').getAttribute('data-value'),'openai_chat');assert.equal(await page.locator('#api-key').inputValue(),'failure-test-credential');assert.equal(await page.locator('#service-token').inputValue(),'fixture-service-token');
 await page.unroute('**/api/v1/check');
 await page.locator('#clear-local').click();
 // Corrupt local data must not prevent the rest of the page from working.
 await page.evaluate(()=>localStorage.setItem('llm-check.form.v1','{bad JSON'));
 await page.reload();assert.equal(await page.locator('#api-key').inputValue(),'');
 await page.locator('#clear-local').click();
 const blocked=await browser.newPage();
 blocked.on('pageerror',e=>errors.push(e.message));
 await blocked.addInitScript(()=>Object.defineProperty(window,'localStorage',{get(){throw new DOMException('Blocked','SecurityError');}}));
 await blocked.route('**/api/v1/check',route=>route.fulfill({status:502,contentType:'application/json',body:JSON.stringify({error:'fixture upstream error'})}));
 await blocked.goto(base+'/detection');
 await blocked.locator('#base-url').fill(endpoint);await blocked.locator('#api-key').fill('blocked-storage-test');await blocked.locator('#model').fill('test-model');await blocked.locator('#start').click();
 await blocked.locator('#save-status').filter({hasText:'未允许保存'}).waitFor();
 await blocked.locator('#error').filter({hasText:'fixture upstream error'}).waitFor();await blocked.close();

 await mkdir('artifacts',{recursive:true});await page.screenshot({path:'artifacts/detection-desktop.png',fullPage:true});
 await page.setViewportSize({width:390,height:844});await page.locator('#protocol').click();await page.screenshot({path:'artifacts/detection-mobile.png',fullPage:true});
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'mobile overflow');
 assert.deepEqual(errors,[]);
 console.log('UI passed: model sync, connectivity, unified protocol/fingerprint evidence, safe pelican rendering, export privacy, cancellation, history, saved form recovery/clearing, storage failure, custom dropdown keyboard controls, model catalog completion, mobile layout.');
}finally{await browser.close();upstream.closeAllConnections();await new Promise(resolve=>upstream.close(resolve));}
