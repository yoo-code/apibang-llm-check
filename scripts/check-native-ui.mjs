// Same prerequisites as check-ui.mjs; uses only an in-memory fake provider.
import assert from 'node:assert/strict';
import http from 'node:http';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright-core');
const base=process.env.LLM_CHECK_URL||'http://127.0.0.1:8098';
let outcome='unsupported',calls=0,cacheNonce='',cacheDeletes=0;
const upstream=http.createServer(async(req,res)=>{
 let body='';for await(const chunk of req)body+=chunk;
 calls++;
 assert.equal(req.headers['x-goog-api-key'],'native-fixture-key');
 assert.ok(req.url.startsWith('/v1beta/models')||req.url.startsWith('/v1beta/cachedContents'));
 if(req.method==='GET'){res.setHeader('Content-Type','application/json');res.end(JSON.stringify({models:[{name:'models/gemini-3.8-flash',supportedGenerationMethods:['generateContent']}]}));return;}
 res.setHeader('Content-Type','application/json');
 if(outcome==='unsupported'){res.writeHead(400);res.end(JSON.stringify({error:{code:'unsupported_protocol',message:'Gemini protocol is not supported'}}));return;}
 if(outcome==='not-found'){res.writeHead(404);res.end(JSON.stringify({error:{message:'model not found'}}));return;}
 if(outcome==='auth'){res.writeHead(401);res.end(JSON.stringify({error:{message:'native-fixture-key'}}));return;}
 if(req.method==='DELETE'){cacheDeletes++;res.writeHead(204);res.end();return;}
 const payload=JSON.parse(body),nonce=/(?:ACK-[A-Z0-9]+|P[A-Z0-9]{15})/.exec(body)?.[0]||'1 2 3';
 if(req.url==='/v1beta/cachedContents'){cacheNonce=nonce;assert.equal(payload.ttl,'60s');res.end(JSON.stringify({name:'cachedContents/ui-fixture'}));return;}
 const content={role:'model',parts:[{text:nonce}]};
 const reject=message=>{res.writeHead(400);res.end(JSON.stringify({error:{status:'INVALID_ARGUMENT',message}}));};
 const level=payload.generationConfig.thinkingConfig?.thinkingLevel;
 if(['minimal','xhigh'].includes(level)&&outcome!=='version-conflict'){reject(`thinkingLevel ${level} is not supported`);return;}
 if(payload.tools&&payload.toolConfig.functionCallingConfig.mode==='NONE'){
  const signature=payload.contents[1].parts.find(p=>p.functionCall)?.thoughtSignature;
  if(!signature){reject('Missing required thoughtSignature');return;}
  if(signature!=='opaque-fixture-signature'){reject('Invalid thoughtSignature');return;}
 }

 if(payload.tools){const config=payload.toolConfig.functionCallingConfig;if(config.mode==='ANY')content.parts=[{thoughtSignature:'opaque-fixture-signature',functionCall:{name:config.allowedFunctionNames[0],id:'call_test',args:{nonce}}}];else content.parts=[{text:payload.contents[2].parts[0].functionResponse.response.receipt}];}
 if(payload.generationConfig.responseMimeType==='application/json')content.parts=[{text:JSON.stringify({nonce})}];
 const response={modelVersion:'gemini-3.8-flash',candidates:[{index:0,content,finishReason:'STOP'}],usageMetadata:{promptTokenCount:6000,candidatesTokenCount:10,totalTokenCount:6010}};
 if(payload.cachedContent){content.parts=[{text:cacheNonce}];response.usageMetadata.cachedContentTokenCount=5500;}
 if(req.url.includes(':streamGenerateContent')){res.setHeader('Content-Type','text/event-stream');res.end(`data: ${JSON.stringify(response)}\n\n`);}else res.end(JSON.stringify(response));
});
await new Promise(resolve=>upstream.listen(0,'127.0.0.1',resolve));
const launch={headless:true};if(process.env.CHROME_PATH)launch.executablePath=process.env.CHROME_PATH;
const browser=await chromium.launch(launch);
try{
 const page=await browser.newPage({viewport:{width:1440,height:1120}}),errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto(base+'/detection');
 await page.locator('#usage-audit').uncheck();
 await page.locator('#base-url').fill(`http://127.0.0.1:${upstream.address().port}/v1`);
 await page.locator('#api-key').fill('native-fixture-key');
 await page.locator('#model').fill('gemini-3.8-flash');await page.locator('#model').press('Escape');
 assert.ok(await page.locator('#strict-native').isChecked());assert.ok(await page.locator('#protocol').isEnabled());
 assert.equal(await page.locator('#protocol-value').textContent(),'Gemini 原生');
 await page.locator('#protocol').click();await page.locator('#protocol-options').waitFor();
 await page.locator('#protocol-options [data-value=openai_chat]').click();
 assert.ok(!(await page.locator('#strict-native').isChecked()));
 assert.equal(await page.locator('#protocol-value').textContent(),'OpenAI Chat');
 await page.locator('#protocol').click();await page.locator('#protocol-options [data-value=auto]').click();
 await page.locator('#strict-native').check();

 await page.locator('#sync-models').click();await page.locator('#notice').filter({hasText:'已同步 1 个模型'}).waitFor();
 await page.locator('#start').click();await page.locator('#result-status').filter({hasText:'严格验收未通过'}).waitFor();
 assert.equal(await page.locator('#result-score').textContent(),'0');assert.ok((await page.locator('#result-scope').textContent()).includes('原生协议'));
 await page.locator('#strict-native').uncheck();assert.ok(await page.locator('#protocol').isEnabled());
 await page.locator('#start').click();await page.locator('#result-status').filter({hasText:'证据不足'}).waitFor();assert.equal(await page.locator('#result-score').textContent(),'—');
 await page.locator('#strict-native').check();outcome='not-found';
 await page.locator('#start').click();await page.locator('#checks').filter({hasText:'未找到端点或模型'}).waitFor();assert.equal(await page.locator('#result-score').textContent(),'—');
 outcome='auth';await page.locator('#start').click();await page.locator('#result-status').filter({hasText:'请求失败'}).waitFor();assert.equal(await page.locator('#result-score').textContent(),'—');assert.ok(!(await page.locator('#result').textContent()).includes('native-fixture-key'));
 outcome='supported';const before=calls;await page.locator('#start').click();await page.locator('#checks').filter({hasText:'有效样本不足三组'}).waitFor();
 assert.equal(calls-before,18);assert.equal(await page.locator('.check-row[data-category=protocol]').count(),9);assert.equal(await page.locator('.check-row[data-category=fingerprint]').count(),4);
 assert.ok((await page.locator('#checks').textContent()).includes('上游未返回缓存用量字段'));
 assert.ok((await page.locator('#checks').textContent()).includes('删除和篡改签名均被明确拒绝'));
 outcome='version-conflict';await page.locator('#start').click();await page.locator('#result-status').filter({hasText:'版本特征冲突'}).waitFor();assert.equal(await page.locator('#result-score').textContent(),'—');
 outcome='supported';await page.locator('#deep-checks').check();const deepBefore=calls;await page.locator('#start').click();await page.locator('#checks').filter({hasText:'显式缓存已创建、读取并删除'}).waitFor();assert.equal(calls-deepBefore,21);assert.equal(cacheDeletes,1);
 await page.reload();assert.ok(await page.locator('#strict-native').isChecked());assert.ok(await page.locator('#protocol').isEnabled());assert.ok(await page.locator('#deep-checks').isChecked());await page.locator('#deep-checks').uncheck();
 await page.locator('#strict-native').uncheck();await page.locator('#protocol').click();await page.locator('#protocol-options [data-value=gemini]').click();
 await page.locator('#start').click();await page.locator('#checks').filter({hasText:'有效样本不足三组'}).waitFor();
 await page.reload();assert.equal(await page.locator('#protocol').getAttribute('data-value'),'gemini');assert.ok(!(await page.locator('#strict-native').isChecked()));
 await page.setViewportSize({width:390,height:844});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 assert.deepEqual(errors,[]);
 console.log('Native UI passed: Gemini models/auth, strict zero, normal unknown, 404/auth handling, version controls, signature removal/tamper, conflict veto, explicit cache lifecycle, fingerprint, persistence and mobile layout.');
}finally{await browser.close();upstream.closeAllConnections();await new Promise(resolve=>upstream.close(resolve));}
