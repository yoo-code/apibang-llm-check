import { pelicanImage } from './pelican-image.js';
import { createCombobox } from './combobox.js';
import { loadForm, saveForm, removeForm } from './form-state.js';
const $ = id => document.getElementById(id);
const states = {passed:'特征符合',failed:'特征不符',unknown:'证据不足',error:'请求失败',cancelled:'已取消',pass:'通过',fail:'未通过',skipped:'未执行',unavailable:'不适用'};
const names = {connectivity:'基础连通性',general_connectivity:'基础连通性',numeric_fingerprint:'模型指纹比对',fingerprint_sample_1:'指纹采样 1',fingerprint_sample_2:'指纹采样 2',fingerprint_sample_3:'指纹采样 3',basic_message:'基础消息',basic_chat:'基础对话',thinking_signature:'思考签名',tool_use:'工具调用',structured_output:'结构化输出',stream_protocol:'流式协议',cache_semantics:'缓存语义',pdf:'PDF 能力',reasoning_effort:'推理参数',function_calling:'函数调用',juice:'推理强度特征',knowledge_cutoff:'知识边界',instruction_hierarchy:'指令层级',candy_attention:'注意力检查',responses_basic:'Responses 基础响应',responses_structured_output:'Responses 结构化输出',responses_stream_protocol:'Responses 流式协议',responses_function_calling:'Responses 函数调用',responses_cache_semantics:'Responses 缓存语义',responses_reasoning_effort:'Responses 推理参数',responses_long_context:'长上下文',behavioral_fingerprint:'行为指纹',reasoning_parameter_validation:'推理参数校验',service_tier_validation:'服务等级校验',thinking_parameter_validation:'思考参数校验'};
let mode='authenticity',busy=false,controller=null,timer=null,record=null,history=[];
const protocolOptions = [
  {value: 'auto', label: '自动选择', description: '按模型选择合适的请求协议'},
  {value: 'openai_responses', label: 'OpenAI Responses', description: '/v1/responses'},
  {value: 'openai_chat', label: 'OpenAI Chat', description: '/v1/chat/completions'},
  {value: 'anthropic_messages', label: 'Anthropic Messages', description: '/v1/messages'},
];
let protocol = 'auto', catalog = [], upstreamModels = [];
function setProtocol(value) {
  const option = protocolOptions.find(o => o.value === value) || protocolOptions[0];
  protocol = option.value;
  $('protocol').dataset.value = option.value;
  $('protocol-value').textContent = option.label;
}
function setKeyHidden(hidden = true) {
  // Chrome's password manager targets password fields. Use visual masking on
  // text inputs where supported; fallback preserves masking in other browsers.
  const cssMask = CSS.supports('-webkit-text-security', 'disc');
  $('api-key').type = !hidden || cssMask ? 'text' : 'password';
  $('api-key').classList.toggle('masked-key', hidden);
  $('toggle-key').textContent = hidden ? '显示' : '隐藏';
  $('toggle-key').setAttribute('aria-label', hidden ? '显示 API Key' : '隐藏 API Key');
  $('toggle-key').setAttribute('aria-pressed', String(!hidden));
}
function formValue() { return {...payload(), service_token: $('service-token').value}; }
function restoreForm() {
  const saved = loadForm();
  if (saved) {
    $('base-url').value = saved.base_url;
    $('api-key').value = saved.api_key;
    $('model').value = saved.model;
    $('service-token').value = saved.service_token;
    setProtocol(saved.protocol);
    setMode(saved.mode);
    $('save-status').textContent = '已恢复本机保存的配置，API Key 默认隐藏。';
  }
  setKeyHidden();
  if (!CSS.supports('-webkit-text-security', 'disc')) $('service-token').type = 'password';
}
function persistForm() {
  const saved = saveForm(formValue());
  $('save-status').textContent = saved ? '配置已保存到当前浏览器（含密钥）。' : '浏览器未允许保存，本次配置仅在当前页面有效。';
}
function normalizeSearch(value) { return value.toLowerCase().replace(/[.\s_/-]/g, ''); }
function modelOptions(query) {
  const entries = new Map(catalog.map(item => [item.id, {value: item.id, label: item.id, description: `${item.provider} · 模型目录`, upstream: false}]));
  for (const id of upstreamModels) entries.set(id, {value: id, label: id, description: '当前 API · 已同步', upstream: true});
  const terms = query.trim().split(/\s+/).filter(Boolean).map(normalizeSearch);
  const exact = query.trim().toLowerCase();
  const key = normalizeSearch(query);
  const rank = item => item.value.toLowerCase() === exact ? 0 : item.upstream ? 1 : key && normalizeSearch(item.value).startsWith(key) ? 2 : 3;
  return [...entries.values()]
    .filter(item => terms.every(term => normalizeSearch(`${item.value} ${item.description}`).includes(term)))
    .sort((a, b) => rank(a) - rank(b) || a.value.localeCompare(b.value))
    .slice(0, 50);
}
const protocolCombo = createCombobox({
  control: $('protocol'), popup: $('protocol-options'), options: () => protocolOptions,
  onSelect: option => { setProtocol(option.value); clearUpstreamModels(); },
});
const modelCombo = createCombobox({
  control: $('model'), popup: $('model-options'), editable: true, options: modelOptions,
  onSelect: option => { $('model').value = option.value; },
});
function modelHint() {
  $('model-help').textContent = `${catalog.length ? `模型目录 ${catalog.length} 项` : '可手动填写模型 ID'}${upstreamModels.length ? ` · 当前 API ${upstreamModels.length} 项优先显示` : ' · 可同步当前 API 的模型'}。支持输入筛选与自定义 ID。`;
}
function clearUpstreamModels() { upstreamModels = []; modelCombo.close(); modelHint(); }
async function loadCatalog() {
  try {
    const response = await fetch('/model-catalog.json', {cache: 'no-store', credentials: 'omit'});
    if (!response.ok) throw Error();
    const data = await response.json();
    catalog = Array.isArray(data.models) ? data.models.filter(item => item && typeof item.id === 'string' && item.id.length <= 240 && typeof item.provider === 'string') : [];
  } catch { catalog = []; }
  modelHint();
  modelCombo.refresh();
}
function message(id,text){$(id).textContent=text;$(id).hidden=!text;}
function setMode(value) {
  mode = value;
  document.querySelectorAll('[data-mode]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.mode === mode)));
  const copy = {
    authenticity: ['模型检测一次执行协议检查与指纹比对，合并生成一份报告。', '模型检测同时执行协议检查与指纹比对，会发送多轮请求，可能持续数分钟并产生上游费用。取消后，已经发出的请求仍可能计费。'],
    connectivity: ['发送随机挑战，检查所选接口是否可用。', '连通测试发送一次轻量请求，只检查接口可用性，不产生模型真实性评分。'],
    pelican: ['让模型生成一幅“鹈鹕骑自行车”的 SVG，直观比较绘图表现。', '鹈鹕测试生成绘图，可能等待数分钟并产生上游费用；本项不参与模型真实性评分。']
  };
  $('mode-help').textContent = copy[mode][0];
  $('cost-copy').textContent = copy[mode][1];
}

function tab(which){for(const name of ['new','history']){$(`${name}-tab`).setAttribute('aria-selected',String(which===name));$(`${name}-panel`).hidden=which!==name;}$('result').hidden=!record;}
function payload(){return {base_url:$('base-url').value.trim(),api_key:$('api-key').value.trim(),model:$('model').value.trim(),protocol,mode};}
function setBusy(value){busy=value;if(value){protocolCombo.close();modelCombo.close();}$('clear-local').disabled=value;$('inputs').disabled=value;$('start').disabled=value;$('clear-key').disabled=value;$('cancel').hidden=!value;}
async function post(path,data,signal){const headers={'Content-Type':'application/json'};if($('service-token').value)headers.Authorization=`Bearer ${$('service-token').value}`;const response=await fetch(path,{method:'POST',headers,body:JSON.stringify(data),signal,cache:'no-store',credentials:'omit'});let result;try{result=await response.json();}catch{throw Error('检测服务没有返回有效 JSON，请检查反向代理和超时配置。');}if(!response.ok){if(response.status===401)$('token-field').hidden=false;throw Error(result.error||`请求失败 (${response.status})`);}return result;}
function element(tag,text,className){const el=document.createElement(tag);if(text!==undefined)el.textContent=text;if(className)el.className=className;return el;}
function statusLabel(r) {
  if (r.status === 'passed' && r.mode === 'connectivity') return '连接成功';
  if (r.status === 'passed' && r.mode === 'pelican') return '绘图完成';
  return states[r.status] || '未知';
}
function render(r) {
  record = r;
  $('result').hidden = false;
  $('result-status').textContent = statusLabel(r);
  $('result-status').className = `status ${r.status}`;
  $('result-model').textContent = r.model;
  $('result-score').textContent = r.score ?? '—';
  $('score-block').hidden = r.mode === 'pelican' || r.mode === 'connectivity';
  $('result-meta').textContent = `${r.protocol} · ${(r.duration_ms / 1000).toFixed(1)} 秒 · ${r.requests} 次请求 · ${new Date(r.started_at).toLocaleString()}`;
  const scopes = {
    protocol_and_fingerprint: `协议检查：${states[r.protocol_status] || '证据不足'}；指纹比对：${states[r.fingerprint_status] || '证据不足'}。两类证据合并判断，检测通过不等于模型身份认证。`,
    connectivity: '连通性：接口可用不代表模型身份已被验证。',
    visual: '鹈鹕测试：展示模型生成的绘图，不产生模型真实性评分。'
  };
  $('result-scope').textContent = (scopes[r.scope] || '证据不足，无法判定模型身份。') + (r.reference_model ? ` 参考模型：${r.reference_model}` : '');
  message('result-error', r.error || '');
  $('checks').replaceChildren();
  const categories = {protocol: '协议', fingerprint: '指纹', connectivity: '连通', visual: '绘图'};
  for (const c of r.checks || []) {
    const row = element('article', undefined, 'check-row');
    row.dataset.category = c.category;
    const heading = element('div', undefined, 'check-heading');
    heading.append(element('b', `${categories[c.category] || '检查'} · ${names[c.name] || (c.name === 'pelican' ? '鹈鹕测试' : c.name)}`), element('span', states[c.status] || c.status, `status ${c.status}`));
    row.append(heading, element('p', `${c.description}${c.duration_ms ? ` · ${c.duration_ms} ms` : ''}`));
    if (c.details && Object.keys(c.details).length) {
      const detail = element('details');
      detail.append(element('summary', '查看结构化证据'), element('pre', JSON.stringify(c.details, null, 2)));
      row.append(detail);
    }
    $('checks').append(row);
  }
  $('pelican-image').removeAttribute('src');
  const image = r.mode === 'pelican' ? pelicanImage(r.output) : null;
  $('pelican-preview').hidden = !image;
  if (image) $('pelican-image').src = image;
}

function renderHistory(){$('history-count').textContent=history.length;$('history-list').replaceChildren();if(!history.length){$('history-list').append(element('p','暂无检测记录。','field-help'));return;}for(const r of history){const row=element('div',undefined,'history-row'),info=element('div'),button=element('button','查看报告');info.append(element('b',r.model),element('small',`${new Date(r.started_at).toLocaleTimeString()} · ${statusLabel(r)} · ${r.requests} 次请求`));button.type='button';button.addEventListener('click',()=>{render(r);$('result').scrollIntoView({behavior:'smooth',block:'start'});});row.append(info,button);$('history-list').append(row);}}
$('check-form').addEventListener('submit',async event=>{event.preventDefault();if(busy)return;message('error','');message('notice','');const data=payload();persistForm();controller=new AbortController();setBusy(true);$('progress').hidden=false;$('result').hidden=true;$('elapsed').textContent='已等待 0 秒 · 请求进行中';const started=Date.now();timer=setInterval(()=>{$('elapsed').textContent=`已等待 ${Math.floor((Date.now()-started)/1000)} 秒 · 请求进行中`;},1000);try{const r=await post('/api/v1/check',data,controller.signal);history.unshift(r);history=history.slice(0,20);renderHistory();render(r);$('result').scrollIntoView({behavior:'smooth',block:'start'});}catch(e){if(e.name==='AbortError')message('notice','已取消检测。已经发出的请求可能已产生上游费用。');else message('error',e.message);}finally{clearInterval(timer);timer=null;controller=null;setBusy(false);$('progress').hidden=true;}});
$('sync-models').addEventListener('click',async()=>{if(busy)return;if(!$('base-url').reportValidity()||!$('api-key').reportValidity())return;message('error','');message('notice','');controller=new AbortController();setBusy(true);$('sync-models').textContent='同步中…';try{const r=await post('/api/v1/models',payload(),controller.signal);upstreamModels = Array.isArray(r.models) ? r.models.filter(id=>typeof id==='string'&&id.length<=240) : [];modelHint();modelCombo.refresh();message('notice',`已同步 ${r.models.length} 个模型，可在模型 ID 输入框中选择。`);}catch(e){if(e.name!=='AbortError')message('error',e.message);else message('notice','已取消同步。');}finally{controller=null;setBusy(false);$('sync-models').textContent='↻ 同步模型列表';}});
$('cancel').addEventListener('click',()=>controller?.abort());
$('toggle-key').addEventListener('click', () => setKeyHidden(!$('api-key').classList.contains('masked-key')));
$('clear-key').addEventListener('click', () => {
  $('api-key').value = '';
  $('service-token').value = '';
  setKeyHidden();
  clearUpstreamModels();
  const saved = loadForm();
  const cleared = saved ? saveForm({...saved, api_key: '', service_token: ''}) : removeForm();
  $('save-status').textContent = cleared ? '已清除页面和本地配置中的密钥。' : '页面密钥已清空；本地删除失败，请清除此站点的浏览器数据。';
  message('notice', '已清空当前页面的密钥和访问令牌。');
});
$('clear-local').addEventListener('click', () => {
  const cleared = removeForm();
  $('base-url').value = '';
  $('api-key').value = '';
  $('service-token').value = '';
  $('model').value = '';
  setProtocol('auto');
  setMode('authenticity');
  setKeyHidden();
  clearUpstreamModels();
  protocolCombo.close();
  $('save-status').textContent = cleared ? '本地配置已清除，下次开始检测时重新保存。' : '本地删除失败，请清除此站点的浏览器数据。';
});
$('clear-history').addEventListener('click',()=>{history=[];record=null;$('result').hidden=true;renderHistory();});
$('base-url').addEventListener('input', clearUpstreamModels);
$('api-key').addEventListener('input', clearUpstreamModels);
$('new-tab').addEventListener('click',()=>tab('new'));$('history-tab').addEventListener('click',()=>tab('history'));
document.querySelectorAll('[role=tab]').forEach(b=>b.addEventListener('keydown',e=>{if(['ArrowLeft','ArrowRight'].includes(e.key)){e.preventDefault();const which=b.id==='new-tab'?'history':'new';tab(which);$(`${which}-tab`).focus();}}));
document.querySelectorAll('[data-mode]').forEach(b=>b.addEventListener('click',()=>setMode(b.dataset.mode)));
$('export').addEventListener('click',()=>{if(!record)return;const url=URL.createObjectURL(new Blob([JSON.stringify(record,null,2)],{type:'application/json'}));const a=element('a');a.href=url;a.download=`llm-check-${new Date(record.started_at).toISOString().replaceAll(':','-')}.json`;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);});
window.addEventListener('pagehide',()=>{controller?.abort();$('api-key').value='';$('service-token').value='';history=[];record=null;clearInterval(timer);clearUpstreamModels();protocolCombo.close();setKeyHidden();$('checks').replaceChildren();$('pelican-image').removeAttribute('src');$('result').hidden=true;renderHistory();});
window.addEventListener('pageshow',event=>{if(event.persisted)restoreForm();});
restoreForm();
renderHistory();
void loadCatalog();
try{const response=await fetch('/api/v1/meta',{cache:'no-store'});if(!response.ok)throw Error();const meta=await response.json();$('token-field').hidden=!meta.auth_required;$('version').textContent=`v${meta.version}`;}catch{message('error','无法连接检测服务，请确认服务已经启动。');}
