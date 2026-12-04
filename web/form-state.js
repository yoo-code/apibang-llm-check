// Only explicit form fields are stored; reports and discovered model lists stay
// in memory. Read persisted values as untrusted input and never render as HTML.
export const STORAGE_KEY = 'llm-check.form.v1';
const protocols = new Set(['auto', 'openai_chat', 'openai_responses', 'anthropic_messages', 'gemini']);
const modes = new Set(['authenticity', 'connectivity', 'pelican']);

export function normalizeForm(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  if (value.version !== undefined && value.version !== 1) return null;
  const text = (key, max) => typeof value[key] === 'string' && value[key].length <= max ? value[key] : '';
  return {
    version: 1,
    base_url: text('base_url', 2048),
    api_key: text('api_key', 4096),
    model: text('model', 240),
    protocol: protocols.has(value.protocol) ? value.protocol : 'auto',
    deep_checks: value.deep_checks === true,
    usage_audit: typeof value.usage_audit === 'boolean' ? value.usage_audit : true,
    strict_native: typeof value.strict_native === 'boolean' ? value.strict_native : true,
    mode: modes.has(value.mode) ? value.mode : 'authenticity',
    service_token: text('service_token', 4096),
  };
}

export function loadForm() {
  try { return normalizeForm(JSON.parse(localStorage.getItem(STORAGE_KEY))); }
  catch { return null; }
}

export function saveForm(value) {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(normalizeForm(value))); return true; }
  catch { return false; }
}

export function removeForm() {
  try { localStorage.removeItem(STORAGE_KEY); return true; }
  catch { return false; }
}
