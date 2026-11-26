#!/usr/bin/env python3
"""Extract public model identifiers from an APIBang bundled pricing JSON file."""
import argparse
import hashlib
import json
import re
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path)
args = parser.parse_args()
raw = args.source.read_bytes()
entries = json.loads(raw)
providers = {
    'anthropic': 'Anthropic', 'openai': 'OpenAI', 'deepseek': 'DeepSeek',
    'gemini': 'Google', 'vertex_ai': 'Google', 'vertex_ai-language-models': 'Google',
    'zai': 'Z.ai', 'xai': 'xAI', 'moonshot': 'Moonshot', 'minimax': 'MiniMax',
    'qwen_ai_platform': 'Qwen', 'dashscope': 'Qwen',
}
models = []
for model_id, item in sorted(entries.items()):
    if not isinstance(item, dict) or item.get('source_kind') != 'official':
        continue
    if item.get('mode') not in ('chat', 'completion', 'responses'):
        continue
    if item.get('litellm_provider') not in providers:
        continue
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/@-]{0,239}', model_id):
        raise SystemExit('Unexpected model identifier; inspect source before publishing.')
    models.append({'id': model_id, 'provider': providers[item['litellm_provider']]})
if not models:
    raise SystemExit('No eligible models found.')
output = Path(__file__).resolve().parents[1] / 'web/model-catalog.json'
output.write_text(json.dumps({
    'version': 1,
    'source': 'APIBang bundled public pricing catalog',
    'source_sha256': hashlib.sha256(raw).hexdigest(),
    'models': models,
}, ensure_ascii=False, indent=2) + '\n')
print(f'Extracted {len(models)} public text model IDs; prices and private configuration excluded.')
