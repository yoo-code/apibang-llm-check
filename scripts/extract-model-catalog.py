#!/usr/bin/env python3
"""Merge public pricing model IDs and the bundled fingerprint reference IDs."""
import argparse
import hashlib
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
output = root / 'web/model-catalog.json'
reference = root / 'internal/engine/fingerprintdata/unified_bank.json'
providers = {
    'anthropic': 'Anthropic', 'openai': 'OpenAI', 'deepseek': 'DeepSeek',
    'gemini': 'Google', 'vertex_ai': 'Google', 'vertex_ai-language-models': 'Google',
    'zai': 'Z.ai', 'xai': 'xAI', 'moonshot': 'Moonshot', 'minimax': 'MiniMax',
    'qwen_ai_platform': 'Qwen', 'dashscope': 'Qwen',
}
reference_providers = {
    'Claude': 'Anthropic', 'GPT': 'OpenAI', 'Gemini': 'Google', 'Grok': 'xAI',
    'GLM': 'Z.ai', 'Kimi': 'Moonshot', 'Hunyuan': 'Tencent', 'MiMo': 'Xiaomi',
    'Seed': 'ByteDance', 'Step': 'StepFun', 'openPangu': 'Huawei',
    'Qwen': 'Qwen', 'DeepSeek': 'DeepSeek', 'MiniMax': 'MiniMax', 'Muse': 'Muse', 'SWE': 'Cognition', 'Amazon Ergo': 'Amazon',
}
identifier = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/@-]{0,239}')


def reference_models():
    entries = {}
    for item in json.loads(reference.read_bytes())['models']:
        model_id = item['id']
        # Claude's reference bank uses dots; requests use the canonical dash ID.
        if model_id.startswith('claude-'):
            model_id = model_id.replace('.', '-')
        entries[model_id] = {'id': model_id, 'provider': reference_providers[item['family_name']]}
    return entries


def validate(catalog):
    rows = catalog.get('models', [])
    seen = set()
    labels = set(providers.values()) | set(reference_providers.values())
    for row in rows:
        if (set(row) != {'id', 'provider'} or not identifier.fullmatch(row['id'])
                or row['provider'] not in labels or row['id'] in seen):
            raise SystemExit('Invalid, duplicate, or unreviewed catalog entry.')
        seen.add(row['id'])
    required = set(reference_models())
    required.update(row['id'] for row in json.loads((root / 'internal/engine/text_profiles.json').read_bytes()))
    missing = required - seen
    if missing:
        raise SystemExit('Catalog omits bundled reference models: ' + ', '.join(sorted(missing)))
    return len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sources', type=Path, nargs='*', help='Public pricing JSON files; later sources take precedence')
    parser.add_argument('--check', action='store_true', help='Validate the committed catalog without external files')
    args = parser.parse_args()
    if args.check:
        count = validate(json.loads(output.read_bytes()))
        print(f'Catalog verified: {count} unique models; all bundled reference models covered.')
        return
    if not args.sources:
        parser.error('provide at least one public pricing JSON file, or use --check')
    models, sources = {}, []
    for path in args.sources:
        raw = path.read_bytes()
        entries = json.loads(raw)
        count = 0
        for model_id, item in sorted(entries.items()):
            if not isinstance(item, dict) or item.get('source_kind') != 'official':
                continue
            if item.get('mode') not in ('chat', 'completion', 'responses'):
                continue
            if item.get('litellm_provider') not in providers:
                continue
            if not identifier.fullmatch(model_id):
                raise SystemExit('Unexpected model identifier; inspect source before publishing.')
            models[model_id] = {'id': model_id, 'provider': providers[item['litellm_provider']]}
            count += 1
        if not count:
            raise SystemExit('Source contains no eligible models.')
        # Do not include local source paths or private configuration in output.
        sources.append({'kind': 'public_pricing_catalog', 'sha256': hashlib.sha256(raw).hexdigest(), 'eligible_models': count})
    for model_id, row in reference_models().items():
        models.setdefault(model_id, row)
    profile_labels = {'deepseek':'DeepSeek','glm':'Z.ai','kimi':'Moonshot','qwen':'Qwen','minimax':'MiniMax','muse':'Muse'}
    for row in json.loads((root / 'internal/engine/text_profiles.json').read_bytes()):
        models.setdefault(row['id'], {'id': row['id'], 'provider': profile_labels[row['family']]})

    sources.append({'kind': 'bundled_fingerprint_reference', 'sha256': hashlib.sha256(reference.read_bytes()).hexdigest()})
    catalog = {
        'version': 1,
        'source': 'Public pricing catalogs and bundled fingerprint reference',
        'sources': sources,
        'models': [models[key] for key in sorted(models)],
    }
    count = validate(catalog)
    output.write_text(json.dumps(catalog, ensure_ascii=False, indent=2) + '\n')
    print(f'Extracted {count} public model IDs; prices and private configuration excluded.')


if __name__ == '__main__':
    main()
