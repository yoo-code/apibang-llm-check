#!/usr/bin/env python3
"""Scan publishable files without printing suspected secrets."""
import hashlib
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
skip = {'.git', '.agents', '.codex', 'node_modules', 'bin', 'dist', 'artifacts', 'tmp', '__pycache__'}
patterns = {
    'private filesystem path': re.compile(r'(?:/Users/[^/\s]+/|/home/[^/\s]+/|/data/ai/)'),
    'private key': re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
    'provider key': re.compile(r'\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}'),
    'GitHub token': re.compile(r'\b(?:ghp_|github_pat_)[A-Za-z0-9_]{30,}'),
    'AWS access key': re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
    'URL credential': re.compile(r'https?://[^\s/"<>]+:[^\s/"<>]+@'),
}
# Reviewed public APIBang brand icons (no text or personal metadata chunks).
public_icons = {
    'web/icons/favicon-16.png': '8e6325a75f0454889a60bf2ced2946e1885ad009d0dd12658a719fed8429821d',
    'web/icons/favicon-32.png': '4203843d8a623cef83062530988d32897835e0bc45ebf7b351ad430274a005a9',
    'web/icons/favicon-48.png': '8afc7b481b48f5eb4688fc11c18a95dceda3453a6a8c205ffc4794cf0d01f38c',
    'web/icons/apple-touch-icon.png': '423d3340cd0c4e1d87bcfbbba2390f133b9d42d6a99e5513993f90d45f7d3260',
}
failures = []
checked = 0
for path in sorted(root.rglob('*')):
    rel = path.relative_to(root)
    if any(part in skip for part in rel.parts) or not path.is_file():
        continue
    if path.name.startswith('.env') and path.name != '.env.example':
        # Local secrets are ignored by both Git and Docker; never scan/print them.
        continue
    if path.suffix in {'.pem', '.key', '.p12', '.sqlite', '.db'}:
        failures.append(f'{rel}: prohibited private artifact')
        continue
    if rel.as_posix() in public_icons:
        if hashlib.sha256(path.read_bytes()).hexdigest() != public_icons[rel.as_posix()]:
            failures.append(f'{rel}: public icon changed; review before publishing')
        continue
    if path.suffix == '.bin':
        if str(rel) != 'internal/engine/fingerprintdata/shared_detector.bin':
            failures.append(f'{rel}: unreviewed binary asset')
        continue
    try:
        text = path.read_text(encoding='utf-8')
    except UnicodeDecodeError:
        failures.append(f'{rel}: unreviewed binary file')
        continue
    if rel.as_posix() == 'scripts/check-privacy.py':
        continue  # Pattern definitions deliberately contain secret-like syntax.
    checked += 1
    for label, pattern in patterns.items():
        for match in pattern.finditer(text):
            failures.append(f'{rel}:{text.count(chr(10), 0, match.start()) + 1}: {label}')

assets = root / 'internal/engine/fingerprintdata'
manifest = json.loads((assets / 'bundle.json').read_text())
actual = hashlib.sha256((assets / 'shared_detector.bin').read_bytes()).hexdigest()
if actual != manifest['files']['shared_detector.bin']['sha256']:
    failures.append('public detector checksum mismatch')
bank_hash = hashlib.sha256((assets / 'unified_bank.json').read_bytes()).hexdigest()
if bank_hash not in (root / 'internal/engine/general_fingerprint.go').read_text():
    failures.append('public model catalog checksum mismatch')
if (root / 'internal/engine/model_fingerprint_baseline.json').exists():
    failures.append('excluded private baseline exists')
if failures:
    print('\n'.join(failures))
    raise SystemExit(1)
print(f'Privacy patterns checked in {checked} text files; public reference checksums verified.')
