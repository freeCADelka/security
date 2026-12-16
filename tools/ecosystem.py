"""Deterministic local checks. Never imports or executes target application code."""
from __future__ import annotations
import argparse
import ast
import json
import re
from pathlib import Path
import sys
import yaml
from jsonschema import Draft202012Validator, FormatChecker

class UniqueLoader(yaml.SafeLoader):
    pass

def unique_mapping(loader, node, deep=False):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str) or key in result:
            raise ValueError('duplicate or non-string YAML key')
        result[key] = loader.construct_object(value_node, deep=deep)
    return result

UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)

def load_yaml(path):
    if path.stat().st_size > 1_000_000:
        raise ValueError('metadata too large')
    loader = UniqueLoader(path.read_text(encoding='utf-8'))
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()

def validate(root):
    root = Path(root)
    schema = json.loads((root / 'schemas/app.schema.json').read_text(encoding='utf-8'))
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    targets = list((root / 'catalog/apps').glob('*.yaml'))
    targets.extend(path for path in root.rglob('app.yaml')
                   if not any(part in {'.git', 'dist', 'build', '.venv'} for part in path.relative_to(root).parts))
    seen = set()
    for path in targets:
        data = load_yaml(path)
        validator.validate(data)
        if data['id'] in seen:
            raise ValueError('duplicate app id')
        seen.add(data['id'])
    return len(targets)

def workflows(root):
    errors = []
    # Base policy runs this over candidate bytes; it never loads a candidate tool.
    for path in sorted((Path(root) / '.github/workflows').glob('*.yml')):
        text = path.read_text(encoding='utf-8')
        data = load_yaml(path)
        if not isinstance(data, dict):
            errors.append(str(path) + ': invalid workflow')
            continue
        for forbidden_pattern in ('continue-on-error:', 'pull_request_target:', 'secrets: inherit', 'self-hosted'):
            if forbidden_pattern in text and not (forbidden_pattern == 'pull_request_target:' and path.name == 'trusted-policy.yml'):
                errors.append(path.name + ': forbidden ' + forbidden_pattern)
        for ref in re.findall(r'(?m)^\s*-?\s*uses:\s*([^\s#]+)', text):
            if not re.fullmatch(r'(?:actions/(?:checkout|setup-python|upload-artifact)|github/codeql-action/(?:init|analyze))@[a-f0-9]{40}', ref):
                errors.append(path.name + ': unapproved action')
        if '${{ github.event.pull_request.' in text:
            errors.append(path.name + ': event expression in workflow; review injection surface')
        expected_permissions = ({'contents': 'read', 'pull-requests': 'read', 'statuses': 'write'}
                                if path.name == 'trusted-policy.yml' else {'contents': 'read'})
        if data.get('permissions') != expected_permissions:
            errors.append(path.name + ': workflow permissions must be contents: read')
        for job in data.get('jobs', {}).values():
            if job.get('runs-on') not in {'ubuntu-24.04', 'windows-2022'} or not isinstance(job.get('timeout-minutes'), int):
                errors.append(path.name + ': runner/timeout policy')
            if job.get('permissions', data.get('permissions')) != expected_permissions:
                errors.append(path.name + ': job permissions')
    return errors

def audit(root):
    root = Path(root)
    findings = []
    manifest = load_yaml(root / 'app.yaml') if (root / 'app.yaml').exists() else None
    for path in sorted((root / 'src').rglob('*')):
        if not path.is_file() or path.suffix not in {'.py', '.cs', '.js', '.ts', '.rs', '.cpp', '.c'}:
            continue
        if path.is_symlink() or path.stat().st_size > 2_000_000:
            findings.append({'rule': 'UNSAFE_INPUT', 'path': path.relative_to(root).as_posix(), 'line': 1})
            continue
        content = path.read_text(encoding='utf-8')
        checks = [
            ('DYNAMIC_EXECUTION', r'\b(?:eval|exec|compile)\s*\(|Assembly\.Load|Function\s*\('),
            ('NETWORK', r'\b(?:requests|httpx|urllib|socket|fetch|HttpClient|WebClient)\b'),
            ('EXTERNAL_PROCESS', r'\bsubprocess\b|os\.(?:system|popen)|Process\.Start|child_process'),
            ('PERSISTENCE', r'CurrentVersion.{0,8}Run|schtasks|crontab|LaunchAgents'),
            ('TELEMETRY', r'\b(?:sentry_sdk|posthog|mixpanel|opentelemetry)\b'),
            ('OBFUSCATION', r'base64\.b64decode|FromBase64String|marshal\.loads'),
            ('PROMPT_INJECTION', r'(?i)ignore\s+(?:all\s+)?previous\s+instructions|игнорируй\s+предыдущие'),
            ('FILESYSTEM', r'\bopen\s*\(|\.(?:read_text|write_text|read_bytes|write_bytes|unlink|rmdir)\s*\('),
        ]
        for rule, pattern in checks:
            for match in re.finditer(pattern, content):
                # Permissions are claims, so sensitive behavior still needs human review.
                findings.append({'rule': rule, 'path': path.relative_to(root).as_posix(),
                                 'line': content.count('\n', 0, match.start()) + 1,
                                 'severity': 'review_required'})
        if path.suffix == '.py':
            try:
                ast.parse(content)
            except SyntaxError:
                findings.append({'rule': 'INVALID_SYNTAX', 'path': path.relative_to(root).as_posix(), 'line': 1})
    return {'schema_version': 1, 'engine': 'deterministic-prototype', 'llm_used': False,
            'engineering_verdict': 'not_assessed', 'permissions_claim': manifest.get('permissions') if manifest else None,
            'findings': findings, 'decision': 'manual_review_required' if findings else 'no_pattern_findings',
            'coverage': 'src text patterns and Python syntax only; not a malware or engineering certificate'}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['validate', 'workflows', 'audit'])
    parser.add_argument('root', type=Path)
    args = parser.parse_args()
    if args.command == 'validate':
        print(json.dumps({'validated': validate(args.root)}))
        return 0
    if args.command == 'workflows':
        errors = workflows(args.root)
        print(json.dumps({'errors': errors}))
        return int(bool(errors))
    result = audit(args.root)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return int(bool(result['findings']))

if __name__ == '__main__':
    sys.exit(main())
