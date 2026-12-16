"""Verify reviewed local sources and bind results to a SHA256 publication manifest."""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sources', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--reports', type=Path)
    args = parser.parse_args(argv)
    sources = args.sources.resolve()
    reports = (args.reports or sources.parent / 'reports').resolve()
    reports.mkdir(parents=True, exist_ok=True)
    spec = importlib.util.spec_from_file_location('deployment', Path(__file__).with_name('deploy.py'))
    deployment = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(deployment)
    before = deployment.fingerprint(sources)
    results = []
    for name in deployment.REPOS:
        root = sources / name
        paths = [str(root / part) for part in ('tools', 'src', 'scripts') if (root / part).is_dir()]
        checks = [
            ('pytest', [sys.executable, '-m', 'pytest', '-q']),
            ('ruff', [sys.executable, '-m', 'ruff', 'check', '.']),
            ('metadata', [sys.executable, 'tools/ecosystem.py', 'validate', '.']),
            ('workflow-policy', [sys.executable, 'tools/ecosystem.py', 'workflows', '.']),
            ('secrets', [sys.executable, 'tools/secret_scan.py', '.']),
            ('bandit', [sys.executable, '-m', 'bandit', '-r', *paths, '-ll', '-f', 'json',
                        '-o', str(reports / (name.strip('.') or 'community') / 'bandit.json')]),
        ]
        (reports / (name.strip('.') or 'community')).mkdir(exist_ok=True)
        for check, command in checks:
            run = subprocess.run(command, cwd=root, capture_output=True, text=True, encoding='utf-8',
                                 timeout=120, check=False)
            results.append({'repository': name, 'check': check, 'exit_code': run.returncode})
            # Local generated sources have no secrets; scanner outputs paths/types only.
            (reports / (name.strip('.') or 'community') / (check + '.txt')).write_text(
                run.stdout + run.stderr, encoding='utf-8')
            print(f'{name}: {check}: {"PASS" if run.returncode == 0 else "FAIL"}', flush=True)
    audit_path = reports / 'dependency-audit.json'
    run = subprocess.run([sys.executable, '-m', 'pip_audit', '-r', str(sources / 'security/requirements-dev.lock'),
                          '--no-deps', '--disable-pip', '--cache-dir', str(reports / '.audit-cache'),
                          '--timeout', '5', '--progress-spinner', 'off', '-f', 'json', '-o', str(audit_path)],
                         capture_output=True, text=True, encoding='utf-8', timeout=120, check=False)
    results.append({'repository': 'all', 'check': 'dependency-audit', 'exit_code': run.returncode})
    if audit_path.exists():
        audit = json.loads(audit_path.read_text(encoding='utf-8'))
        if any(dependency.get('vulns') for dependency in audit.get('dependencies', [])):
            results[-1]['exit_code'] = 1
    passed = all(result['exit_code'] == 0 for result in results)
    after = deployment.fingerprint(sources)
    if before != after:
        passed = False
        results.append({'repository': 'all', 'check': 'source-immutability', 'exit_code': 1})
    deployment.save(reports / 'verification.json', {'checks_passed': passed, 'results': results,
                                                   'scope': 'Windows Python 3.12 local checks; no remote GitHub verification'})
    deployment.save(reports / 'publication-manifest.json', {'checks_passed': passed, 'files': after,
                     'independent_security_review': False, 'engineering_admission': False,
                     'meaning': 'local checks only; owner content review and remote acceptance remain required'})
    print(f'Publication checks: {"PASS" if passed else "FAIL"}')
    return int(not passed)


if __name__ == '__main__':
    raise SystemExit(main())
