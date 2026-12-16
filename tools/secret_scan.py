"""Scan without printing credentials. Network verification is deliberately disabled."""
import argparse
import json
from pathlib import Path
import sys
from detect_secrets import SecretsCollection
from detect_secrets.settings import default_settings

def scan(root):
    results = []
    with default_settings() as settings:
        settings.disable_filters('detect_secrets.filters.common.is_ignored_due_to_verification_policies',
                                 'detect_secrets.filters.allowlist.is_line_allowlisted',
                                 'detect_secrets.filters.heuristic.is_lock_file')
        for path in sorted(Path(root).rglob('*')):
            if not path.is_file() or any(p in {'.git', '.venv', '__pycache__', 'dist', '.pytest_cache', '.ruff_cache'} for p in path.parts):
                continue
            if path.is_symlink():
                raise ValueError('symlink refused')
            if path.stat().st_size > 3_000_000:
                raise ValueError('oversized file requires manual review')
            collection = SecretsCollection()
            collection.scan_file(str(path))
            for _, secret in collection:
                results.append({'path': path.relative_to(root).as_posix(), 'line': secret.line_number, 'type': secret.type})
    return results

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root')
    args = parser.parse_args()
    results = scan(args.root)
    print(json.dumps({'findings': results}, ensure_ascii=False, indent=2))
    sys.exit(int(bool(results)))
