"""Back up and transfer the existing repository using GitHub's official transfer API."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import time

SOURCE = 'jatvardur28/scad_lira'
TARGET = 'freeCADelka/scad_lira'


def command(args, cwd=None):
    result = subprocess.run(args, cwd=cwd, capture_output=True, timeout=120, check=False)
    if result.returncode:
        raise RuntimeError(f'{args[0]} failed with exit {result.returncode}; response withheld')
    return result.stdout


def api(endpoint, method='GET', fields=()):
    args = ['gh', 'api', '--method', method, endpoint]
    for field in fields:
        args += ['-f', field]
    return json.loads(command(args))


def pages(endpoint):
    return [item for page in json.loads(command(['gh', 'api', '--paginate', '--slurp', endpoint])) for item in page]


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def refs(repository):
    for attempt in range(5):
        try:
            raw = command(['git', '-c', 'credential.helper=', 'ls-remote', '--heads', '--tags', f'https://github.com/{repository}.git'])
            break
        except RuntimeError:
            if attempt == 4:
                raise
            time.sleep(2)
    return dict(line.split()[::-1] for line in raw.decode('utf-8').splitlines())


def snapshot(destination):
    metadata = api('repos/' + SOURCE)
    if metadata['full_name'] != SOURCE or not metadata['permissions']['admin'] or metadata['private']:
        raise ValueError('source identity, admin permission and public visibility must match')
    destination.mkdir(parents=True, exist_ok=True)
    mirror = destination / 'scad_lira-pre-transfer.git'
    if not mirror.exists():
        command(['git', 'clone', '--mirror', f'https://github.com/{SOURCE}.git', str(mirror)])
    else:
        command(['git', 'fetch', '--prune', 'origin'], cwd=mirror)
    bundle = destination / 'scad_lira-pre-transfer.bundle'
    command(['git', 'bundle', 'create', str(bundle.resolve()), '--all'], cwd=mirror)
    command(['git', 'bundle', 'verify', str(bundle.resolve())], cwd=mirror)
    details = {'repository': metadata, 'refs': refs(SOURCE),
               'commits': command(['git', 'rev-list', '--all'], cwd=mirror).decode('utf-8').splitlines(),
               'bundle_sha256': hashlib.sha256(bundle.read_bytes()).hexdigest(),
               'snapshot_scope': 'Git mirror + bundle and all accessible GitHub metadata; no secret values exported'}
    for key, suffix in {'branches': 'branches', 'tags': 'tags', 'releases': 'releases',
                        'issues': 'issues?state=all', 'pulls': 'pulls?state=all', 'labels': 'labels',
                        'milestones': 'milestones?state=all', 'collaborators': 'collaborators',
                        'hooks': 'hooks', 'deploy_keys': 'keys', 'rulesets': 'rulesets'}.items():
        try:
            details[key] = pages('repos/' + SOURCE + '/' + suffix)
        except RuntimeError:
            details[key] = {'available': False}
    for key, suffix in {'actions_permissions': 'actions/permissions',
                        'workflow_permissions': 'actions/permissions/workflow',
                        'workflows': 'actions/workflows', 'branch_protection': 'branches/main/protection',
                        'actions_settings_inventory': 'actions/secrets',
                        'dependabot_settings_inventory': 'dependabot/secrets',
                        'environments': 'environments'}.items():
        try:
            details[key] = api('repos/' + SOURCE + '/' + suffix)
        except RuntimeError:
            details[key] = {'available': False}
    for issue in details.get('issues', []):
        if isinstance(issue, dict) and issue.get('number') and issue.get('comments'):
            save(destination / 'issues' / f'{issue["number"]}-comments.json',
                 pages(f'repos/{SOURCE}/issues/{issue["number"]}/comments'))
    for pull in details.get('pulls', []):
        if isinstance(pull, dict) and pull.get('number'):
            for kind in ('reviews', 'comments', 'commits', 'files'):
                save(destination / 'pulls' / f'{pull["number"]}-{kind}.json',
                     pages(f'repos/{SOURCE}/pulls/{pull["number"]}/{kind}'))
    save(destination / 'before-transfer.json', details)
    print(json.dumps({'id': metadata['id'], 'commits': len(details['commits']), 'refs': details['refs'],
                      'stars': metadata['stargazers_count'], 'forks': metadata['forks_count'],
                      'created_at': metadata['created_at'], 'bundle_verified': True}))


def transfer(destination, apply):
    before = json.loads((destination / 'before-transfer.json').read_text(encoding='utf-8'))
    bundle = destination / 'scad_lira-pre-transfer.bundle'
    if hashlib.sha256(bundle.read_bytes()).hexdigest() != before['bundle_sha256']:
        raise ValueError('backup bundle changed')
    if refs(SOURCE) != before['refs']:
        raise ValueError('source advanced; repeat snapshot and history audit')
    membership = api('user/memberships/orgs/freeCADelka')
    if membership['state'] != 'active' or membership['role'] != 'admin':
        raise ValueError('target organization owner permission required')
    repositories = pages('orgs/freeCADelka/repos')
    if any(item['name'] == 'scad_lira' for item in repositories):
        raise ValueError('target name already exists; no copying or overwrite permitted')
    if not apply:
        print(json.dumps({'source': SOURCE, 'target': TARGET, 'backup_verified': True, 'apply': False}))
        return
    result = api('repos/' + SOURCE + '/transfer', method='POST', fields=('new_owner=freeCADelka',))
    save(destination / 'transfer-api-response.json', result)
    for _ in range(30):
        try:
            after = api('repos/' + TARGET)
            if after['id'] == before['repository']['id']:
                break
        except RuntimeError:
            pass
        time.sleep(2)
    else:
        raise ValueError('transfer not confirmed; inspect GitHub before retrying')
    after_refs = refs(TARGET)
    if after_refs != before['refs'] or after['created_at'] != before['repository']['created_at']:
        raise ValueError('post-transfer refs or creation date mismatch')
    for key in ('stargazers_count', 'forks_count'):
        if after[key] != before['repository'][key]:
            raise ValueError('post-transfer metric mismatch; inspect before further changes')
    redirected = api('repos/' + SOURCE)
    if redirected['id'] != after['id'] or refs(SOURCE) != after_refs:
        raise ValueError('old URL redirect verification failed')
    mirror = destination / 'scad_lira-pre-transfer.git'
    command(['git', 'remote', 'set-url', 'origin', f'https://github.com/{TARGET}.git'], cwd=mirror)
    command(['git', 'fetch', 'origin'], cwd=mirror)
    after_commits = command(['git', 'rev-list', '--all'], cwd=mirror).decode('utf-8').splitlines()
    if set(after_commits) != set(before['commits']):
        raise ValueError('post-transfer commit set mismatch')
    save(destination / 'after-transfer.json', {'repository': after, 'refs': after_refs,
         'commits': after_commits, 'same_repository_id': True, 'same_created_at': True,
         'same_commits': True, 'same_refs': True, 'old_url_redirects': True})
    print(json.dumps({'transferred': TARGET, 'id': after['id'], 'commits_preserved': len(after_commits),
                      'refs_preserved': True, 'old_url_redirects': True}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['snapshot', 'transfer'])
    parser.add_argument('--backup', required=True, type=Path)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    if args.mode == 'snapshot':
        snapshot(args.backup)
    else:
        transfer(args.backup, args.apply)
