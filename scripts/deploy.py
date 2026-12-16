"""Owner-operated GitHub bootstrap. Default: offline plan. No organization creation API."""
from __future__ import annotations
import argparse
import base64
import os
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ORG = 'freeCADelka'
REPOS = {'.github': ['community', 'documentation'], 'hub': ['documentation', 'utilities'],
         'app-template': ['utilities', 'documentation', 'python'], 'security': ['ai-skills', 'security']}
TEAMS = ['core-maintainers', 'security-reviewers', 'engineering-reviewers', 'structural-reviewers',
         'bim-reviewers', 'community-moderators']
CHECKS = ['quality', 'security', 'freecadelka/trusted-policy']

def command(args, *, body=None, cwd=None):
    # Executables/arguments are fixed by this script. No shell evaluation or token printing.
    environment = os.environ.copy()
    if args[0] == 'git' and 'push' in args:
        credential = subprocess.run(['gh', 'auth', 'token'], capture_output=True, text=True, timeout=15, check=True).stdout.strip()
        encoded = base64.b64encode(('x-access-token:' + credential).encode()).decode()
        environment.update({'GIT_CONFIG_COUNT': '2', 'GIT_CONFIG_KEY_0': 'credential.helper',
                            'GIT_CONFIG_VALUE_0': '', 'GIT_CONFIG_KEY_1': 'http.https://github.com/.extraheader',
                            'GIT_CONFIG_VALUE_1': 'Authorization: Basic ' + encoded, 'GIT_TERMINAL_PROMPT': '0'})
    result = subprocess.run(args, env=environment, input=json.dumps(body) if body is not None else None,
                            capture_output=True, text=True, encoding='utf-8', cwd=cwd, timeout=120, check=False)
    if result.returncode:
        raise RuntimeError(f'{args[0]} failed (exit {result.returncode}); no response body logged')
    return result.stdout

def api(method, endpoint, body=None):
    args = ['gh', 'api', '--method', method, endpoint, '-H', 'Accept: application/vnd.github+json',
            '-H', 'X-GitHub-Api-Version: 2022-11-28']
    if body is not None:
        args += ['--input', '-']
    value = command(args, body=body)
    return json.loads(value) if value.strip() else None

def fingerprint(sources):
    output = {}
    for name in REPOS:
        root = sources / name
        for path in sorted(root.rglob('*')):
            if any(part in {'.git', '__pycache__', '.pytest_cache', '.ruff_cache', 'dist', 'build'} for part in path.relative_to(root).parts):
                continue
            if path.is_symlink():
                raise ValueError('symlink refused')
            if path.is_file():
                output[name + '/' + path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return output

def protection(mode):
    production = mode == 'production'
    return {'required_status_checks': {'strict': True, 'checks': [{'context': check, 'app_id': 15368} for check in CHECKS]},
            'enforce_admins': production,
            'required_pull_request_reviews': {'dismiss_stale_reviews': True,
                 'require_code_owner_reviews': production, 'required_approving_review_count': 1 if production else 0,
                 'require_last_push_approval': production},
            'restrictions': None, 'required_linear_history': True, 'allow_force_pushes': False,
            'allow_deletions': False, 'required_conversation_resolution': True}

def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    temporary.replace(path)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sources', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--mode', choices=['bootstrap', 'production'], default='bootstrap')
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--manifest', type=Path)
    parser.add_argument('--state', type=Path)
    parser.add_argument('--ack-bootstrap-owner-bypass', action='store_true')
    parser.add_argument('--bootstrap-expires', help='UTC YYYY-MM-DD, maximum 14 days from execution')
    args = parser.parse_args(argv)
    plan = {'organization': ORG, 'create_repositories': list(REPOS), 'empty_teams': TEAMS,
            'mode': args.mode, 'branch_protection': protection(args.mode),
            'manual_prerequisites': ['create exact organization on GitHub Free', 'enable mandatory 2FA',
                                     'restrict member deletion/visibility changes', 'approve all external workflows'],
            'existing_repositories': 'refused unless created by this script and recorded by ID in state',
            'official_engineering_releases': 'blocked until independent admission verifier is deployed'}
    if not args.apply:
        print(json.dumps(plan, ensure_ascii=False, indent=2))
        return 0
    if not args.manifest or not args.state:
        raise ValueError('--manifest and --state required')
    manifest = json.loads(args.manifest.read_text(encoding='utf-8'))
    if manifest.get('checks_passed') is not True or manifest.get('files') != fingerprint(args.sources):
        raise ValueError('publication review manifest missing, failed or changed')
    if args.mode == 'bootstrap':
        if not args.ack_bootstrap_owner_bypass or not args.bootstrap_expires:
            raise ValueError('explicit owner bootstrap exception and expiry required')
        delta = datetime.fromisoformat(args.bootstrap_expires).replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)
        if not 0 < delta.total_seconds() <= 14 * 86400:
            raise ValueError('bootstrap expiry must be within 14 days')
    user = api('GET', 'user')
    if user['login'] != 'jatvardur28':
        raise ValueError('unexpected authenticated owner')
    membership = api('GET', f'user/memberships/orgs/{ORG}')
    if membership['state'] != 'active' or membership['role'] != 'admin':
        raise ValueError('organization owner required')
    org = api('GET', f'orgs/{ORG}')
    if org.get('plan', {}).get('name') not in {'free', 'free_organization'}:
        raise ValueError('expected GitHub Free plan; billing change is not authorized')
    if org.get('two_factor_requirement_enabled') is not True:
        raise ValueError('owner must enable organization 2FA before deployment')
    # These settings are UI-owned where REST does not offer a write field; never claim applied.
    for key in ('members_can_delete_repositories', 'members_can_change_repo_visibility'):
        if org.get(key) is not False:
            raise ValueError(key + ' must be disabled by owner in Member privileges')
    state = json.loads(args.state.read_text(encoding='utf-8')) if args.state.exists() else {'repos': {}}
    if state.get('organization', ORG) != ORG:
        raise ValueError('state organization mismatch')
    state['organization'] = ORG
    state['mode'] = args.mode
    state['bootstrap_expires'] = args.bootstrap_expires if args.mode == 'bootstrap' else None
    # Complete read-only preflight before any mutation. No access is assigned to unknown users.
    existing = json.loads(command(['gh', 'api', '--paginate', '--slurp', f'orgs/{ORG}/repos?per_page=100']))
    indexed = {repo['name']: repo for page in existing for repo in page}
    for name in REPOS:
        if name in indexed and state['repos'].get(name, {}).get('id') != indexed[name]['id']:
            raise ValueError('refusing existing repository ' + name)
    pools_response = None
    if args.mode == 'production':
        pools_response = api('GET', f'repos/{ORG}/hub/contents/registry/reviewers.json?ref=main')
        pools = json.loads(base64.b64decode(pools_response['content']))
        if not any(t != e for t in pools['technical'] for e in pools['engineering']):
            raise ValueError('two independent reviewer pools required')
        for login in set(pools['technical'] + pools['engineering']):
            for name in REPOS:
                permission = api('GET', f'repos/{ORG}/{name}/collaborators/{login}/permission')['permission']
                if permission not in {'write', 'maintain', 'admin'}:
                    raise ValueError('reviewer lacks write: ' + login)
    api('PATCH', f'orgs/{ORG}', {'name': ORG, 'description': 'Открытая инженерная экосистема. Инженеры создают. ИИ помогает. Сообщество совершенствует.',
                               'default_repository_permission': 'none', 'members_can_create_repositories': False,
                               'members_can_create_public_repositories': False, 'members_can_create_private_repositories': False,
                               'members_can_create_pages': False})
    existing_teams = api('GET', f'orgs/{ORG}/teams?per_page=100')
    for team in TEAMS:
        if not any(item['slug'] == team for item in existing_teams):
            api('POST', f'orgs/{ORG}/teams', {'name': team, 'privacy': 'closed', 'permission': 'pull'})
    for name, topics in REPOS.items():
        endpoint = f'repos/{ORG}/{name}'
        if name not in indexed:
            created = api('POST', f'orgs/{ORG}/repos', {'name': name, 'private': False,
                          'auto_init': False, 'has_issues': True, 'has_wiki': False,
                          'description': f'{ORG}: {name}'})
            state['repos'][name] = {'id': created['id'], 'initialized': False}
            save(args.state, state)
        entry = state['repos'][name]
        source = args.sources / name
        if not entry.get('initialized'):
            # Initial creation only. Never force-push or overwrite a nonempty remote.
            remote = f'https://github.com/{ORG}/{name}.git'
            if command(['git', 'ls-remote', remote]).strip():
                raise ValueError('remote has content; review partial deployment manually')
            if not (source / '.git').exists():
                command(['git', 'init', '-b', 'main'], cwd=source)
            command(['git', 'add', '--all'], cwd=source)
            command(['git', '-c', f'user.name={user["login"]}', '-c',
                     f'user.email={user["id"]}+{user["login"]}@users.noreply.github.com',
                     'commit', '-m', 'Initialize freeCADelka bootstrap'], cwd=source)
            command(['git', 'push', remote, 'main'], cwd=source)
            entry['initialized'] = True
            save(args.state, state)
        api('PATCH', endpoint, {'default_branch': 'main', 'is_template': name == 'app-template',
                               'has_discussions': name == 'hub', 'allow_squash_merge': True,
                               'allow_merge_commit': False, 'allow_rebase_merge': False,
                               'delete_branch_on_merge': True, 'allow_auto_merge': False,
                               'security_and_analysis': {'secret_scanning': {'status': 'enabled'},
                                   'secret_scanning_push_protection': {'status': 'enabled'}}})
        api('PUT', endpoint + '/topics', {'names': ['freecadelka', 'engineering', 'open-source'] + topics})
        api('PUT', endpoint + '/vulnerability-alerts')
        api('PUT', endpoint + '/private-vulnerability-reporting')
        api('PUT', endpoint + '/actions/permissions', {'enabled': True, 'allowed_actions': 'selected'})
        api('PUT', endpoint + '/actions/permissions/selected-actions',
            {'github_owned_allowed': False, 'verified_allowed': False,
             'patterns_allowed': [
                 'actions/checkout@11d5960a326750d5838078e36cf38b85af677262',
                 'actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065',
                 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02']})
        api('PUT', endpoint + '/actions/permissions/workflow',
            {'default_workflow_permissions': 'read', 'can_approve_pull_request_reviews': False})
        api('PUT', endpoint + '/branches/main/protection', protection(args.mode))
        # Repository tag ruleset on GitHub Free public repos; only org admins may publish v* tags.
        tag_rule = {'name': 'official-release-tags', 'target': 'tag', 'enforcement': 'active',
                    'conditions': {'ref_name': {'include': ['refs/tags/v*'], 'exclude': []}},
                    'bypass_actors': [{'actor_id': 1, 'actor_type': 'OrganizationAdmin', 'bypass_mode': 'always'}],
                    'rules': [{'type': 'creation'}, {'type': 'update'}, {'type': 'deletion'}]}
        rules = api('GET', endpoint + '/rulesets')
        found = next((rule for rule in rules if rule['name'] == tag_rule['name']), None)
        api('PUT' if found else 'POST', endpoint + '/rulesets' + (f'/{found["id"]}' if found else ''), tag_rule)
        # Verify the effective server response, rather than treating an HTTP attempt as success.
        actual = api('GET', endpoint + '/branches/main/protection')
        if actual['enforce_admins']['enabled'] != (args.mode == 'production'):
            raise ValueError('protection verification failed')
        if {check['context'] for check in actual['required_status_checks']['checks']} != set(CHECKS):
            raise ValueError('required checks verification failed')
        entry['verified_protection'] = True
        save(args.state, state)
    print(json.dumps({'state': str(args.state), 'mode': args.mode,
                      'result': 'configured; inspect CI and manual settings before acceptance'}, ensure_ascii=False))
    return 0

if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        print(f'Blocked: {type(error).__name__}: {error}', file=sys.stderr)
        sys.exit(1)
