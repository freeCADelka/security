"""Apply repeatable freeCADelka protection to an existing official repository."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import json

import deploy

NAMES = ['.github', 'hub', 'app-template', 'security', 'scad_lira']
PINS = ['actions/checkout@11d5960a326750d5838078e36cf38b85af677262',
        'actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065',
        'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02',
        'github/codeql-action/init@107d1bed955603d0450c957e04541fd3660ec063',
        'github/codeql-action/analyze@107d1bed955603d0450c957e04541fd3660ec063']


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True, choices=NAMES)
    parser.add_argument('--mode', choices=['bootstrap', 'production'], default='bootstrap')
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--ack-bootstrap-owner-bypass', action='store_true')
    parser.add_argument('--expires')
    args = parser.parse_args(argv)
    endpoint = 'repos/freeCADelka/' + args.repo
    checks = ['windows-build', 'security', 'codeql', 'freecadelka/trusted-policy'] if args.repo == 'scad_lira' else deploy.CHECKS
    policy = deploy.protection(args.mode)
    policy['required_status_checks']['checks'] = [{'context': check, 'app_id': 15368} for check in checks]
    if not args.apply:
        print(json.dumps({'repository': endpoint, 'mode': args.mode, 'protection': policy}, indent=2))
        return 0
    if args.mode == 'bootstrap':
        if not args.ack_bootstrap_owner_bypass or not args.expires:
            raise ValueError('explicit bootstrap exception and expiry required')
        delta = datetime.fromisoformat(args.expires).replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)
        if not 0 < delta.total_seconds() <= 14 * 86400:
            raise ValueError('bootstrap expiry must be within 14 days')
    user = deploy.api('GET', 'user')
    member = deploy.api('GET', 'user/memberships/orgs/freeCADelka')
    org = deploy.api('GET', 'orgs/freeCADelka')
    repo = deploy.api('GET', endpoint)
    if user['login'] != 'jatvardur28' or member['role'] != 'admin' or member['state'] != 'active':
        raise ValueError('expected organization owner required')
    if not org.get('two_factor_requirement_enabled') or not repo['permissions']['admin'] or repo['private']:
        raise ValueError('2FA, repository admin and expected public visibility required')
    if args.repo == 'scad_lira' and repo['id'] != 1495461790:
        raise ValueError('legacy repository ID changed')
    if args.mode == 'production':
        response = deploy.api('GET', 'repos/freeCADelka/hub/contents/registry/reviewers.json?ref=main')
        pools = json.loads(base64.b64decode(response['content']))
        if not any(t != e and t != user['login'] and e != user['login'] for t in pools['technical'] for e in pools['engineering']):
            raise ValueError('two independent real reviewers besides the owner required')
        owners_response = deploy.api('GET', endpoint + '/contents/.github/CODEOWNERS?ref=main')
        owners = base64.b64decode(owners_response['content']).decode('utf-8')
        for login in set(pools['technical'] + pools['engineering']):
            if '@' + login not in owners:
                raise ValueError('update CODEOWNERS with real reviewer identities before Production')
            permission = deploy.api('GET', endpoint + '/collaborators/' + login + '/permission')['permission']
            if permission not in {'write', 'maintain', 'admin'}:
                raise ValueError('reviewer lacks write permission')
    deploy.api('PATCH', endpoint, {'default_branch': 'main', 'allow_squash_merge': True, 'allow_merge_commit': False,
                                 'allow_rebase_merge': False, 'allow_auto_merge': False, 'delete_branch_on_merge': True,
                                 'security_and_analysis': {'secret_scanning': {'status': 'enabled'},
                                                          'secret_scanning_push_protection': {'status': 'enabled'}}})
    deploy.api('PUT', endpoint + '/branches/main/protection', policy)
    deploy.api('PUT', endpoint + '/actions/permissions', {'enabled': True, 'allowed_actions': 'selected'})
    deploy.api('PUT', endpoint + '/actions/permissions/selected-actions',
               {'github_owned_allowed': False, 'verified_allowed': False, 'patterns_allowed': PINS if args.repo == 'scad_lira' else PINS[:3]})
    deploy.api('PUT', endpoint + '/actions/permissions/workflow',
               {'default_workflow_permissions': 'read', 'can_approve_pull_request_reviews': False})
    deploy.api('PUT', endpoint + '/actions/permissions/fork-pr-contributor-approval',
               {'approval_policy': 'all_external_contributors'})
    deploy.api('PUT', endpoint + '/vulnerability-alerts')
    deploy.api('PUT', endpoint + '/private-vulnerability-reporting')
    rule = {'name': 'official-release-tags', 'target': 'tag', 'enforcement': 'active',
            'conditions': {'ref_name': {'include': ['refs/tags/v*', 'refs/tags/converter-v*', 'refs/tags/smart-mesher-v*'], 'exclude': []}},
            'bypass_actors': [{'actor_id': 1, 'actor_type': 'OrganizationAdmin', 'bypass_mode': 'always'}],
            'rules': [{'type': 'creation'}, {'type': 'update'}, {'type': 'deletion'}]}
    existing = next((item for item in deploy.api('GET', endpoint + '/rulesets') if item['name'] == rule['name']), None)
    deploy.api('PUT' if existing else 'POST', endpoint + '/rulesets' + (f'/{existing["id"]}' if existing else ''), rule)
    actual = deploy.api('GET', endpoint + '/branches/main/protection')
    if {item['context'] for item in actual['required_status_checks']['checks']} != set(checks):
        raise ValueError('effective required checks mismatch')
    if actual['enforce_admins']['enabled'] != (args.mode == 'production'):
        raise ValueError('effective owner bypass mismatch')
    print(json.dumps({'repository': repo['full_name'], 'id': repo['id'], 'mode': args.mode,
                      'bootstrap_expires': args.expires, 'verified_checks': checks}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
