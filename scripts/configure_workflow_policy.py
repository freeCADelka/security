"""Allow only the BASE inspection workflow's necessary events on five official repositories."""
import argparse
import json

import deploy

NAME = 'Trusted BASE-only pull request inspection'
REPOSITORY_IDS = [1495461790, 1498938928, 1498939292, 1498939610, 1498939979]
POLICY = {'name': NAME, 'enforcement': 'active',
          'conditions': {'repository_id': {'repository_ids': REPOSITORY_IDS},
                         'workflow_path': {'include': ['.github/workflows/trusted-policy.yml'], 'exclude': []}},
          'rules': [{'type': 'restrict_action_events',
                     'parameters': {'allowed_events': ['pull_request_target', 'push']}}]}


def api(method, endpoint, body=None):
    args = ['gh', 'api', '--method', method, endpoint,
            '-H', 'X-GitHub-Api-Version: 2026-03-10', '-H', 'Accept: application/vnd.github+json']
    if body is not None:
        args += ['--input', '-']
    raw = deploy.command(args, body=body)
    return json.loads(raw) if raw.strip() else None


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    if not args.apply:
        print(json.dumps(POLICY, indent=2))
    else:
        member = api('GET', 'user/memberships/orgs/freeCADelka')
        if member['role'] != 'admin' or member['state'] != 'active':
            raise ValueError('organization owner required')
        current = api('GET', 'orgs/freeCADelka/actions/policies')
        existing = next((item for item in current['policies'] if item['name'] == NAME), None)
        endpoint = 'orgs/freeCADelka/actions/policies' + (f'/{existing["id"]}' if existing else '')
        result = api('PUT' if existing else 'POST', endpoint, POLICY)
        verified = api('GET', 'orgs/freeCADelka/actions/policies/' + str(result['id']))
        if verified['conditions'] != POLICY['conditions'] or verified['rules'] != POLICY['rules']:
            raise ValueError('effective workflow event policy mismatch')
        print(json.dumps({'id': result['id'], 'name': NAME, 'conditions': verified['conditions'],
                          'rules': verified['rules'], 'enforcement': verified['enforcement']}))
