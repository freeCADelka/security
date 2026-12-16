"""Trusted BASE-only policy. Candidate blobs are data, never imported or executed."""
from __future__ import annotations
import base64
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import tempfile
from http.client import HTTPSConnection

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ecosystem
from secret_scan import scan

OFFICIAL = {'.github', 'hub', 'app-template', 'security', 'scad_lira'}
STATUS_CONTEXT = 'freecadelka/trusted-policy'
SENSITIVE = ('.github/', 'AGENTS.md', 'app.yaml', 'pyproject.toml', 'requirements', 'src/',
             'tests/', 'tools/', 'scripts/', 'standards/', 'registry/', 'schemas/', 'docs/methodology')

def api(path, method='GET', body=None):
    if not path.startswith('repos/freeCADelka/'):
        raise ValueError('API path outside official organization')
    connection = HTTPSConnection('api.github.com', timeout=30)
    try:
        connection.request(method, '/' + path, body=json.dumps(body) if body is not None else None,
                           headers={'Authorization': 'Bearer ' + os.environ['GH_TOKEN'],
                                    'Accept': 'application/vnd.github+json',
                                    'Content-Type': 'application/json',
                                    'User-Agent': 'freeCADelka-trusted-policy',
                                    'X-GitHub-Api-Version': '2022-11-28'})
        response = connection.getresponse()
        if response.status not in {200, 201}:
            raise ValueError('GitHub API did not return 200')
        raw = response.read(25_000_001)
    finally:
        connection.close()
    if len(raw) > 25_000_000:
        raise ValueError('API response too large')
    return json.loads(raw)

def pages(path):
    result = []
    for page in range(1, 32):
        chunk = api(path + ('&' if '?' in path else '?') + f'per_page=100&page={page}')
        if not isinstance(chunk, list):
            raise ValueError('unexpected API pagination')
        result.extend(chunk)
        if len(chunk) < 100:
            return result
    raise ValueError('pagination limit reached')

def independent_approvals(reviews, head, author, last_pusher, pools):
    latest = {}
    for review in sorted(reviews, key=lambda item: item['id']):
        login = review['user']['login']
        # A later COMMENTED review does not revoke a real approval or change request.
        if review['state'] in {'APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'}:
            latest[login] = review
    approved = {login for login, review in latest.items()
                if review['state'] == 'APPROVED' and review['commit_id'] == head
                and login not in {author, last_pusher} and review['user'].get('type') == 'User'}
    technical = approved.intersection(pools['technical'])
    engineering = approved.intersection(pools['engineering'])
    return any(t != e for t in technical for e in engineering)

def read_blob(repo, entry):
    if entry.get('mode') not in {'100644', '100755'} or entry.get('size', 0) > 3_000_000:
        raise ValueError('symlink, submodule or oversized input refused')
    blob = api(f'repos/{repo}/git/blobs/{entry["sha"]}')
    raw = base64.b64decode(blob['content'], validate=False)
    if len(raw) > 3_000_000:
        raise ValueError('blob too large')
    if Path(entry['path']).suffix.lower() in {'.exe', '.dll', '.zip', '.whl', '.gz', '.so', '.bin', '.msi'} or b'\x00' in raw:
        raise ValueError('binary input requires separate audit')
    raw.decode('utf-8')
    return raw

def run():
    repo = os.environ['GITHUB_REPOSITORY']
    if repo not in {'freeCADelka/' + name for name in OFFICIAL}:
        raise ValueError('not an official repository')
    root = Path.cwd()
    if os.environ['GITHUB_EVENT_NAME'] == 'push':
        ecosystem.validate(root)
        errors = ecosystem.workflows(root)
        findings = scan(root)
        print(json.dumps({'workflow_errors': errors, 'secret_findings': findings}, ensure_ascii=False))
        return int(bool(errors or findings))
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text(encoding='utf-8'))
    number = int(event['number'])
    pr = api(f'repos/{repo}/pulls/{number}')
    head = pr['head']['sha']
    if not re.fullmatch('[a-f0-9]{40}', head):
        raise ValueError('invalid head SHA')
    changes = pages(f'repos/{repo}/pulls/{number}/files')
    if pr['changed_files'] != len(changes):
        raise ValueError('incomplete PR file list')
    tree = api(f'repos/{repo}/git/trees/{head}?recursive=1')
    if tree.get('truncated') or len(tree['tree']) > 2000:
        raise ValueError('tree too large for prototype; manual audit needed')
    base_tree = api(f'repos/{repo}/git/trees/{pr["base"]["sha"]}?recursive=1')
    if base_tree.get('truncated'):
        raise ValueError('incomplete BASE tree')
    base_blobs = {entry['path']: entry['sha'] for entry in base_tree['tree'] if entry['type'] == 'blob'}
    findings = []
    with tempfile.TemporaryDirectory() as directory:
        candidate = Path(directory)
        total = 0
        for entry in tree['tree']:
            if entry['type'] == 'tree':
                continue
            path = PurePosixPath(entry['path'])
            if path.is_absolute() or '..' in path.parts or '\\' in str(path):
                raise ValueError('unsafe path')
            if entry.get('mode') not in {'100644', '100755'}:
                raise ValueError('symlinks and submodules refused')
            # Bootstrap repositories are text-only. New binaries require a separate audited design.
            binary_extensions = {'.png', '.jpg', '.jpeg', '.gif', '.ico', '.zip', '.exe', '.dll', '.whl', '.gz', '.so', '.bin', '.msi'}
            if path.suffix.lower() in binary_extensions:
                if base_blobs.get(entry['path']) == entry['sha']:
                    continue  # Unchanged legacy assets are never executed or treated as reviewed additions.
                raise ValueError('new or modified binary requires separate audit')
            raw = read_blob(repo, entry)
            total += len(raw)
            if total > 20_000_000:
                raise ValueError('candidate exceeds byte limit')
            target = candidate.joinpath(*path.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        # Use the BASE schema, never an attacker-supplied relaxed schema.
        trusted_schema = (root / 'schemas/app.schema.json').read_bytes()
        (candidate / 'schemas').mkdir(exist_ok=True)
        (candidate / 'schemas/app.schema.json').write_bytes(trusted_schema)
        ecosystem.validate(candidate)
        findings += [{'rule': 'WORKFLOW_POLICY', 'detail': item} for item in ecosystem.workflows(candidate)]
        findings += [{'rule': 'SECRET', **item} for item in scan(candidate)]
        changed_paths = {item['filename'] for item in changes}
        findings += [finding for finding in ecosystem.audit(candidate)['findings']
                     if finding.get('path') in changed_paths]
        if repo == 'freeCADelka/hub':
            admission_path = candidate / 'registry/admissions.json'
            admissions = json.loads(admission_path.read_text(encoding='utf-8'))
            # Initial prototype fails closed: no official admission until an independently
            # reviewed admission verifier and real reviewer pools have been installed.
            if admissions != {'schema_version': 1, 'admissions': []}:
                findings.append({'rule': 'ADMISSION_VERIFIER_NOT_DEPLOYED'})
    sensitive = any(item['filename'].startswith(SENSITIVE) or item.get('previous_filename', '').startswith(SENSITIVE)
                    for item in changes)
    if sensitive:
        pools_blob = api('repos/freeCADelka/hub/contents/registry/reviewers.json?ref=main')
        pools = json.loads(base64.b64decode(pools_blob['content']))
        commits = pages(f'repos/{repo}/pulls/{number}/commits')
        committers = {entry.get(role, {}).get('login') for entry in commits
                      for role in ('author', 'committer') if entry.get(role)}
        author = pr['user']['login']
        reviews = pages(f'repos/{repo}/pulls/{number}/reviews')
        # Exclude every identified commit contributor, stronger than last-push-only review.
        filtered = [r for r in reviews if r['user']['login'] not in committers]
        if not independent_approvals(filtered, head, author, author, pools):
            findings.append({'rule': 'INDEPENDENT_TECHNICAL_AND_ENGINEERING_REVIEWS_REQUIRED'})
    # Refetch immediately before reporting to avoid approving a newer head with old results.
    if api(f'repos/{repo}/pulls/{number}')['head']['sha'] != head:
        raise ValueError('PR changed during audit; rerun required')
    print(json.dumps({'engine': 'deterministic-prototype', 'llm_used': False,
                      'head_sha': head, 'findings': findings,
                      'engineering_verdict': 'not_assessed'}, ensure_ascii=False, indent=2))
    return int(bool(findings))

def report_status(repo, head, state):
    return api(f'repos/{repo}/statuses/{head}', method='POST',
               body={'state': state, 'context': STATUS_CONTEXT,
                     'description': 'BASE policy; exact HEAD; no candidate execution'})

def entrypoint():
    repo = os.environ.get('GITHUB_REPOSITORY', '')
    head = None
    result = 1
    try:
        if os.environ.get('GITHUB_EVENT_NAME') == 'pull_request_target':
            event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text(encoding='utf-8'))
            head = event['pull_request']['head']['sha']
            if repo not in {'freeCADelka/' + name for name in OFFICIAL} or not re.fullmatch('[a-f0-9]{40}', head):
                raise ValueError('invalid status target')
            report_status(repo, head, 'pending')
        result = run()
    except Exception as error:
        print(json.dumps({'decision': 'blocked', 'error_type': type(error).__name__}))
    finally:
        if head:
            # A dedicated status on the actual PR HEAD is required: the workflow check of
            # pull_request_target itself is attached to BASE and cannot satisfy this gate.
            try:
                report_status(repo, head, 'success' if result == 0 else 'failure')
            except Exception:
                result = 1
                print('{"decision": "blocked", "error_type": "StatusPublicationFailed"}')
    return result

if __name__ == '__main__':
    sys.exit(entrypoint())
