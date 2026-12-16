"""Collect public GitHub aggregates. No application telemetry or private identity data."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess


def get(endpoint):
    result = subprocess.run(['gh', 'api', endpoint], capture_output=True, timeout=30, check=False)
    if result.returncode:
        raise RuntimeError('GitHub metric unavailable; never substitute zero for a failed request')
    return json.loads(result.stdout)


def search_count(query):
    result = subprocess.run(['gh', 'api', '--method', 'GET', 'search/issues', '-f', 'q=' + query],
                            capture_output=True, timeout=30, check=False)
    if result.returncode:
        return None
    return json.loads(result.stdout)['total_count']


def collect(repository):
    metadata = get('repos/' + repository)
    releases = []
    for page in range(1, 21):
        chunk = get(f'repos/{repository}/releases?per_page=100&page={page}')
        releases.extend(chunk)
        if len(chunk) < 100:
            break
    else:
        raise ValueError('release pagination incomplete')
    contributors = get(f'repos/{repository}/contributors?per_page=100')
    return {'repository': repository, 'repository_id': metadata['id'], 'created_at': metadata['created_at'],
            'stars': metadata['stargazers_count'], 'forks': metadata['forks_count'],
            'identifiable_contributors_first_page': len(contributors),
            'independent_contributors': None, 'independence_note': 'GitHub attribution alone does not establish independence',
            'releases': len(releases), 'prereleases': sum(item['prerelease'] for item in releases),
            'asset_downloads': sum(asset['download_count'] for item in releases for asset in item['assets']),
            'release_dates': [item['published_at'] for item in releases],
            'open_issues': search_count('repo:' + repository + ' is:issue is:open'),
            'closed_issues': search_count('repo:' + repository + ' is:issue is:closed'),
            'merged_pull_requests': search_count('repo:' + repository + ' is:pr is:merged'),
            'closed_bug_issues': search_count('repo:' + repository + ' is:issue is:closed label:bug'),
            'engineering_verification': 'not_independently_validated',
            'voluntary_user_feedback': 'no independent feedback study documented'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', default='freeCADelka/scad_lira')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = {'collected_at': datetime.now(timezone.utc).isoformat(), 'source': 'public GitHub API',
              'metrics': collect(args.repository)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result, ensure_ascii=False))
