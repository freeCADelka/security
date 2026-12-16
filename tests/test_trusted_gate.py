import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
spec = importlib.util.spec_from_file_location('trusted_gate', ROOT / 'tools/trusted_gate.py')
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

def review(login, commit='a' * 40, state='APPROVED', identifier=1):
    return {'id': identifier, 'user': {'login': login, 'type': 'User'}, 'state': state, 'commit_id': commit}

def test_distinct_qualified_reviewers():
    pools = {'technical': ['tech'], 'engineering': ['engineer']}
    assert gate.independent_approvals([review('tech'), review('engineer')], 'a' * 40, 'author', 'pusher', pools)

def test_author_cannot_approve():
    pools = {'technical': ['author'], 'engineering': ['engineer']}
    assert not gate.independent_approvals([review('author'), review('engineer')], 'a' * 40, 'author', 'pusher', pools)

def test_one_person_cannot_fill_both_roles():
    pools = {'technical': ['both'], 'engineering': ['both']}
    assert not gate.independent_approvals([review('both')], 'a' * 40, 'author', 'pusher', pools)

def test_stale_review_and_change_request_block():
    pools = {'technical': ['tech'], 'engineering': ['engineer']}
    assert not gate.independent_approvals([review('tech', commit='b' * 40), review('engineer')], 'a' * 40, 'a', 'p', pools)
    reviews = [review('tech'), review('engineer'), review('tech', state='CHANGES_REQUESTED', identifier=2)]
    assert not gate.independent_approvals(reviews, 'a' * 40, 'a', 'p', pools)

def test_empty_pools_block():
    assert not gate.independent_approvals([], 'a' * 40, 'author', 'pusher', {'technical': [], 'engineering': []})

def test_status_is_written_on_exact_head(monkeypatch):
    calls = []
    monkeypatch.setattr(gate, 'api', lambda path, **kwargs: calls.append((path, kwargs)))
    gate.report_status('freeCADelka/hub', 'a' * 40, 'failure')
    assert calls[0][0].endswith('/statuses/' + 'a' * 40)
    assert calls[0][1]['body']['context'] == 'freecadelka/trusted-policy'
    assert calls[0][1]['body']['state'] == 'failure'

def test_binary_and_symlink_refused(monkeypatch):
    import pytest
    monkeypatch.setattr(gate, 'api', lambda path: {'content': 'TVo='})
    with pytest.raises(ValueError):
        gate.read_blob('freeCADelka/hub', {'path': 'payload.exe', 'sha': 'a' * 40, 'mode': '100644', 'size': 2})
    with pytest.raises(ValueError):
        gate.read_blob('freeCADelka/hub', {'path': 'link', 'sha': 'a' * 40, 'mode': '120000', 'size': 2})
