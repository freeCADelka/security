import importlib.util
from pathlib import Path
import pytest

spec = importlib.util.spec_from_file_location('deploy', Path(__file__).resolve().parents[1] / 'scripts/deploy.py')
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)

def test_default_is_offline_plan(monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        raise AssertionError('plan must not call network or subprocess')
    monkeypatch.setattr(deploy, 'api', forbidden)
    monkeypatch.setattr(deploy, 'command', forbidden)
    assert deploy.main([]) == 0
    assert 'freeCADelka' in capsys.readouterr().out

def test_apply_without_manifest_refused():
    with pytest.raises(ValueError):
        deploy.main(['--apply'])

def test_production_no_owner_bypass():
    policy = deploy.protection('production')
    assert policy['enforce_admins'] is True
    assert policy['required_pull_request_reviews']['require_code_owner_reviews'] is True
    assert policy['required_pull_request_reviews']['require_last_push_approval'] is True
    assert not policy['allow_force_pushes']
    assert not policy['allow_deletions']

def test_bootstrap_exception_is_explicit():
    assert deploy.protection('bootstrap')['enforce_admins'] is False
    assert deploy.protection('bootstrap')['required_pull_request_reviews']['required_approving_review_count'] == 0
