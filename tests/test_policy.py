import importlib.util
import json
from pathlib import Path
import pytest
from jsonschema import Draft202012Validator, ValidationError

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('ecosystem', ROOT / 'tools/ecosystem.py')
ecosystem = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ecosystem)

def test_all_passports():
    assert ecosystem.validate(ROOT) >= 0

def test_workflow_policy():
    assert ecosystem.workflows(ROOT) == []

def test_duplicate_yaml_rejected(tmp_path):
    path = tmp_path / 'duplicate.yaml'
    path.write_text('risk_level: 1\nrisk_level: 3\n', encoding='utf-8')
    with pytest.raises(ValueError):
        ecosystem.load_yaml(path)

def test_invalid_category_rejected():
    data = json.loads((ROOT / 'schemas/examples/valid.json').read_text(encoding='utf-8'))
    data['categories'] = ['unknown']
    validator = Draft202012Validator(json.loads((ROOT / 'schemas/app.schema.json').read_text(encoding='utf-8')))
    with pytest.raises(ValidationError):
        validator.validate(data)

def test_unverified_risk3_not_stable():
    data = json.loads((ROOT / 'schemas/examples/valid.json').read_text(encoding='utf-8'))
    data.update(risk_level=3, status='stable')
    with pytest.raises(ValidationError):
        Draft202012Validator(json.loads((ROOT / 'schemas/app.schema.json').read_text(encoding='utf-8'))).validate(data)

def test_unknown_claim_rejected():
    data = json.loads((ROOT / 'schemas/examples/valid.json').read_text(encoding='utf-8'))
    data['security_approved'] = True
    with pytest.raises(ValidationError):
        Draft202012Validator(json.loads((ROOT / 'schemas/app.schema.json').read_text(encoding='utf-8'))).validate(data)

def test_dangerous_code_is_read_not_run(tmp_path):
    (tmp_path / 'src').mkdir()
    (tmp_path / 'src/bad.py').write_text('import subprocess\nsubprocess.run(["never-execute"])\n', encoding='utf-8')
    result = ecosystem.audit(tmp_path)
    assert result['decision'] == 'manual_review_required'
    assert any(f['rule'] == 'EXTERNAL_PROCESS' for f in result['findings'])

def test_schema_allows_other_languages():
    data = json.loads((ROOT / 'schemas/examples/valid.json').read_text(encoding='utf-8'))
    data['language'] = ['c#', 'typescript', 'rust', 'c++']
    Draft202012Validator(json.loads((ROOT / 'schemas/app.schema.json').read_text(encoding='utf-8'))).validate(data)
