import json
from pathlib import Path

import pytest

APP_DIR = Path(__file__).resolve().parents[2] / "app"
BENCHMARKS_DIR = APP_DIR / "hardening" / "benchmarks"
DIALECTS_PATH = APP_DIR / "infrastructure" / "integrations" / "fortinet" / "profiles" / "syntax_dialects.json"


def _global_rules():
    for path in sorted(BENCHMARKS_DIR.rglob("*.json")):
        benchmark = json.loads(path.read_text(encoding="utf-8"))
        for rule in benchmark.get("rules", []):
            entity = rule.get("target_entity") or rule.get("target_endpoint")
            if rule.get("scope") == "GLOBAL" and entity:
                rule_id = rule.get("id") or rule.get("rule_id")
                yield pytest.param(entity, id=f"{path.name}:{rule_id}")


@pytest.mark.unit
@pytest.mark.parametrize("target_entity", list(_global_rules()))
def test_global_rules_do_not_target_vdom_entities(target_entity):
    """FortiOS responde 424 al consultar con vdom=global una entidad propia de cada VDOM."""
    entities = json.loads(DIALECTS_PATH.read_text(encoding="utf-8"))["entities"]
    entity = target_entity.lstrip("/")

    assert entity in entities
    assert entities[entity].get("scope_context", "vdom") != "vdom"
