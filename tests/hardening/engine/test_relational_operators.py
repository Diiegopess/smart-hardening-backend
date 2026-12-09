import pytest

from app.hardening.engine.evaluator import HardeningEvaluator
from app.hardening.engine.entity_records import FieldResolver
from app.hardening.schemas import HardeningRuleImportItem


def _evaluate(rule, payload):
    imported = HardeningRuleImportItem.model_validate(rule)
    findings = HardeningEvaluator(field_resolver=FieldResolver(sections_profile={})).evaluate_rules(
        [imported.model_dump()], {key: {"results": value} for key, value in payload.items()},
        firmware_version="7.4.0", scope_name="scope",
    ).findings
    return {
        item["subject"]: item for item in findings[0]["details"]["evidence"]
    }


def test_unique_by_uses_configured_entities_fields_and_port_normalization():
    rule = {
        "id": "UNIQUE", "title": "Unique", "entity": "inventory/assets",
        "checks": [{
            "field": "id", "operator": "unique_by",
            "value": {
                "source": {"__entity__": "inventory/assets", "key": "id"},
                "signature": {"kind": "fields", "fields": [
                    {"field": "transport"},
                    {"field": "ranges", "normalize": "port_ranges"},
                ]},
            },
        }],
    }
    results = _evaluate(rule, {"inventory/assets": [
        {"id": "a", "transport": "tcp", "ranges": "100-101"},
        {"id": "b", "transport": "TCP", "ranges": "101 100"},
        {"id": "c", "transport": "udp", "ranges": "100-101"},
    ]})
    assert {key for key, value in results.items() if not value["matched"]} == {"a", "b"}


def test_unique_by_can_compare_a_different_collection():
    rule = {
        "id": "CROSS", "title": "Cross collection", "entity": "inventory/candidates",
        "checks": [{
            "field": "candidate_id", "operator": "unique_by",
            "value": {
                "source": {"__entity__": "inventory/existing", "key": "asset_id"},
                "signature": {"kind": "fields", "fields": [{"field": "serial"}]},
            },
        }],
    }
    results = _evaluate(rule, {
        "inventory/candidates": [
            {"id": "1", "candidate_id": "candidate", "serial": "S-123"},
            {"id": "2", "candidate_id": "new", "serial": "S-456"},
        ],
        "inventory/existing": [{"asset_id": "stored", "serial": "s-123"}],
    })
    assert not results["1"]["matched"]
    assert "stored" in results["1"]["observations"][0]["observed"]
    assert results["2"]["matched"]


def test_referenced_by_uses_configured_reference_and_nested_group_fields():
    rule = {
        "id": "REF", "title": "References", "entity": "inventory/assets",
        "checks": [{
            "field": "asset_code", "operator": "referenced_by",
            "value": {
                "sources": [{"__entity__": "inventory/jobs", "fields": ["resources", "fallback"]}],
                "groups": [{"__entity__": "inventory/sets", "key": "label", "members": ["entries"]}],
                "item_key": "ref",
            },
        }],
    }
    data = {
        "inventory/assets": [{"id": "1", "asset_code": "a"}, {"id": "2", "asset_code": "b"}],
        "inventory/jobs": [{"resources": [{"ref": "outer"}]}],
        "inventory/sets": [
            {"label": "outer", "entries": [{"ref": "inner"}]},
            {"label": "inner", "entries": [{"ref": "a"}]},
        ],
    }
    results = _evaluate(rule, data)
    assert results["1"]["matched"]
    assert not results["2"]["matched"]
    data["inventory/sets"][1]["entries"] = [{"ref": "outer"}]
    results = _evaluate(rule, data)
    assert all(not result["matched"] for result in results.values())
    assert "ciclo" in results["1"]["observations"][0]["observed"]


def test_relational_comparisons_can_be_case_sensitive():
    unique = {
        "id": "UNIQUE", "title": "Unique", "entity": "inventory/assets",
        "checks": [{
            "field": "id", "operator": "unique_by",
            "value": {
                "source": {"__entity__": "inventory/assets", "key": "id"},
                "signature": {"kind": "fields", "fields": [{"field": "serial", "normalize": "exact"}]},
                "case_sensitive": True,
            },
        }],
    }
    data = {"inventory/assets": [{"id": "A", "serial": "Device"}, {"id": "a", "serial": "device"}]}
    assert all(result["matched"] for result in _evaluate(unique, data).values())
    referenced = {
        "id": "REF", "title": "References", "entity": "inventory/assets",
        "checks": [{
            "field": "id", "operator": "referenced_by",
            "value": {
                "sources": [{"__entity__": "inventory/jobs", "fields": ["assets"]}],
                "case_sensitive": True,
            },
        }],
    }
    data["inventory/jobs"] = [{"assets": ["A"]}]
    results = _evaluate(referenced, data)
    assert results["A"]["matched"]
    assert not results["a"]["matched"]


def test_nested_groups_are_resolved_without_recursion_depth_limit():
    rule = {
        "id": "REF", "title": "References", "entity": "inventory/assets",
        "checks": [{
            "field": "id", "operator": "referenced_by",
            "value": {
                "sources": [{"__entity__": "inventory/jobs", "fields": ["assets"]}],
                "groups": [{"__entity__": "inventory/groups", "key": "id", "members": ["entries"]}],
            },
        }],
    }
    groups = [{"id": f"group-{i}", "entries": [f"group-{i + 1}"]} for i in range(1200)]
    groups[-1]["entries"] = ["asset"]
    results = _evaluate(rule, {
        "inventory/assets": [{"id": "asset"}],
        "inventory/jobs": [{"assets": ["group-0"]}],
        "inventory/groups": groups,
    })
    assert results["asset"]["matched"]


def test_references_resolve_uses_configured_target_and_nested_check():
    rule = {
        "id": "RESOLVE", "title": "Resolve", "entity": "inventory/jobs",
        "checks": [{
            "field": "resources", "operator": "references_resolve",
            "value": {
                "target": {"__entity__": "inventory/assets", "key": "code"},
                "groups": [{"__entity__": "inventory/sets", "key": "label", "members": ["entries"]}],
                "item_key": "ref",
                "allowed_literals": ["automatic"],
                "forbidden": ["unrestricted"],
                "check": {"field": "tier", "operator": "equals", "value": "approved"},
            },
        }],
    }
    results = _evaluate(rule, {
        "inventory/jobs": [
            {"id": "1", "resources": [{"ref": "set"}]},
            {"id": "2", "resources": [{"ref": "missing"}]},
            {"id": "3", "resources": [{"ref": "automatic"}]},
            {"id": "4", "resources": [{"ref": "unrestricted"}]},
        ],
        "inventory/assets": [{"code": "a", "tier": "approved"}, {"code": "b", "tier": "blocked"}],
        "inventory/sets": [{"label": "set", "entries": [{"ref": "a"}, {"ref": "b"}]}],
    })
    assert {key for key, value in results.items() if value["matched"]} == {"3"}
    assert "tier" in results["1"]["observations"][0]["observed"]
    assert "no resolubles" in results["2"]["observations"][0]["observed"]
    assert "prohibidos" in results["4"]["observations"][0]["observed"]


def test_references_subset_expands_configured_child_records_and_filters():
    rule = {
        "id": "SUBSET", "title": "Subset", "entity": "inventory/jobs",
        "checks": [{
            "field": "destinations", "operator": "references_subset",
            "value": {
                "target": {"__entity__": "inventory/approved", "key": "code"},
                "groups": [{
                    "__entity__": "inventory/groups", "children": "entries",
                    "key": "category", "members": ["target"],
                    "where": {"enabled": "yes"}, "defaults": {"enabled": "yes"},
                }],
            },
        }],
    }
    data = {
        "inventory/jobs": [{"id": "1", "destinations": ["group"]}],
        "inventory/approved": [{"code": "a"}],
        "inventory/groups": [{"entries": [
            {"category": "group", "target": "a"},
            {"category": "group", "target": "b", "enabled": "no"},
        ]}],
    }
    assert _evaluate(rule, data)["1"]["matched"]
    data["inventory/groups"][0]["entries"][1]["enabled"] = "yes"
    assert not _evaluate(rule, data)["1"]["matched"]


def test_unique_by_marks_incomplete_comparison_for_malformed_peer():
    rule = {
        "id": "IP", "title": "IP", "entity": "inventory/networks",
        "checks": [{
            "field": "id", "operator": "unique_by",
            "value": {
                "source": {"__entity__": "inventory/networks", "key": "id"},
                "signature": {
                    "kind": "ip_interval", "type_field": "kind",
                    "network_types": ["subnet"], "range_types": ["range"],
                    "network_field": "network", "start_field": "start", "end_field": "end",
                },
            },
        }],
    }
    results = _evaluate(rule, {"inventory/networks": [
        {"id": "valid", "kind": "subnet", "network": "192.0.2.0/24"},
        {"id": "invalid", "kind": "subnet", "network": "bad"},
        {"id": "other", "kind": "fqdn"},
    ]})
    assert not results["valid"]["matched"]
    assert "Comparación incompleta" in results["valid"]["observations"][0]["observed"]
    assert not results["invalid"]["matched"]


def test_switch_selects_only_matching_case_and_fails_for_unknown():
    rule = {
        "id": "SWITCH", "title": "Switch", "entity": "inventory/items",
        "checks": [{
            "field": "kind", "operator": "switch",
            "value": [
                {"when": {"field": "kind", "operator": "equals", "value": "A"},
                 "then": {"field": "score", "operator": "gte", "value": 10}},
                {"when": {"field": "kind", "operator": "equals", "value": "B"},
                 "then": {"field": "score", "operator": "gte", "value": 5}},
            ],
        }],
    }
    results = _evaluate(rule, {"inventory/items": [
        {"id": "1", "kind": "A", "score": 8},
        {"id": "2", "kind": "B", "score": 8},
        {"id": "3", "kind": "unknown", "score": 20},
    ]})
    assert not results["1"]["matched"]
    assert results["2"]["matched"]
    assert not results["3"]["matched"]


def test_malformed_reference_does_not_report_objects_as_unused():
    rule = {
        "id": "REF", "title": "References", "entity": "inventory/assets",
        "checks": [{
            "field": "id", "operator": "referenced_by",
            "value": {
                "sources": [{"__entity__": "inventory/jobs", "fields": ["assets"]}],
                "item_key": "id",
            },
        }],
    }
    with pytest.raises(ValueError, match="Referencia sin campo 'id'"):
        _evaluate(rule, {
            "inventory/assets": [{"id": "a"}],
            "inventory/jobs": [{"assets": [{"unexpected": "a"}]}],
        })


def test_unknown_reference_is_reported_instead_of_claiming_object_is_unused():
    rule = {
        "id": "REF", "title": "References", "entity": "inventory/assets",
        "checks": [{
            "field": "id", "operator": "referenced_by",
            "value": {
                "sources": [{"__entity__": "inventory/jobs", "fields": ["assets"]}],
                "allowed_literals": ["automatic"],
            },
        }],
    }
    results = _evaluate(rule, {
        "inventory/assets": [{"id": "a"}, {"id": "b"}],
        "inventory/jobs": [{"assets": ["a", "missing", "automatic"]}],
    })
    assert results["a"]["matched"]
    assert not results["b"]["matched"]
    assert "no resolubles: missing" in results["b"]["observations"][0]["observed"]


@pytest.mark.parametrize("value", [
    {"target": {"__entity__": "assets"}},
    {"target": {"__entity__": "assets", "key": "id"}, "unexpected": True},
    {"target": {"__entity__": "assets", "key": "id"},
     "allowed_literals": ["ANY"], "forbidden": ["any"]},
])
def test_relational_import_rejects_invalid_configuration(value):
    rule = {
        "id": "BAD", "title": "Bad", "entity": "jobs",
        "checks": [{"field": "items", "operator": "references_resolve", "value": value}],
    }
    with pytest.raises(ValueError):
        HardeningRuleImportItem.model_validate(rule)
