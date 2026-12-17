import pytest
import json
from pathlib import Path

from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider


@pytest.fixture
def provider():
    return FortinetSyntaxProvider()


@pytest.mark.unit
def test_normalization_prefers_canonical_fields_and_uses_versioned_defaults(provider):
    provider._entity_sections = {
        "test/demo": {
            "field_aliases": {"mode": ["old-mode"]},
            "defaults": [{"version_constraint": ">=7.4", "values": {"enabled": "yes"}}],
        }
    }
    assert provider.normalize_payload(
        "api/v2/cmdb/test.demo",
        {"results": {"mode": "new", "old-mode": "old"}},
        "7.4.0",
    ) == {"results": {"mode": "new", "enabled": "yes"}}
    assert provider.normalize_payload(
        "test/demo", {"results": {"mode": None, "old-mode": "old"}}, "7.2.0"
    ) == {"results": {"mode": "old"}}


@pytest.mark.unit
def test_extract_major_minor_branch(provider: FortinetSyntaxProvider):
    # Formatos típicos que devuelve el prober o la API de FortiOS
    assert provider.extract_major_minor_branch("v7.2.4") == "7.2"
    assert provider.extract_major_minor_branch("7.4.0,build2463") == "7.4"
    assert provider.extract_major_minor_branch("FortiOS v7.0.12") == "7.0"
    assert provider.extract_major_minor_branch("v6.4.15") == "6.4"
    # Fallback ante versiones vacías o desconocidas
    assert provider.extract_major_minor_branch(None) == "7.2"
    assert provider.extract_major_minor_branch("unknown_build") == "7.2"




@pytest.mark.unit
@pytest.mark.parametrize(
    "version,endpoint",
    [
        ("v6.4.15", "cmdb/user/setting"),
        ("7.0.14", "cmdb/user/setting"),
        ("7.2.8,build1639", "cmdb/system/automation-stitch"),
        ("v7.4.2", "cmdb/system/automation-stitch"),
    ],
)
def test_api_capabilities_follow_catalog(provider, version, endpoint):
    capabilities = provider.get_api_capabilities(version)
    assert capabilities["fabric/quarantine"] == {
        "endpoint": endpoint,
        "params": {"include_default": "1"},
        "scope_context": "vdom",
    }
    assert capabilities["system/global"]["scope_context"] == "chassis"


@pytest.mark.unit
@pytest.mark.parametrize("version", [None, "", "unknown", "v7.6.1", "v8.0.0"])
def test_api_capabilities_do_not_claim_unsupported_versions(provider, version):
    with pytest.raises(ValueError, match="not present in the API catalog"):
        provider.get_api_capabilities(version)


@pytest.mark.unit
def test_api_capability_results_are_independent(provider):
    first = provider.get_api_capabilities("7.4")
    first["system/global"]["params"]["include_default"] = "changed"
    assert provider.get_api_capabilities("7.4")["system/global"]["params"] == {
        "include_default": "1"
    }


@pytest.mark.unit
def test_provider_needs_only_dialect_catalog(tmp_path: Path):
    catalog = {
        "supported_branches": ["7.4"],
        "entities": {
            "supported": {"branches": {"7.4": {"endpoint": "cmdb/system/interface"}}},
            "other_version": {"branches": {"7.2": {"endpoint": "cmdb/system/global"}}},
        },
    }
    (tmp_path / "syntax_dialects.json").write_text(json.dumps(catalog), encoding="utf-8")
    capabilities = FortinetSyntaxProvider(profiles_dir=tmp_path).get_api_capabilities("7.4")
    assert capabilities == {
        "supported": {
            "endpoint": "cmdb/system/interface",
            "params": {},
            "scope_context": "vdom",
        }
    }


@pytest.mark.unit
def test_missing_catalog_is_not_silently_ignored(tmp_path):
    with pytest.raises(FileNotFoundError):
        FortinetSyntaxProvider(profiles_dir=tmp_path)


@pytest.mark.unit
@pytest.mark.parametrize("device_type", ["fortianalyzer", "fortiauthenticator", "unknown"])
def test_catalog_is_selected_by_device_type(provider, device_type):
    with pytest.raises(ValueError, match="Device type not present"):
        provider.get_api_capabilities("7.4.2", device_type)

