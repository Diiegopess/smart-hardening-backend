import json
from pathlib import Path

import pytest
from app.hardening.engine.evaluator import HardeningEvaluator
from app.hardening.models import FindingStatus
from app.hardening.parsers.fortios_conf_parser import FortiOSConfParser


@pytest.mark.unit
@pytest.mark.parametrize(
    "endpoint, expected_cli",
    [
        ("api/v2/cmdb/system/global", "config system global"),
        ("/api/v2/cmdb/firewall/policy", "config firewall policy"),
        ("api/v2/cmdb/system.interface", "config system interface"),
    ],
)
def test_endpoint_to_cli_conversion(endpoint, expected_cli):
    """Verifica que las rutas de la API de CMDB se conviertan correctamente a comandos CLI de FortiOS."""
    parser = FortiOSConfParser()
    result = parser.endpoint_to_cli(endpoint)
    assert result == expected_cli


@pytest.mark.unit
def test_extract_metadata_from_header():
    """Verifica que el parser extraiga correctamente la versión, modelo y estado de VDOM desde la cabecera."""
    raw_config = """
    #config-version=FG60E-7.0.5-build0294-220913:vdom=1
    #global_vdom=0:vd_name=root
    config system global
        set hostname "Firewall-Test"
    end
    """
    parser = FortiOSConfParser()
    lines = [line.strip() for line in raw_config.splitlines() if line.strip()]
    metadata = parser._extract_metadata(lines)

    assert metadata.model == "FG60E"
    assert metadata.version == "7.0.5"
    assert metadata.build == "0294"
    assert metadata.vdom_enabled is True





@pytest.mark.unit
def test_backup_cli_profile_covers_all_benchmark_entities():
    benchmark_dir = Path(__file__).resolve().parents[3] / "app" / "hardening" / "benchmarks"
    configured_entities = set(FortiOSConfParser()._cli_sections)

    benchmark_entities = {
        rule["target_entity"]
        for benchmark_path in benchmark_dir.rglob("*.json")
        for rule in json.loads(benchmark_path.read_text(encoding="utf-8")).get("rules", [])
    }

    assert benchmark_entities <= configured_entities



