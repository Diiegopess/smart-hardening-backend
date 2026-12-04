from importlib.metadata import entry_points
from pathlib import Path

import pytest
from click.testing import CliRunner


@pytest.mark.smoke
def test_import_linter_reports_no_architecture_violations(monkeypatch):
    monkeypatch.chdir(Path(__file__).resolve().parents[2])
    lint_imports = next(
        entry_point
        for entry_point in entry_points(group="console_scripts")
        if entry_point.name == "lint-imports"
    )

    result = CliRunner().invoke(
        lint_imports.load(),
        ["--config", ".importlinter", "--no-cache"],
    )

    assert result.exit_code == 0, result.output
