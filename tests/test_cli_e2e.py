"""End-to-end tests for the installed AISG console command."""

import json
import shutil
import subprocess
from pathlib import Path

from aisg import __version__


def _aisg_command() -> str:
    command = shutil.which("aisg")
    assert command is not None, "AISG console script must be installed for CLI E2E tests"
    return command


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [_aisg_command(), *args],
        text=True,
        capture_output=True,
        check=False,
    )


def test_installed_cli_reports_version():
    result = _run("--version")
    assert result.returncode == 0
    assert result.stdout.strip() == f"aisg {__version__}"


def test_clean_repository_scan_succeeds(tmp_path: Path):
    (tmp_path / "safe.py").write_text(
        "def get_user(cursor, user_id):\n"
        '    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))\n',
        encoding="utf-8",
    )

    result = _run("scan", str(tmp_path))
    assert result.returncode == 0
    assert "A I  S E C U R I T Y  G A T E" in result.stdout
    assert "NO FINDINGS" in result.stdout


def test_blocking_finding_returns_exit_code_one(tmp_path: Path):
    (tmp_path / "unsafe.py").write_text(
        "def run_user_input(user_input):\n"
        "    return eval(user_input)\n",
        encoding="utf-8",
    )
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "version: 1\n"
        "rules:\n"
        "  AISG-PYTHON-DANGEROUS-EXEC:\n"
        "    action: block\n",
        encoding="utf-8",
    )

    result = _run("scan", str(tmp_path), "--policy", str(policy), "--format", "json")
    assert result.returncode == 1
    report = json.loads(result.stdout)
    assert any(
        item["rule_id"] == "AISG-PYTHON-DANGEROUS-EXEC"
        and item["policy_action"] == "block"
        for item in report["findings"]
    )


def test_incomplete_scan_returns_exit_code_three(tmp_path: Path):
    (tmp_path / "broken.json").write_text('{"incomplete": ', encoding="utf-8")

    result = _run("scan", str(tmp_path), "--format", "json")
    assert result.returncode == 3
    report = json.loads(result.stdout)
    assert report["summary"]["error_count"] == 1
    assert any(item["code"] == "AISG-CONFIG-PARSE-ERROR" for item in report["diagnostics"])
    assert "scan incomplete" in result.stderr


def test_missing_target_returns_operational_error_two(tmp_path: Path):
    missing = tmp_path / "does-not-exist"

    result = _run("scan", str(missing))
    assert result.returncode == 2
    assert "Scan target does not exist" in result.stderr


def test_all_machine_and_shareable_report_formats_are_valid(tmp_path: Path):
    (tmp_path / "unsafe.py").write_text(
        "def run_user_input(user_input):\n"
        "    return eval(user_input)\n",
        encoding="utf-8",
    )

    json_result = _run("scan", str(tmp_path), "--format", "json")
    assert json_result.returncode == 0
    assert json.loads(json_result.stdout)["findings"]

    sarif_result = _run("scan", str(tmp_path), "--format", "sarif")
    assert sarif_result.returncode == 0
    assert json.loads(sarif_result.stdout)["version"] == "2.1.0"

    markdown_result = _run("scan", str(tmp_path), "--format", "markdown")
    assert markdown_result.returncode == 0
    assert "# AISG Security Scan" in markdown_result.stdout
    assert "AISG-PYTHON-DANGEROUS-EXEC" in markdown_result.stdout
