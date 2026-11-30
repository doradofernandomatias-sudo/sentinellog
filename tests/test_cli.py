import json
import os
import re
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sentinellog.cli import app

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()


def test_seeded_ips_via_console_script():
    result = subprocess.run(
        ["sentinel", "logs", "--file", "samples/auth.log"],
        cwd=ROOT, capture_output=True, text=True, check=False, env={**os.environ, "COLUMNS": "200"},
    )
    assert result.returncode == 2, result.stderr
    brute_rows = [line for line in result.stdout.splitlines() if "SSH brute force" in line]
    assert {re.search(r"(\d+\.\d+\.\d+\.\d+): 5 failures in 300s", row)[1] for row in brute_rows} == {
        "192.0.2.55", "198.51.100.42",
    }
    assert "SSH login after failures" in result.stdout
    assert "Sudo command observed" in result.stdout
    assert "Local user created" in result.stdout


@pytest.mark.parametrize(("flags", "marker"), [
    ("--json", '"findings"'), ("--md", "| Severity |"), ("--html", "<!doctype html>"),
])
def test_report_formats(flags, marker, tmp_path):
    output = tmp_path / "report"
    result = runner.invoke(app, [
        "report", flags, "--file", str(ROOT / "samples/auth.log"), "--output", str(output),
    ])
    assert result.exit_code == 2
    data = output.read_text()
    assert marker in data
    if flags == "--html":
        assert 'src="https://cdn.jsdelivr.net/npm/chart.js@4.4.9/dist/chart.umd.min.js"' in data
        assert re.search(r'integrity="sha384-[A-Za-z0-9+/]{64}"', data)
        assert 'crossorigin="anonymous"' in data
    if flags == "--json":
        parsed = json.loads(data)
        assert len(parsed["events"]) == 17
        assert len(parsed["findings"]) == 5
        assert parsed["ignored_lines"] == 0


def test_html_escapes_untrusted_log_fields(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("2026-01-01T00:00:00Z box sudo: <script>alert(1)</script> : COMMAND=/usr/bin/id\n")
    result = runner.invoke(app, ["report", "--html", "--file", str(log)])
    assert result.exit_code == 0
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in result.stdout
    assert "<script>alert(1)</script>" not in result.stdout


@pytest.mark.parametrize(("source_file", "alias"), [
    ("auth.log", "same"), ("auth.log", "symlink"), ("rules.yaml", "hardlink"),
])
def test_report_cannot_overwrite_its_inputs(source_file, alias, tmp_path):
    log = tmp_path / "auth.log"
    rules = tmp_path / "rules.yaml"
    log.write_bytes((ROOT / "samples/auth.log").read_bytes())
    rules.write_text("sudo: {enabled: false}\n")
    original = [source.read_bytes() for source in (log, rules)]
    source = tmp_path / source_file
    output = source if alias == "same" else tmp_path / "alias"
    if alias == "symlink":
        output.symlink_to(source)
    elif alias == "hardlink":
        output.hardlink_to(source)

    result = runner.invoke(app, [
        "report", "--html", "--file", str(log), "--rules", str(rules), "--output", str(output),
    ])
    assert result.exit_code == 2
    assert "--output must not overwrite the input log or rules file" in result.stderr
    assert [source.read_bytes() for source in (log, rules)] == original


def test_high_finding_and_processing_error_use_different_exit_codes(tmp_path):
    log = tmp_path / "auth.log"
    sample = (ROOT / "samples/auth.log").read_text().splitlines(keepends=True)
    log.write_text("".join(sample[:5]))
    assert runner.invoke(app, ["logs", "--file", str(log)]).exit_code == 1
    assert runner.invoke(app, ["logs", "--file", str(tmp_path / "missing")]).exit_code == 3
    assert runner.invoke(app, ["report", "--json", "--html"]).exit_code == 3
