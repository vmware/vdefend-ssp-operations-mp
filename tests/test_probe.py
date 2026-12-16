"""The preflight tool is the first thing run against a real SSP, so it must work."""
import json
import os
import subprocess
import sys

import mock_server
from conftest import ROOT


def run_probe(harness, tmp_path, *extra):
    report = tmp_path / "report.json"
    env = dict(
        os.environ,
        SSP_PASSWORD=mock_server.SSP_USER[1],
        NSX_PASSWORD=mock_server.NSX_USER[1],
        PYTHONPATH="",
    )
    process = subprocess.run(
        [
            sys.executable,
            "tools/ssp_probe.py",
            "--ssp", "127.0.0.1",
            "--port", str(harness.ssp_port),
            "--user", mock_server.SSP_USER[0],
            "--insecure",
            "--report", str(report),
            *extra,
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return process, report


def test_probe_passes_against_a_healthy_system(harness, tmp_path):
    process, report = run_probe(
        harness,
        tmp_path,
        "--nsx", f"127.0.0.1:{harness.nsx_ports['site-a']}",
        "--nsx-user", mock_server.NSX_USER[0],
    )
    assert process.returncode == 0, process.stdout + process.stderr
    assert "0 failed" in process.stdout
    assert "fw_rule_stats.hits" in process.stdout
    assert "Parsed counters for" in process.stdout


def test_probe_report_holds_no_values(harness, tmp_path):
    _, report = run_probe(harness, tmp_path)
    text = report.read_text()
    json.loads(text)
    for value in ("ssp-pass", "a1b2c3d4", "Web Allow", "/infra/domains", "ssp.example.com", "nsx-east", "5.2.0"):
        assert value not in text


def test_probe_reports_a_missing_metrics_api(harness, tmp_path):
    harness.world.fail["/metrics/key-info"] = 403
    process, _ = run_probe(harness, tmp_path)
    assert process.returncode == 1
    assert "FAIL" in process.stdout


def test_probe_warns_when_rule_rows_are_empty(harness, tmp_path):
    harness.world.metrics_empty = True
    process, _ = run_probe(harness, tmp_path)
    assert "returned no rows" in process.stdout


def test_probe_stops_cleanly_when_ssp_is_unreachable(harness, tmp_path):
    harness.world.fail["/ssp/cluster/monitor/platform/status"] = 500
    process, _ = run_probe(harness, tmp_path)
    assert process.returncode == 1
    assert "Stopping" in process.stdout
