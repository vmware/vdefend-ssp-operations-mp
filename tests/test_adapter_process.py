"""Runs app/adapter.py as a separate process, as the collector does.

The container's HTTP server starts the adapter with a command and two named pipes,
writes the adapter instance to one, and reads the result from the other.
"""
import json
import os
import subprocess
import sys
import threading

import pytest

from conftest import instance_json
from conftest import ROOT


def invoke(command, tmp_path, payload=None):
    input_pipe = tmp_path / f"{command}-in"
    output_pipe = tmp_path / f"{command}-out"
    os.mkfifo(input_pipe)
    os.mkfifo(output_pipe)

    process = subprocess.Popen(
        [sys.executable, "app/adapter.py", command, str(input_pipe), str(output_pipe)],
        cwd=ROOT,
        env=dict(os.environ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    def feed():
        with open(input_pipe, "w") as stream:
            json.dump(payload or {}, stream)

    if command != "adapter_definition":
        threading.Thread(target=feed, daemon=True).start()

    with open(output_pipe) as stream:
        output = json.load(stream)
    process.wait(timeout=60)
    return output


def test_definition_over_pipes(tmp_path):
    output = invoke("adapter_definition", tmp_path)
    assert output["adapter_key"] == "vDefendSSP"
    assert {o["key"] for o in output["object_types"]} >= {"ssp_platform", "dfw_rule"}


def test_endpoints_over_pipes(tmp_path):
    payload = instance_json(8443, params={"nsx_managers": "nsx-a.lab.local, nsx-b.lab.local"}, nsx=True)
    output = invoke("endpoint_urls", tmp_path, payload)
    assert output["endpointUrls"] == [
        "https://127.0.0.1:8443",
        "https://nsx-a.lab.local",
        "https://nsx-b.lab.local",
    ]


def test_connection_succeeds(harness, tmp_path):
    output = invoke("test", tmp_path, instance_json(harness.ssp_port))
    assert output == {}


def test_connection_with_nsx_succeeds(harness, tmp_path):
    managers = ",".join(f"127.0.0.1:{port}" for port in harness.nsx_ports.values())
    payload = instance_json(harness.ssp_port, params={"nsx_managers": managers}, nsx=True)
    assert invoke("test", tmp_path, payload) == {}


def test_connection_reports_a_bad_password(harness, tmp_path):
    payload = instance_json(harness.ssp_port)
    payload["credential_config"]["credential_fields"][1]["value"] = "wrong"
    output = invoke("test", tmp_path, payload)
    assert output["errorMessage"] == "SSP rejected the username or password."


def test_connection_reports_a_bad_nsx_password(harness, tmp_path):
    payload = instance_json(
        harness.ssp_port,
        params={"nsx_managers": f"127.0.0.1:{harness.nsx_ports['site-a']}"},
        nsx=True,
    )
    payload["credential_config"]["credential_fields"][3]["value"] = "wrong"
    output = invoke("test", tmp_path, payload)
    assert "NSX Manager" in output["errorMessage"]
    assert "rejected" in output["errorMessage"]


def test_connection_reports_a_refused_role(harness, tmp_path):
    harness.world.fail["/ssp/cluster/monitor/platform/status"] = 403
    output = invoke("test", tmp_path, instance_json(harness.ssp_port))
    assert "role" in output["errorMessage"]


def test_connection_reports_an_unreachable_host(tmp_path):
    payload = instance_json(1)
    output = invoke("test", tmp_path, payload)
    assert output["errorMessage"].startswith("Could not reach SSP")


def test_connection_rejects_nsx_without_credentials(harness, tmp_path):
    payload = instance_json(harness.ssp_port, params={"nsx_managers": "nsx.lab.local"})
    output = invoke("test", tmp_path, payload)
    assert "NSX username" in output["errorMessage"]


def test_connection_rejects_a_bad_pattern(harness, tmp_path):
    payload = instance_json(harness.ssp_port, params={"exempt_rule_regex": "("})
    output = invoke("test", tmp_path, payload)
    assert "regular expression" in output["errorMessage"]


def test_metrics_failure_fails_the_test_without_nsx(harness, tmp_path):
    harness.world.fail["/metrics/key-info"] = 403
    output = invoke("test", tmp_path, instance_json(harness.ssp_port))
    assert "Metrics API" in output["errorMessage"]


def test_metrics_failure_is_tolerated_with_nsx(harness, tmp_path):
    harness.world.fail["/metrics/key-info"] = 403
    managers = ",".join(f"127.0.0.1:{port}" for port in harness.nsx_ports.values())
    payload = instance_json(harness.ssp_port, params={"nsx_managers": managers}, nsx=True)
    assert invoke("test", tmp_path, payload) == {}


def test_collection_over_pipes(harness, tmp_path):
    payload = instance_json(harness.ssp_port, harness.ssp_port)
    output = invoke("collect", tmp_path, payload)
    kinds = {item["key"]["objectKind"] for item in output["result"]}
    assert kinds == {
        "ssp_platform",
        "ssp_feature",
        "ssp_service",
        "ssp_node",
        "ssp_site",
        "dfw_policy",
        "dfw_rule",
    }
    assert output["relationships"]


def test_bad_configuration_reports_through_collect(tmp_path):
    payload = instance_json(1)
    payload["adapter_key"]["identifiers"] = []
    output = invoke("collect", tmp_path, payload)
    assert output == {"errorMessage": "SSP FQDN or IP is required"}


def test_credentials_never_reach_the_log(harness, tmp_path, monkeypatch):
    if not os.access("/var/log", os.W_OK):
        pytest.skip("cannot write to /var/log")
    log = "/var/log/adapter.log"
    if os.path.exists(log):
        os.remove(log)
    harness.world.fail["/ssp/cluster/monitor/feature/health"] = 500
    invoke("collect", tmp_path, instance_json(harness.ssp_port, harness.ssp_port))
    text = open(log).read()
    assert "ssp-pass" not in text
