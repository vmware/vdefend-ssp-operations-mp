"""Shared fixtures. The adapter is driven with real HTTPS against the mock APIs."""
from __future__ import annotations

import datetime
import ipaddress
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "app"))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))
# The SDK library reads its pipe paths from argv when it is imported.
sys.argv = ["adapter.py", "collect", "unused-input", "unused-output"]

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

import mock_server  # noqa: E402


def make_certificate(directory: Path, name: str, expired: bool = False, common_name: str = "127.0.0.1") -> Dict[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    if expired:
        start, end = now - datetime.timedelta(days=30), now - datetime.timedelta(days=1)
    else:
        start, end = now - datetime.timedelta(days=1), now + datetime.timedelta(days=30)
    alternatives: List[x509.GeneralName] = [x509.DNSName(common_name)]
    if common_name == "127.0.0.1":
        alternatives = [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.SubjectAlternativeName(alternatives), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / f"{name}.crt"
    key_path = directory / f"{name}.key"
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode()
    cert_path.write_text(cert_pem)
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return {"cert": str(cert_path), "key": str(key_path), "pem": cert_pem}


@pytest.fixture(scope="session")
def tls_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("tls")


@pytest.fixture(scope="session")
def server_cert(tls_dir: Path) -> Dict[str, str]:
    return make_certificate(tls_dir, "server")


def instance_json(
    port: int,
    suite_port: Optional[int] = None,
    params: Optional[Dict[str, str]] = None,
    nsx: bool = False,
    certificates: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    values = {
        "ssp_host": "127.0.0.1",
        "ssp_port": str(port),
        "validate_certificates": "false",
    }
    values.update(params or {})
    credentials = {"ssp_username": mock_server.SSP_USER[0], "ssp_password": mock_server.SSP_USER[1]}
    if nsx:
        credentials.update(nsx_username=mock_server.NSX_USER[0], nsx_password=mock_server.NSX_USER[1])
    payload: Dict[str, Any] = {
        "adapter_key": {
            "adapter_kind": "vDefendSSP",
            "object_kind": "vDefendSSP_adapter_instance",
            "name": "ssp",
            "identifiers": [
                {"key": key, "value": value, "is_part_of_uniqueness": key == "ssp_host"}
                for key, value in values.items()
            ],
        },
        "credential_config": {
            "credential_key": "ssp_credential",
            "credential_fields": [
                {"key": key, "value": value} for key, value in credentials.items()
            ],
        },
        "certificate_config": {"certificates": certificates or []},
        "collection_number": 1,
    }
    if suite_port is not None:
        payload["cluster_connection_info"] = {
            "user_name": "maintenanceAdmin",
            "password": "pw",
            "host_name": f"https://127.0.0.1:{suite_port}",
        }
    return payload


class Snapshot:
    """A readable view over one collection result."""

    def __init__(self, payload: Dict[str, Any]) -> None:
        self.payload = payload
        self.objects = payload.get("result", [])
        self.relationships = payload.get("relationships", [])

    def of_kind(self, kind: str) -> List[Dict[str, Any]]:
        return [o for o in self.objects if o["key"]["objectKind"] == kind]

    def get(self, kind: str, name: str) -> Dict[str, Any]:
        for item in self.of_kind(kind):
            if item["key"]["name"] == name:
                return item
        raise AssertionError(f"{kind} {name} not found")

    @property
    def platform(self) -> Dict[str, Any]:
        return self.of_kind("ssp_platform")[0]

    def rule(self, name: str) -> Dict[str, Any]:
        return self.get("dfw_rule", name)


def metric(item: Dict[str, Any], key: str) -> Optional[float]:
    values = [m["numberValue"] for m in item.get("metrics", []) if m["key"] == key]
    return values[-1] if values else None


def prop(item: Dict[str, Any], key: str) -> Any:
    for entry in item.get("properties", []):
        if entry["key"] == key:
            return entry.get("stringValue", entry.get("numberValue"))
    return None


@dataclass
class Harness:
    world: mock_server.World
    ssp_port: int
    nsx_ports: Dict[str, int]

    def run(
        self,
        params: Optional[Dict[str, str]] = None,
        nsx: bool = False,
        store: bool = True,
        suite: bool = True,
    ) -> Snapshot:
        from aria.ops.adapter_instance import AdapterInstance
        from collector import run_collection

        values = {"exempt_rule_regex": "BREAKGLASS"}
        values.update(params or {})
        if nsx:
            values["nsx_managers"] = ",".join(
                f"127.0.0.1:{port}" for port in self.nsx_ports.values()
            )
        data = instance_json(
            self.ssp_port, self.ssp_port if suite else None, values, nsx
        )
        result = run_collection(AdapterInstance(data), now_ms=self.world.now)
        payload = result.get_json()
        if store:
            self.world.ingest(payload)
        return Snapshot(payload)


@pytest.fixture()
def harness(server_cert: Dict[str, str]) -> Any:
    world = mock_server.default_world()
    context = (server_cert["cert"], server_cert["key"])
    with mock_server.ServerThread(mock_server.create_ssp_app(world), context) as ssp:
        with mock_server.ServerThread(mock_server.create_nsx_app(world, "site-a"), context) as nsx_a:
            with mock_server.ServerThread(mock_server.create_nsx_app(world, "site-b"), context) as nsx_b:
                world.sites = {
                    "site-a": mock_server.site_payload("site-a", "nsx-east", f"127.0.0.1:{nsx_a.port}"),
                    "site-b": mock_server.site_payload("site-b", "nsx-west", f"127.0.0.1:{nsx_b.port}"),
                }
                yield Harness(world, ssp.port, {"site-a": nsx_a.port, "site-b": nsx_b.port})


# The Suite API client honours proxy settings, and the mocks run locally.
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"
