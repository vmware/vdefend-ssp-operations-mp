"""Certificate handling, tested over real TLS handshakes."""
import pytest
from flask import Flask
from flask import jsonify

import mock_server
from conftest import make_certificate
from http_client import ApiClient
from http_client import ApiError
from http_client import tls_config_from_adapter
from http_client import TlsConfig


def build_app():
    app = Flask("tls")

    @app.get("/ping")
    def ping():
        return jsonify({"ok": True})

    return app


class Certificates:
    """Stands in for the certificates VCF Operations passes to the adapter."""

    def __init__(self, pem, hostname_ok=False, expired_ok=False):
        self.pem = pem
        self.hostname_ok = hostname_ok
        self.expired_ok = expired_ok

    def get_certificate_string(self):
        return self.pem

    def is_invalid_hostname_accepted(self):
        return self.hostname_ok

    def is_expired_certificate_accepted(self):
        return self.expired_ok


class Instance:
    def __init__(self, *certificates):
        self.certificates = certificates

    def get_certificates(self):
        return list(self.certificates)


@pytest.fixture(scope="module")
def good(tls_dir):
    return make_certificate(tls_dir, "good")


@pytest.fixture(scope="module")
def other(tls_dir):
    return make_certificate(tls_dir, "other")


@pytest.fixture(scope="module")
def expired(tls_dir):
    return make_certificate(tls_dir, "expired", expired=True)


@pytest.fixture(scope="module")
def wrong_name(tls_dir):
    return make_certificate(tls_dir, "wrongname", common_name="ssp.lab.local")


def call(port, tls):
    client = ApiClient(f"https://127.0.0.1:{port}", "user", "pass", tls, timeout=5, retries=0)
    try:
        return client.get_json("/ping")
    finally:
        client.close()


def serve(certificate):
    return mock_server.ServerThread(build_app(), (certificate["cert"], certificate["key"]))


def test_accepted_self_signed_certificate_works(good):
    with serve(good) as server:
        tls = tls_config_from_adapter(Instance(Certificates(good["pem"])), True)
        assert call(server.port, tls) == {"ok": True}


def test_untrusted_certificate_is_refused(good):
    with serve(good) as server:
        tls = tls_config_from_adapter(Instance(), True)
        with pytest.raises(ApiError) as caught:
            call(server.port, tls)
        assert "TLS validation failed" in caught.value.message
        assert caught.value.status == 0


def test_a_different_accepted_certificate_is_refused(good, other):
    with serve(good) as server:
        tls = tls_config_from_adapter(Instance(Certificates(other["pem"])), True)
        with pytest.raises(ApiError):
            call(server.port, tls)


def test_hostname_mismatch_is_refused_by_default(wrong_name):
    with serve(wrong_name) as server:
        tls = tls_config_from_adapter(Instance(Certificates(wrong_name["pem"])), True)
        with pytest.raises(ApiError):
            call(server.port, tls)


def test_hostname_mismatch_works_once_accepted(wrong_name):
    with serve(wrong_name) as server:
        tls = tls_config_from_adapter(
            Instance(Certificates(wrong_name["pem"], hostname_ok=True)), True
        )
        assert call(server.port, tls) == {"ok": True}


def test_expired_certificate_is_refused_by_default(expired):
    with serve(expired) as server:
        tls = tls_config_from_adapter(Instance(Certificates(expired["pem"])), True)
        with pytest.raises(ApiError):
            call(server.port, tls)


def test_expired_certificate_works_once_accepted(expired):
    with serve(expired) as server:
        tls = tls_config_from_adapter(
            Instance(Certificates(expired["pem"], expired_ok=True)), True
        )
        assert call(server.port, tls) == {"ok": True}


def test_expired_acceptance_does_not_cover_another_certificate(expired, good):
    with serve(good) as server:
        tls = tls_config_from_adapter(
            Instance(Certificates(expired["pem"], expired_ok=True)), True
        )
        with pytest.raises(ApiError) as caught:
            call(server.port, tls)
        assert "does not match" in caught.value.message


def test_validation_can_be_turned_off(good):
    with serve(good) as server:
        assert call(server.port, TlsConfig(verify=False)) == {"ok": True}
        assert tls_config_from_adapter(Instance(), False).verify is False
