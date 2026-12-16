"""HTTP plumbing shared by the SSP and NSX clients.

Handles Basic authentication, retries, and TLS validation against the
certificates VCF Operations accepted for the adapter instance.
"""
from __future__ import annotations

import hashlib
import logging
import os
import socket
import ssl
import tempfile
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Dict
from typing import FrozenSet
from typing import List
from typing import Optional
from urllib.parse import urlparse

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logger = logging.getLogger(__name__)

RETRY_STATUS = (429, 502, 503, 504)
# POSTs to these APIs are read-only queries, so retrying them is safe.
RETRY_METHODS = frozenset({"GET", "POST"})
PARTIAL_CHAIN_FLAG = getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0x80000)


class ApiError(Exception):
    """A request failed. status is 0 when no HTTP response was received."""

    def __init__(self, method: str, url: str, status: int, message: str) -> None:
        super().__init__(f"{method} {url}: {message}")
        self.method = method
        self.url = url
        self.status = status
        self.message = message

    def summary(self) -> str:
        path = urlparse(self.url).path or self.url
        code = f"HTTP {self.status}" if self.status else "no response"
        return f"{self.method} {path} ({code}): {self.message}"[:300]


@dataclass(frozen=True)
class TlsConfig:
    verify: bool = True
    ca_pem: str = ""
    check_hostname: bool = True
    accept_expired: bool = False
    fingerprints: FrozenSet[str] = field(default_factory=frozenset)


def tls_config_from_adapter(instance: Any, validate: bool) -> TlsConfig:
    """Builds the TLS policy from certificates accepted in VCF Operations."""
    if not validate:
        return TlsConfig(verify=False)

    pems: List[str] = []
    fingerprints = set()
    check_hostname = True
    accept_expired = False
    for certificate in instance.get_certificates() or []:
        pem = certificate.get_certificate_string()
        if not pem or pem == "None":
            continue
        pems.append(pem)
        fingerprints.add(_pem_sha256(pem))
        if certificate.is_invalid_hostname_accepted():
            check_hostname = False
        if certificate.is_expired_certificate_accepted():
            accept_expired = True
    return TlsConfig(
        verify=True,
        ca_pem="\n".join(pems),
        check_hostname=check_hostname,
        accept_expired=accept_expired,
        fingerprints=frozenset(fingerprints),
    )


def _pem_sha256(pem: str) -> str:
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.strip())).hexdigest()


def _presented_sha256(host: str, port: int, timeout: float) -> str:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as wrapped:
            return hashlib.sha256(wrapped.getpeercert(True)).hexdigest()


class _TlsAdapter(HTTPAdapter):
    """Applies a custom SSL context, hostname rule, and fingerprint pin."""

    def __init__(
        self,
        ssl_context: Optional[ssl.SSLContext],
        check_hostname: bool,
        fingerprint: Optional[str],
        **kwargs: Any,
    ) -> None:
        self._ssl_context = ssl_context
        self._check_hostname = check_hostname
        self._fingerprint = fingerprint
        super().__init__(**kwargs)

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        if self._ssl_context is not None:
            kwargs["ssl_context"] = self._ssl_context
        if not self._check_hostname:
            kwargs["assert_hostname"] = False
        if self._fingerprint:
            kwargs["assert_fingerprint"] = self._fingerprint
        super().init_poolmanager(*args, **kwargs)


class ApiClient:
    """A small JSON client for one HTTPS endpoint."""

    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        tls: TlsConfig,
        timeout: int = 60,
        retries: int = 3,
        backoff: float = 1.0,
        pool_size: int = 8,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._session = requests.Session()
        self._session.auth = (username, password)
        self._session.trust_env = False
        self._session.headers.update(
            {"Accept": "application/json", "Content-Type": "application/json"}
        )
        retry = Retry(
            total=retries,
            connect=retries,
            read=retries,
            status=retries,
            backoff_factor=backoff,
            status_forcelist=RETRY_STATUS,
            allowed_methods=RETRY_METHODS,
            respect_retry_after_header=True,
            raise_on_status=False,
        )
        self._tls_error: Optional[str] = None
        adapter = self._build_adapter(tls, retry, pool_size)
        self._session.mount("https://", adapter)
        self._session.mount("http://", HTTPAdapter(max_retries=retry))

    def _build_adapter(
        self, tls: TlsConfig, retry: Retry, pool_size: int
    ) -> HTTPAdapter:
        options: Dict[str, Any] = {
            "max_retries": retry,
            "pool_connections": pool_size,
            "pool_maxsize": pool_size,
        }
        if not tls.verify:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            self._session.verify = False
            return HTTPAdapter(**options)

        if tls.accept_expired:
            return self._build_pinned_adapter(tls, options)

        context = ssl.create_default_context()
        if tls.ca_pem:
            context.load_verify_locations(cadata=_pem_to_cadata(tls.ca_pem))
            # Lets an accepted leaf certificate act as its own trust anchor.
            context.verify_flags |= PARTIAL_CHAIN_FLAG
        context.check_hostname = tls.check_hostname
        return _TlsAdapter(context, tls.check_hostname, None, **options)

    def _build_pinned_adapter(
        self, tls: TlsConfig, options: Dict[str, Any]
    ) -> HTTPAdapter:
        """Used only when a user accepted an expired certificate.

        Chain validation would reject that certificate, so trust moves to an
        exact SHA-256 match against the certificates the user accepted.
        """
        parsed = urlparse(self.base_url)
        host = parsed.hostname or ""
        port = parsed.port or 443
        try:
            presented = _presented_sha256(host, port, min(self.timeout, 15))
        except OSError as error:
            self._tls_error = f"could not read the server certificate: {error}"
            self._session.verify = False
            return HTTPAdapter(**options)
        if presented not in tls.fingerprints:
            self._tls_error = (
                "the server certificate does not match any certificate "
                "accepted in VCF Operations"
            )
            return HTTPAdapter(**options)
        self._session.verify = False
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        return _TlsAdapter(None, False, presented, **options)

    def request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        url = f"{self.base_url}{path}"
        if self._tls_error:
            raise ApiError(method, url, 0, f"TLS validation failed: {self._tls_error}")
        kwargs.setdefault("timeout", self.timeout)
        try:
            response = self._session.request(method, url, **kwargs)
        except requests.exceptions.SSLError as error:
            raise ApiError(
                method, url, 0, f"TLS validation failed: {_root_cause(error)}"
            ) from error
        except requests.exceptions.RequestException as error:
            raise ApiError(method, url, 0, _root_cause(error)) from error
        if response.status_code >= 400:
            raise ApiError(
                method, url, response.status_code, _error_text(response)
            )
        return response

    def get_json(self, path: str, **kwargs: Any) -> Dict[str, Any]:
        return self._json("GET", path, **kwargs)

    def post_json(self, path: str, body: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
        return self._json("POST", path, json=body, **kwargs)

    def _json(self, method: str, path: str, **kwargs: Any) -> Dict[str, Any]:
        response = self.request(method, path, **kwargs)
        if not response.content:
            return {}
        try:
            payload = response.json()
        except ValueError as error:
            raise ApiError(
                method, response.url, response.status_code, "response is not JSON"
            ) from error
        if not isinstance(payload, dict):
            raise ApiError(
                method,
                response.url,
                response.status_code,
                "response is not a JSON object",
            )
        return payload

    def close(self) -> None:
        self._session.close()


def _pem_to_cadata(pem_bundle: str) -> str:
    """Normalizes a PEM bundle so ssl can parse it."""
    return pem_bundle.strip() + os.linesep


def _error_text(response: requests.Response) -> str:
    try:
        payload = response.json()
    except ValueError:
        return (response.text or response.reason or "request failed")[:200]
    if isinstance(payload, dict):
        for key in ("error_message", "message", "details"):
            if payload.get(key):
                return str(payload[key])[:200]
    return (response.reason or "request failed")[:200]


def _root_cause(error: Exception) -> str:
    text = str(error)
    return text[-200:] if len(text) > 200 else text


def write_temp_ca(pem_bundle: str) -> str:
    """Writes a PEM bundle to a private temp file. Used by the probe tool."""
    handle, path = tempfile.mkstemp(prefix="ssp-ca-", suffix=".pem")
    with os.fdopen(handle, "w") as file:
        file.write(pem_bundle)
    return path
