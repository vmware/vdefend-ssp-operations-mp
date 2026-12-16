"""Reads and validates the adapter instance configuration."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional
from typing import Pattern
from typing import Tuple

from constants import C_NSX_PASS
from constants import C_NSX_USER
from constants import C_SSP_PASS
from constants import C_SSP_USER
from constants import HIT_AUTO
from constants import HIT_NSX
from constants import HIT_SSP
from constants import P_EXEMPT_REGEX
from constants import P_FORWARD_ALARMS
from constants import P_GRACE_DAYS
from constants import P_HIT_SOURCE
from constants import P_HTTP_TIMEOUT
from constants import P_MAX_RULES
from constants import P_NSX_MANAGERS
from constants import P_SSP_HOST
from constants import P_SSP_PORT
from constants import P_UNUSED_DAYS
from constants import P_VALIDATE_CERTS


class ConfigurationError(ValueError):
    """The adapter instance configuration cannot be used."""


def clean_host(value: Optional[str]) -> str:
    """Accepts 'host', 'https://host/' or 'host/' and returns 'host'."""
    host = (value or "").strip()
    host = re.sub(r"^https?://", "", host, flags=re.IGNORECASE)
    return host.rstrip("/")


def _int(value: Optional[str], default: int, minimum: int, name: str) -> int:
    if value is None or str(value).strip() == "":
        return default
    try:
        number = int(str(value).strip())
    except ValueError as error:
        raise ConfigurationError(f"{name} must be a whole number") from error
    if number < minimum:
        raise ConfigurationError(f"{name} must be at least {minimum}")
    return number


def _bool(value: Optional[str], default: bool) -> bool:
    if value is None or str(value).strip() == "":
        return default
    return str(value).strip().lower() in ("true", "yes", "1", "on", "enabled")


@dataclass(frozen=True)
class Settings:
    ssp_host: str
    ssp_port: int
    ssp_username: str
    ssp_password: str
    nsx_managers: Tuple[str, ...] = ()
    nsx_username: Optional[str] = None
    nsx_password: Optional[str] = None
    hit_source: str = HIT_AUTO
    unused_threshold_days: int = 90
    new_rule_grace_days: int = 30
    exempt_regex: Optional[Pattern[str]] = None
    max_rule_objects: int = 20000
    forward_alarms: bool = True
    validate_certificates: bool = True
    http_timeout: int = 60

    @property
    def platform_id(self) -> str:
        """Stable identity of the platform object.

        Uses the configured host rather than the API cluster id so the object
        keeps its identity when the API is unreachable.
        """
        return self.ssp_host.lower()

    @property
    def nsx_enabled(self) -> bool:
        return bool(self.nsx_managers and self.nsx_username and self.nsx_password)

    @classmethod
    def from_adapter_instance(cls, instance) -> "Settings":  # type: ignore[no-untyped-def]
        host = clean_host(instance.get_identifier_value(P_SSP_HOST))
        if not host:
            raise ConfigurationError("SSP FQDN or IP is required")
        username = instance.get_credential_value(C_SSP_USER)
        password = instance.get_credential_value(C_SSP_PASS)
        if not username or not password:
            raise ConfigurationError("SSP username and password are required")

        managers = tuple(
            clean_host(item)
            for item in re.split(
                r"[,;\s]+", instance.get_identifier_value(P_NSX_MANAGERS) or ""
            )
            if item.strip()
        )
        nsx_username = instance.get_credential_value(C_NSX_USER) or None
        nsx_password = instance.get_credential_value(C_NSX_PASS) or None
        if managers and not (nsx_username and nsx_password):
            raise ConfigurationError(
                "NSX Managers are configured but the credential has no NSX "
                "username and password"
            )

        hit_source = (instance.get_identifier_value(P_HIT_SOURCE) or HIT_AUTO).strip()
        if hit_source not in (HIT_AUTO, HIT_SSP, HIT_NSX):
            raise ConfigurationError(f"Unknown hit source '{hit_source}'")
        if hit_source == HIT_NSX and not managers:
            raise ConfigurationError(
                "Hit source NSX_STATISTICS needs at least one NSX Manager"
            )

        pattern = (instance.get_identifier_value(P_EXEMPT_REGEX) or "").strip()
        try:
            exempt = re.compile(pattern, re.IGNORECASE) if pattern else None
        except re.error as error:
            raise ConfigurationError(
                f"Exempt rule regular expression is invalid: {error}"
            ) from error

        return cls(
            ssp_host=host,
            ssp_port=_int(
                instance.get_identifier_value(P_SSP_PORT), 443, 1, "SSP port"
            ),
            ssp_username=username,
            ssp_password=password,
            nsx_managers=managers,
            nsx_username=nsx_username,
            nsx_password=nsx_password,
            hit_source=hit_source,
            unused_threshold_days=_int(
                instance.get_identifier_value(P_UNUSED_DAYS),
                90,
                1,
                "Unused rule threshold",
            ),
            new_rule_grace_days=_int(
                instance.get_identifier_value(P_GRACE_DAYS),
                30,
                0,
                "New rule grace period",
            ),
            exempt_regex=exempt,
            max_rule_objects=_int(
                instance.get_identifier_value(P_MAX_RULES),
                20000,
                1,
                "Maximum rule objects",
            ),
            forward_alarms=_bool(
                instance.get_identifier_value(P_FORWARD_ALARMS), True
            ),
            validate_certificates=_bool(
                instance.get_identifier_value(P_VALIDATE_CERTS), True
            ),
            http_timeout=_int(
                instance.get_identifier_value(P_HTTP_TIMEOUT),
                60,
                5,
                "HTTP timeout",
            ),
        )
