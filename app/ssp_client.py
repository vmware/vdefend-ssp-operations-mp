"""Read-only client for the Security Services Platform APIs.

Every call here only reads. POST is used where the API defines a query as a POST.

Sources:
  Platform, alarms, sites, backup, licensing: SSP public OpenAPI 5.2.0
  Metrics: SSP Metrics API 5.2.0 and "How to Use Metrics APIs" in TechDocs
  Rule Analysis: Firewall Rule Analysis API 5.2.0
"""
from __future__ import annotations

import logging
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Sequence
from typing import Tuple

from constants import MAX_KEYS_PER_QUERY
from http_client import ApiClient
from http_client import ApiError

logger = logging.getLogger(__name__)

PLATFORM_STATUS = "/ssp/cluster/monitor/platform/status"
FEATURE_HEALTH = "/ssp/cluster/monitor/feature/health"
SERVICES_STATUS = "/ssp/cluster/monitor/services/status"
SITES = "/ssp/sites"
ALARMS = "/ssp/alarms"
BACKUP_STATUS = "/ssp/backup/status"
LICENSES = "/ssp/licensing-client/licenses"

# The Metrics and Rule Analysis references document these paths relative to the
# API host, while the platform APIs sit under /ssp. Each family is resolved at
# runtime, and the first prefix that does not return 404 is kept for the run.
PREFIX_CANDIDATES = {
    "metrics": ("", "/ssp"),
    "rule_analysis": ("", "/ssp"),
}

SeriesKey = Tuple[str, str]
Points = List[Tuple[int, float]]


def to_float(value: Any) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


class SspClient:
    def __init__(self, api: ApiClient, page_size: int = 1000) -> None:
        self.api = api
        self.page_size = page_size
        self._prefix: Dict[str, str] = {}

    # ---------------------------------------------------------------- platform
    def platform_status(self) -> Dict[str, Any]:
        return self.api.get_json(PLATFORM_STATUS)

    def feature_health(self) -> Dict[str, Any]:
        return self.api.get_json(FEATURE_HEALTH)

    def services_status(self) -> Dict[str, Any]:
        return self.api.get_json(SERVICES_STATUS)

    def sites(self) -> List[Dict[str, Any]]:
        return self._offset_list("GET", SITES, "sites")

    def open_alarms(self, limit: int = 5000) -> List[Dict[str, Any]]:
        return self._offset_list(
            "POST", ALARMS, "results", body={"states": ["OPEN"]}, limit=limit
        )

    def latest_backup(self, status: Optional[str] = None) -> Optional[Dict[str, Any]]:
        params: Dict[str, Any] = {"page_size": 1}
        if status:
            params["status"] = status
        payload = self.api.get_json(BACKUP_STATUS, params=params)
        # The OpenAPI spec says "result" while Broadcom's Terraform provider reads
        # "results", so both are accepted.
        records = payload.get("result") or payload.get("results") or []
        return records[0] if records else None

    def licenses(self) -> List[Dict[str, Any]]:
        return self.api.get_json(LICENSES).get("results") or []

    # ----------------------------------------------------------------- metrics
    def metric_key_info(self, resource_type: str) -> List[Dict[str, Any]]:
        payload = self._family_request(
            "metrics",
            "GET",
            "/metrics/key-info",
            params={"resource_type": resource_type},
        )
        return payload.get("results") or []

    def point_in_time(
        self,
        resource_type: str,
        keys: Sequence[str],
        object_id: Optional[str] = None,
        max_pages: int = 500,
    ) -> Dict[str, List[Dict[str, Any]]]:
        """Returns every row per metric key, across all pages."""
        keys = list(keys)[:MAX_KEYS_PER_QUERY]
        body: Dict[str, Any] = {
            "resource_types": [resource_type],
            "resource_ids": ["*"],
            "keys": keys,
            "sort_ascending": False,
            "page_size": self.page_size,
        }
        if object_id:
            body["filters"] = [
                {
                    "filter_field": "OBJ_ID",
                    "filter_operation": "EQUAL",
                    "value": object_id,
                }
            ]

        rows: Dict[str, List[Dict[str, Any]]] = {key: [] for key in keys}
        for page in range(1, max_pages + 1):
            body["page_number"] = page
            payload = self._family_request(
                "metrics", "POST", "/metrics/point-in-time/data", json=body
            )
            page_rows = 0
            more_expected = False
            for result in payload.get("results") or []:
                key = result.get("key")
                data = result.get("metrics_data") or []
                rows.setdefault(key, []).extend(data)
                page_rows = max(page_rows, len(data))
                # The server may cap a page below page_size, so a reported total
                # is trusted over the length of the page.
                total = result.get("result_count_per_key")
                if total is not None:
                    more_expected = more_expected or len(rows[key]) < int(total)
                else:
                    more_expected = more_expected or len(data) >= self.page_size
            if page_rows == 0 or not more_expected:
                return rows
        logger.warning("Stopped reading %s metrics at %s pages", resource_type, max_pages)
        return rows

    def latest_time_series(
        self,
        resource_type: str,
        keys: Sequence[str],
        end_ms: int,
        window_ms: int = 1_800_000,
    ) -> List[Dict[str, Any]]:
        """Latest value of each key per resource, from recent time-series data."""
        payload = self._family_request(
            "metrics",
            "POST",
            "/metrics/data",
            json={
                "resource_type": resource_type,
                "keys": list(keys)[:MAX_KEYS_PER_QUERY],
                "start_time": end_ms - window_ms,
                "end_time": end_ms,
                "granularity": "FIVE_MINUTES",
            },
        )
        resources = []
        for entry in payload.get("results") or []:
            values: Dict[str, float] = {}
            for key_result in entry.get("key_results") or []:
                latest = _latest_point(key_result)
                if latest is not None:
                    values[key_result.get("key")] = latest
            if values:
                resources.append(
                    {
                        "resource_id": entry.get("resource_id") or "",
                        "display_name": entry.get("display_name")
                        or entry.get("resource_id")
                        or "",
                        "values": values,
                    }
                )
        return resources

    def rule_hit_history(
        self,
        key: str,
        object_id: str,
        start_ms: int,
        end_ms: int,
        page_size: int = 500,
        max_pages: int = 200,
    ) -> Dict[SeriesKey, Points]:
        """Daily history per (site_id, resource_id), oldest point first."""
        series: Dict[SeriesKey, Points] = {}
        collected = 0
        for page in range(1, max_pages + 1):
            payload = self._family_request(
                "metrics",
                "POST",
                "/metrics/data",
                json={
                    "resource_type": "Rule",
                    "keys": [key],
                    "object_ids": [object_id],
                    "granularity": "ONE_DAY",
                    "start_time": start_ms,
                    "end_time": end_ms,
                    "page_number": page,
                    "page_size": page_size,
                },
            )
            entries = payload.get("results") or []
            collected += len(entries)
            for entry in entries:
                resource_key = (entry.get("site_id") or "", entry.get("resource_id") or "")
                for key_result in entry.get("key_results") or []:
                    for result in key_result.get("results") or []:
                        points = series.setdefault(resource_key, [])
                        for point in result.get("data") or []:
                            value = to_float(point.get("value"))
                            if value is not None and point.get("time") is not None:
                                points.append((int(point["time"]), value))
            total = payload.get("total_results")
            if not entries:
                break
            if total is not None and collected >= int(total):
                break
            if total is None and len(entries) < page_size:
                break
        return {
            resource: sorted(points) for resource, points in series.items() if points
        }

    # ----------------------------------------------------------- rule analysis
    def rule_analysis_summary(self, site_id: str) -> Optional[Dict[str, Any]]:
        payload = self._family_request(
            "rule_analysis",
            "POST",
            "/firewall/rule-analysis/summaries",
            json={"site_ids": [site_id]},
        )
        summaries = payload.get("rule_analysis_summary") or []
        return summaries[0] if summaries else None

    def rule_analysis_rules(
        self, site_id: str, limit: int = 100_000
    ) -> List[Dict[str, Any]]:
        rules: List[Dict[str, Any]] = []
        offset = 0
        while len(rules) < limit:
            payload = self._family_request(
                "rule_analysis",
                "POST",
                "/firewall/rule-analysis/firewall-rules/action/query",
                json={
                    "site_ids": [site_id],
                    "offset": offset,
                    "page_size": self.page_size,
                },
            )
            page = payload.get("firewall_rules") or []
            rules.extend(page)
            offset += len(page)
            total = payload.get("total_result_count")
            if not page or (total is not None and offset >= int(total)):
                break
        return rules

    # ----------------------------------------------------------------- helpers
    def _family_request(
        self, family: str, method: str, path: str, **kwargs: Any
    ) -> Dict[str, Any]:
        known = self._prefix.get(family)
        candidates = (known,) if known is not None else PREFIX_CANDIDATES[family]
        last_error: Optional[ApiError] = None
        for prefix in candidates:
            try:
                payload = self.api._json(method, f"{prefix}{path}", **kwargs)
            except ApiError as error:
                if error.status == 404:
                    last_error = error
                    continue
                raise
            self._prefix[family] = prefix
            return payload
        assert last_error is not None
        raise last_error

    def _offset_list(
        self,
        method: str,
        path: str,
        items_key: str,
        body: Optional[Dict[str, Any]] = None,
        limit: int = 100_000,
    ) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        offset = 0
        while len(items) < limit:
            if method == "GET":
                payload = self.api.get_json(
                    path, params={"offset": offset, "page_size": self.page_size}
                )
            else:
                payload = self.api.post_json(
                    path,
                    dict(body or {}, offset=offset, page_size=self.page_size),
                )
            page = payload.get(items_key) or []
            items.extend(page)
            offset += len(page)
            # The server may cap a page below page_size, so a reported total is
            # trusted over the length of the page.
            total = payload.get("total_result_count")
            if not page:
                break
            if total is not None and offset >= int(total):
                break
            if total is None and len(page) < self.page_size:
                break
        return items[:limit]


def _latest_point(key_result: Dict[str, Any]) -> Optional[float]:
    newest_time = -1
    newest_value: Optional[float] = None
    for result in key_result.get("results") or []:
        for point in result.get("data") or []:
            value = to_float(point.get("value"))
            time = point.get("time")
            if value is not None and time is not None and int(time) >= newest_time:
                newest_time = int(time)
                newest_value = value
    return newest_value
