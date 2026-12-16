"""Read-only client for the NSX Policy API.

Optional. When configured it gives the authoritative rule inventory and hit
counters that prove a rule is at zero, rather than inferring zero from a rule's
absence in the SSP metrics.
"""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from typing import Dict
from typing import List
from typing import Tuple
from urllib.parse import quote

from http_client import ApiClient

logger = logging.getLogger(__name__)

BASE = "/policy/api/v1/infra/domains"
MAX_WORKERS = 6


class NsxClient:
    def __init__(self, api: ApiClient, page_size: int = 1000) -> None:
        self.api = api
        self.page_size = page_size

    def domains(self) -> List[str]:
        return [item["id"] for item in self._cursor_list(BASE) if item.get("id")]

    def policies(self, domain: str) -> List[Dict[str, Any]]:
        return self._cursor_list(f"{BASE}/{quote(domain, safe='')}/security-policies")

    def rules(self, domain: str, policy_id: str) -> List[Dict[str, Any]]:
        return self._cursor_list(
            f"{BASE}/{quote(domain, safe='')}/security-policies/"
            f"{quote(policy_id, safe='')}/rules"
        )

    def policy_statistics(
        self, domain: str, policy_id: str
    ) -> Dict[str, Dict[str, Any]]:
        """Returns counters per rule path for one policy, summed across enforcement points."""
        payload = self.api.get_json(
            f"{BASE}/{quote(domain, safe='')}/security-policies/"
            f"{quote(policy_id, safe='')}/statistics"
        )
        return merge_statistics(payload)

    def inventory(self) -> List[Tuple[Dict[str, Any], List[Dict[str, Any]]]]:
        """Returns (policy, rules) for every policy in every domain."""
        pairs: List[Tuple[str, Dict[str, Any]]] = []
        for domain in self.domains():
            for policy in self.policies(domain):
                if not policy.get("marked_for_delete"):
                    policy.setdefault("_domain", domain)
                    pairs.append((domain, policy))

        def load(pair: Tuple[str, Dict[str, Any]]) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
            domain, policy = pair
            return policy, self.rules(domain, policy["id"])

        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            return list(pool.map(load, pairs))

    def statistics(self, policies: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        """Returns counters per rule path across the given policies."""

        def load(policy: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
            return self.policy_statistics(policy["_domain"], policy["id"])

        merged: Dict[str, Dict[str, Any]] = {}
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            for stats in pool.map(load, policies):
                merged.update(stats)
        return merged

    def _cursor_list(self, path: str) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        cursor = None
        while True:
            params: Dict[str, Any] = {"page_size": self.page_size}
            if cursor:
                params["cursor"] = cursor
            payload = self.api.get_json(path, params=params)
            items.extend(payload.get("results") or [])
            cursor = payload.get("cursor")
            if not cursor:
                return items


def merge_statistics(payload: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Flattens the statistics payload into counters per rule path.

    The response wraps rule counters per enforcement point. Rows may sit in a
    nested results list or directly in statistics, so both shapes are accepted.
    """
    counters: Dict[str, Dict[str, Any]] = {}
    for entry in payload.get("results") or []:
        statistics = entry.get("statistics", entry) if isinstance(entry, dict) else {}
        rows = statistics.get("results") if isinstance(statistics, dict) else None
        if rows is None:
            rows = [statistics]
        for row in rows:
            path = row.get("rule")
            if not path:
                continue
            target = counters.setdefault(
                path,
                {
                    "hit_count": 0,
                    "session_count": 0,
                    "packet_count": 0,
                    "byte_count": 0,
                    "popularity_index": 0,
                },
            )
            for field in ("hit_count", "session_count", "packet_count", "byte_count"):
                target[field] += int(row.get(field) or 0)
            target["popularity_index"] = max(
                target["popularity_index"], int(row.get("popularity_index") or 0)
            )
    return counters
