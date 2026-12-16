"""Reads the previous collection's rule state back from VCF Operations.

The Integration SDK states adapters cannot cache data between collections, so the
adapter keeps its per-rule tracking in metrics on the rule objects and reads them
through the Suite API at the start of each collection.

A failed read must not look like an empty result. That would restart every rule's
clock and hide stale rules for another threshold period, so any failure raises
and the caller skips tracking for that cycle.
"""
from __future__ import annotations

import json
import logging
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Tuple

from constants import ADAPTER_KIND
from constants import OBJ_RULE
from rule_model import PriorState

logger = logging.getLogger(__name__)

KEY_HITS = "hits|total"
KEY_LAST_HIT = "tracking|last_hit_epoch_s"
KEY_FIRST_SEEN = "tracking|first_seen_epoch_s"
STAT_KEYS = [KEY_HITS, KEY_LAST_HIT, KEY_FIRST_SEEN]

PAGE_SIZE = 1000
STATS_CHUNK = 500

RuleKey = Tuple[str, str]


class StateReadError(RuntimeError):
    """Prior state could not be read, so tracking must be skipped this cycle."""


def load_prior_states(client: Any, platform_id: str) -> Dict[RuleKey, PriorState]:
    """Returns prior state keyed by (site_id, rule_path)."""
    if client is None:
        raise StateReadError("Suite API access is not available to the adapter")
    try:
        with client as session:
            resources = _list_rule_resources(session, platform_id)
            if not resources:
                return {}
            values = _latest_stats(session, list(resources))
    except StateReadError:
        raise
    except Exception as error:  # The Suite API client raises many types.
        raise StateReadError(f"Suite API read failed: {error}") from error

    states: Dict[RuleKey, PriorState] = {}
    for resource_id, rule_key in resources.items():
        stats = values.get(resource_id, {})
        states[rule_key] = PriorState(
            hits=_as_int(stats.get(KEY_HITS)),
            last_hit_ms=_seconds_to_ms(stats.get(KEY_LAST_HIT)),
            first_seen_ms=_seconds_to_ms(stats.get(KEY_FIRST_SEEN)),
        )
    return states


def _list_rule_resources(session: Any, platform_id: str) -> Dict[str, RuleKey]:
    resources: Dict[str, RuleKey] = {}
    page = 0
    while True:
        response = session.post(
            "/api/resources/query",
            json={"adapterKind": [ADAPTER_KIND], "resourceKind": [OBJ_RULE]},
            params={"page": page, "pageSize": PAGE_SIZE},
        )
        with response:
            if not response.ok:
                raise StateReadError(
                    f"resource query returned HTTP {response.status_code}"
                )
            body = json.loads(response.text)
        entries = body.get("resourceList") or []
        for entry in entries:
            identifiers = _identifiers(entry)
            if identifiers.get("platform_id") != platform_id:
                continue
            resource_id = entry.get("identifier")
            if resource_id and identifiers.get("path"):
                resources[resource_id] = (
                    identifiers.get("site_id", ""),
                    identifiers["path"],
                )
        total = (body.get("pageInfo") or {}).get("totalCount")
        page += 1
        if not entries or total is None or page * PAGE_SIZE >= int(total):
            return resources


def _identifiers(entry: Dict[str, Any]) -> Dict[str, str]:
    key = entry.get("resourceKey") or {}
    return {
        item.get("identifierType", {}).get("name"): item.get("value")
        for item in key.get("resourceIdentifiers") or []
    }


def _latest_stats(
    session: Any, resource_ids: List[str]
) -> Dict[str, Dict[str, float]]:
    values: Dict[str, Dict[str, float]] = {}
    for start in range(0, len(resource_ids), STATS_CHUNK):
        chunk = resource_ids[start : start + STATS_CHUNK]
        response = session.post(
            "/api/resources/stats/latest/query",
            json={"resourceId": chunk, "statKey": STAT_KEYS, "maxSamples": 1},
        )
        with response:
            if response.status_code == 404:
                continue  # The API reports 404 when none of these have stats yet.
            if not response.ok:
                raise StateReadError(
                    f"latest stats query returned HTTP {response.status_code}"
                )
            body = json.loads(response.text)
        for entry in body.get("values") or []:
            target = values.setdefault(entry.get("resourceId"), {})
            # The product returns "stat-list"; the reference example shows "stats".
            container = entry.get("stat-list") or entry.get("stats") or {}
            for stat in container.get("stat") or []:
                key = (stat.get("statKey") or {}).get("key")
                data = stat.get("data") or []
                if key and data:
                    target[key] = data[-1]
    return values


def _as_int(value: Optional[float]) -> Optional[int]:
    return int(value) if value is not None else None


def _seconds_to_ms(value: Optional[float]) -> Optional[int]:
    if value is None or value <= 0:
        return None
    return int(value) * 1000
