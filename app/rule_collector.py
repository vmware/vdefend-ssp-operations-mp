"""Builds the rule inventory, attaches hit counters, and evaluates usage."""
from __future__ import annotations

import logging
from typing import Any
from typing import Dict
from typing import Iterable
from typing import List
from typing import Mapping
from typing import Optional
from typing import Set
from typing import Tuple

from constants import EVIDENCE_INFERRED
from constants import EVIDENCE_NONE
from constants import EVIDENCE_NSX
from constants import EVIDENCE_SSP
from constants import HISTORY_WINDOW_DAYS
from constants import HIT_NSX
from constants import HIT_SSP
from constants import INV_METRICS_ONLY
from constants import INV_NSX
from constants import INV_RULE_ANALYSIS
from constants import MAX_KEYS_PER_QUERY
from constants import MS_PER_DAY
from constants import RULE_HITS_KEY
from constants import RULE_KEY_PREFIX
from constants import RULE_OBJ_DISTRIBUTED
from constants import RULE_RESOURCE
from http_client import ApiError
from nsx_client import NsxClient
from rule_model import evaluate
from rule_model import last_hit_from_series
from rule_model import policy_path_of
from rule_model import PriorState
from rule_model import Rollup
from rule_model import Rule
from rule_model import RuleReport
from settings import Settings
from ssp_client import SspClient
from ssp_client import to_float
from state_store import load_prior_states
from state_store import StateReadError

logger = logging.getLogger(__name__)

UNASSIGNED_SITE = "unassigned"
RuleKey = Tuple[str, str]

# Maps a metric key suffix to the Rule field it fills.
METRIC_FIELDS = (("hits", "hits"), ("session", "sessions"), ("packet", "packets"), ("byte", "bytes"))


def rule_from_payload(
    payload: Dict[str, Any],
    site_id: str,
    source: str,
    policy_name: str = "",
) -> Optional[Rule]:
    """Maps an NSX rule to a Rule. Rule Analysis returns the same fields."""
    path = payload.get("path")
    if not path or payload.get("marked_for_delete"):
        return None
    return Rule(
        site_id=site_id,
        path=path,
        name=payload.get("display_name") or payload.get("id") or path,
        policy_path=payload.get("parent_path") or policy_path_of(path),
        policy_name=policy_name or payload.get("policy_name") or "",
        rule_id=payload.get("rule_id"),
        action=payload.get("action") or "",
        direction=payload.get("direction") or "",
        ip_protocol=payload.get("ip_protocol") or "",
        disabled=bool(payload.get("disabled")),
        logged=bool(payload.get("logged")),
        system_owned=bool(payload.get("_system_owned")),
        is_default=bool(payload.get("is_default")),
        is_ignored=bool(payload.get("is_ignored")),
        source_groups=payload.get("source_groups") or (),
        destination_groups=payload.get("destination_groups") or (),
        services=payload.get("services") or (),
        scope=payload.get("scope") or (),
        notes=payload.get("notes") or "",
        sequence_number=payload.get("sequence_number"),
        create_ms=payload.get("_create_time"),
        modified_ms=payload.get("_last_modified_time"),
        modified_user=payload.get("_last_modified_user") or "",
        inventory_source=source,
    )


def is_dfw_path(path: str) -> bool:
    return "/security-policies/" in (path or "") and "/rules/" in (path or "")


class RuleCollector:
    def __init__(
        self,
        settings: Settings,
        ssp: SspClient,
        nsx_by_site: Mapping[str, NsxClient],
        site_ids: Iterable[str],
        suite_client: Any,
        now_ms: int,
        rule_analysis_enabled: bool = True,
        site_aliases: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.settings = settings
        self.ssp = ssp
        self.nsx_by_site = dict(nsx_by_site)
        self.site_ids = list(site_ids)
        self.suite_client = suite_client
        self.now_ms = now_ms
        self.rule_analysis_enabled = rule_analysis_enabled
        self.site_aliases = dict(site_aliases or {})
        self.hits_have_history = False
        self.metric_sites: Set[str] = set()
        self.sites_by_path: Dict[str, List[str]] = {}
        self.report = RuleReport()
        self.rules: Dict[RuleKey, Rule] = {}
        self.policies_by_site: Dict[str, List[Dict[str, Any]]] = {}

    def run(self) -> RuleReport:
        complete = self._load_inventory()
        for site_id, path in self.rules:
            self.sites_by_path.setdefault(path, []).append(site_id)
        counters_found = self._load_counters()
        every_rule_counted = all(
            rule.hits is not None or rule.disabled for rule in self.rules.values()
        )
        self.report.coverage_complete = (
            complete and counters_found and every_rule_counted
        )
        self._apply_limit()
        self._evaluate()
        return self.report

    # --------------------------------------------------------------- inventory
    def _load_inventory(self) -> bool:
        """Returns True when every onboarded site has a full rule inventory."""
        complete = bool(self.site_ids)
        sources = set()
        for site_id in self.site_ids:
            client = self.nsx_by_site.get(site_id)
            if client is not None and self._load_from_nsx(site_id, client):
                sources.add(INV_NSX)
            elif self._load_from_rule_analysis(site_id):
                sources.add(INV_RULE_ANALYSIS)
            else:
                complete = False
        self.report.inventory_source = "+".join(sorted(sources))
        return complete

    def _load_from_nsx(self, site_id: str, client: NsxClient) -> bool:
        try:
            pairs = client.inventory()
        except ApiError as error:
            self._note(f"NSX inventory for site {site_id}: {error.summary()}")
            return False
        policies = []
        for policy, rules in pairs:
            policies.append(policy)
            self._remember_policy(site_id, policy)
            for payload in rules:
                rule = rule_from_payload(
                    payload, site_id, INV_NSX, policy.get("display_name") or ""
                )
                if rule is not None:
                    self.rules[(site_id, rule.path)] = rule
        self.policies_by_site[site_id] = policies
        return True

    def _load_from_rule_analysis(self, site_id: str) -> bool:
        if not self.rule_analysis_enabled:
            self._note(
                f"Site {site_id} has no rule inventory: Rule Analysis is not "
                "deployed on SSP and no NSX Manager is configured for the site"
            )
            return False
        try:
            payloads = self.ssp.rule_analysis_rules(site_id)
        except ApiError as error:
            self._note(f"Rule Analysis inventory for site {site_id}: {error.summary()}")
            return False
        loaded = 0
        for payload in payloads:
            rule = rule_from_payload(payload, site_id, INV_RULE_ANALYSIS)
            if rule is None or not is_dfw_path(rule.path):
                continue
            self.rules[(site_id, rule.path)] = rule
            self.report.policy_meta.setdefault(
                (site_id, rule.policy_path),
                {"name": rule.policy_name or rule.policy_path.rsplit("/", 1)[-1]},
            )
            loaded += 1
        if not loaded:
            self._note(f"Rule Analysis returned no rules for site {site_id}")
        return loaded > 0

    def _remember_policy(self, site_id: str, policy: Dict[str, Any]) -> None:
        path = policy.get("path")
        if path:
            self.report.policy_meta[(site_id, path)] = {
                "name": policy.get("display_name") or policy.get("id") or path,
                "category": policy.get("category") or "",
                "sequence_number": policy.get("sequence_number"),
                "system_owned": bool(policy.get("_system_owned")),
            }

    # ---------------------------------------------------------------- counters
    def _load_counters(self) -> bool:
        """Returns True when the counters are good enough to judge zero-hit rules."""
        source = self.settings.hit_source
        ssp_ok = False
        if source != HIT_NSX:
            ssp_ok = self._load_ssp_counters()
        nsx_ok = False
        if source != HIT_SSP and self.nsx_by_site:
            nsx_ok = self._load_nsx_counters()

        names = []
        if ssp_ok:
            names.append(EVIDENCE_SSP)
        if nsx_ok:
            names.append(EVIDENCE_NSX)
        self.report.hit_source = "+".join(names) or EVIDENCE_NONE

        for rule in self.rules.values():
            if rule.hits is None and rule.site_id in self.metric_sites:
                # The site reports metrics and this rule is absent, so its count
                # is inferred as zero rather than proven.
                rule.hits = 0
                rule.hit_evidence = EVIDENCE_INFERRED
        return ssp_ok or nsx_ok

    def _rule_metric_keys(self) -> List[str]:
        """Picks point-in-time rule keys that this SSP version reports."""
        try:
            info = self.ssp.metric_key_info(RULE_RESOURCE)
        except ApiError as error:
            self._note(f"Metric key discovery: {error.summary()}")
            return [RULE_HITS_KEY]
        self.hits_have_history = any(
            item.get("key") == RULE_HITS_KEY and item.get("is_time_series")
            for item in info
        )
        available = [
            item.get("key")
            for item in info
            if str(item.get("key", "")).startswith(RULE_KEY_PREFIX)
            and item.get("is_point_in_time", True)
            and item.get("value_type", "DOUBLE") != "STRING"
        ]
        extras: Dict[str, str] = {}
        for key in available:
            field = _field_for_key(key)
            if field is not None and field != "hits":
                extras.setdefault(field, key)  # One key per counter.
        return [RULE_HITS_KEY] + list(extras.values())[: MAX_KEYS_PER_QUERY - 1]

    def _load_ssp_counters(self) -> bool:
        keys = self._rule_metric_keys()
        self.report.metric_keys = keys
        try:
            rows_by_key = self.ssp.point_in_time(
                RULE_RESOURCE, keys, object_id=RULE_OBJ_DISTRIBUTED
            )
        except ApiError as error:
            self._note(f"SSP rule metrics: {error.summary()}")
            return False

        hit_rows = rows_by_key.get(RULE_HITS_KEY) or []
        if not hit_rows:
            # An empty result is not proof of zero hits on every rule.
            self._note("SSP rule metrics returned no rows")
            return False

        totals: Dict[str, Dict[RuleKey, Tuple[float, str]]] = {}
        for key, rows in rows_by_key.items():
            field = _field_for_key(key)
            if field is None:
                continue
            resolved = totals.setdefault(field, {})
            for (site_id, path), entry in _sum_rows(rows, self._default_site()).items():
                resolved[(self._resolve_site(site_id, path), path)] = entry

        self.metric_sites = {
            site_id for site_id, path in totals.get("hits", {}) if (site_id, path) in self.rules
        }
        if self.rules and not self.metric_sites:
            # A failed join would otherwise read as zero hits on every rule.
            self._note("SSP rule metrics match no rule in the inventory")
            return False
        for site_id in {rule_site for rule_site, _ in self.rules} - self.metric_sites:
            self._note(f"SSP rule metrics have no rows for site {site_id}")

        for field, resolved in totals.items():
            for (site_id, path), (value, name) in resolved.items():
                rule = self._rule_for_metric(site_id, path, name)
                if rule is None:
                    continue
                setattr(rule, field, int(value))
                if field == "hits":
                    rule.hit_evidence = EVIDENCE_SSP
        return True

    def _resolve_site(self, site_id: str, path: str) -> str:
        """Finds the inventory site for a metric row.

        The reference does not define whether a metric's site_id always equals
        the id in /ssp/sites, so an NSX cluster id, or a path unique to one site,
        is accepted too.
        """
        if (site_id, path) in self.rules:
            return site_id
        alias = self.site_aliases.get(site_id)
        if alias and (alias, path) in self.rules:
            return alias
        owners = self.sites_by_path.get(path) or []
        return owners[0] if len(owners) == 1 else site_id

    def _rule_for_metric(
        self, site_id: str, path: str, name: str
    ) -> Optional[Rule]:
        rule = self.rules.get((site_id, path))
        if rule is not None:
            return rule
        if not is_dfw_path(path):
            return None
        # Rules in the metrics but missing from the inventory stay visible.
        rule = Rule(
            site_id=site_id,
            path=path,
            name=name or path.rsplit("/", 1)[-1],
            policy_path=policy_path_of(path),
            inventory_source=INV_METRICS_ONLY,
        )
        self.rules[(site_id, path)] = rule
        return rule

    def _default_site(self) -> str:
        return self.site_ids[0] if len(self.site_ids) == 1 else UNASSIGNED_SITE

    def _load_nsx_counters(self) -> bool:
        any_ok = False
        for site_id, client in self.nsx_by_site.items():
            policies = self.policies_by_site.get(site_id)
            if policies is None:
                continue
            try:
                counters = client.statistics(policies)
            except ApiError as error:
                self._note(f"NSX statistics for site {site_id}: {error.summary()}")
                continue
            any_ok = True
            for path, stats in counters.items():
                rule = self.rules.get((site_id, path))
                if rule is None:
                    continue
                rule.popularity = stats.get("popularity_index")
                if rule.hit_evidence == EVIDENCE_SSP:
                    continue  # SSP metrics are the primary source.
                rule.hits = stats.get("hit_count", 0)
                rule.sessions = stats.get("session_count")
                rule.packets = stats.get("packet_count")
                rule.bytes = stats.get("byte_count")
                rule.hit_evidence = EVIDENCE_NSX
            # NSX lists zero-hit rules too, but a rule with no row was never
            # realized, so it is left with no evidence.
        return any_ok

    # -------------------------------------------------------------- evaluation
    def _apply_limit(self) -> None:
        limit = self.settings.max_rule_objects
        if len(self.rules) <= limit:
            return
        keys = sorted(self.rules)
        self.report.truncated = len(keys) - limit
        for key in keys[limit:]:
            del self.rules[key]
        self._note(
            f"Rule count exceeds the limit of {limit}, "
            f"{self.report.truncated} rules were not collected"
        )

    def _evaluate(self) -> None:
        priors = self._prior_states()
        self.report.tracking_ok = priors is not None
        history, window_start = self._history_for(priors or {}) if priors is not None else ({}, None)

        for key in sorted(self.rules):
            rule = self.rules[key]
            prior = priors.get(key) if priors is not None else None

            if (
                rule.hit_evidence == EVIDENCE_INFERRED
                and prior is not None
                and (prior.hits or 0) > 0
            ):
                # A rule that had hits and dropped out of the metrics has not
                # been reset, so its last known count carries forward.
                rule.hits = prior.hits

            evaluation = None
            if priors is not None:
                evaluation = evaluate(
                    rule,
                    prior,
                    self.now_ms,
                    self.settings.unused_threshold_days,
                    self.settings.new_rule_grace_days,
                    self.settings.exempt_regex,
                    history.get(key),
                    window_start if key in history else None,
                )
                self.report.evaluations[key] = evaluation

            self.report.rules.append(rule)
            self._rollup(rule, evaluation)

    def _rollup(self, rule: Rule, evaluation: Any) -> None:
        self.report.platform.add(rule, evaluation)
        self.report.sites.setdefault(rule.site_id, Rollup()).add(rule, evaluation)
        self.report.policies.setdefault(
            (rule.site_id, rule.policy_path), Rollup()
        ).add(rule, evaluation)

    def _prior_states(self) -> Optional[Dict[RuleKey, PriorState]]:
        try:
            return load_prior_states(self.suite_client, self.settings.platform_id)
        except StateReadError as error:
            self._note(f"Rule tracking skipped: {error}")
            return None

    def _history_for(
        self, priors: Mapping[RuleKey, PriorState]
    ) -> Tuple[Dict[RuleKey, Optional[int]], Optional[int]]:
        """Reads SSP history for rules with hits that have no tracked last hit."""
        needed = [
            key
            for key, rule in self.rules.items()
            if (rule.hits or 0) > 0
            and (key not in priors or priors[key].hits is None)
        ]
        if not needed or not self.hits_have_history:
            return {}, None

        window_start = self.now_ms - HISTORY_WINDOW_DAYS * MS_PER_DAY
        try:
            series = self.ssp.rule_hit_history(
                RULE_HITS_KEY, RULE_OBJ_DISTRIBUTED, window_start, self.now_ms
            )
        except ApiError as error:
            self._note(f"Rule hit history: {error.summary()}")
            return {}, None

        history: Dict[RuleKey, Optional[int]] = {}
        wanted = set(needed)
        for (site_id, path), points in series.items():
            key = (self._resolve_site(site_id or self._default_site(), path), path)
            if key in wanted and len(points) >= 2:
                history[key] = last_hit_from_series(points)
        return history, window_start

    def _note(self, message: str) -> None:
        logger.warning(message)
        self.report.errors.append(message)


def _field_for_key(key: Optional[str]) -> Optional[str]:
    suffix = str(key or "").rsplit(".", 1)[-1].lower()
    for token, field in METRIC_FIELDS:
        if token in suffix:
            return field
    return None


def _sum_rows(
    rows: Iterable[Dict[str, Any]], default_site: str
) -> Dict[RuleKey, Tuple[float, str]]:
    """Reduces rows to one value per rule.

    A distinct metric is per resource, site, node and object. The newest row per
    node is kept, then nodes are summed.
    """
    newest: Dict[Tuple[str, str, str], Tuple[int, float, str]] = {}
    for row in rows:
        path = row.get("resource_id")
        value = to_float(row.get("value"))
        if not path or value is None:
            continue
        site_id = row.get("site_id") or default_site
        node = row.get("node_id") or ""
        stamp = int(row.get("timestamp") or 0)
        key = (site_id, path, node)
        if key not in newest or stamp >= newest[key][0]:
            newest[key] = (stamp, value, row.get("display_name") or "")

    totals: Dict[RuleKey, Tuple[float, str]] = {}
    for (site_id, path, _), (_, value, name) in newest.items():
        current = totals.get((site_id, path), (0.0, name))
        totals[(site_id, path)] = (current[0] + value, name or current[1])
    return totals


__all__ = ["RuleCollector", "UNASSIGNED_SITE"]
