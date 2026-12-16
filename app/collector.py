"""Runs one collection and turns API data into VCF Operations objects.

Each section is isolated. A failure in one section is reported on the platform
object and does not cost the data from the others.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime
from datetime import timezone
from typing import Any
from typing import Callable
from typing import Dict
from typing import Iterable
from typing import List
from typing import Optional
from typing import Sequence

from aria.ops.event import Criticality
from aria.ops.object import Identifier
from aria.ops.object import Object
from aria.ops.result import CollectResult
from constants import ADAPTER_KIND
from constants import ALARM_SEVERITIES
from constants import ANOMALY_TYPES
from constants import BACKUP_CODES
from constants import CONNECTION_CODES
from constants import HEALTH_CODES
from constants import MAX_FORWARDED_ALARMS
from constants import MAX_PROPERTY_CHARS
from constants import MS_PER_DAY
from constants import MS_PER_HOUR
from constants import OBJ_FEATURE
from constants import OBJ_NODE
from constants import OBJ_PLATFORM
from constants import OBJ_POLICY
from constants import OBJ_RULE
from constants import OBJ_SERVICE
from constants import OBJ_SITE
from constants import SITE_CLUSTER_CODES
from http_client import ApiClient
from http_client import ApiError
from http_client import TlsConfig
from http_client import tls_config_from_adapter
from nsx_client import NsxClient
from rule_collector import RuleCollector
from rule_collector import UNASSIGNED_SITE
from rule_model import Evaluation
from rule_model import policy_path_of
from rule_model import Rollup
from rule_model import Rule
from rule_model import RuleReport
from settings import Settings
from ssp_client import SspClient
from ssp_client import to_float

logger = logging.getLogger(__name__)

NODE_KEYS = {
    "ssp_node.avg_cpu_usage_pct": "usage|cpu_pct",
    "ssp_node.avg_mem_usage_pct": "usage|memory_pct",
    "ssp_node.avg_disk_usage_pct": "usage|disk_pct",
}
CLUSTER_KEYS = {
    "ssp_cluster.avg_cpu_usage_pct": "cluster_metrics|cpu_pct",
    "ssp_cluster.avg_mem_usage_pct": "cluster_metrics|memory_pct",
    "ssp_cluster.avg_disk_usage_pct": "cluster_metrics|disk_pct",
}
ALARM_CRITICALITY = {
    "CRITICAL": Criticality.CRITICAL,
    "HIGH": Criticality.IMMEDIATE,
    "MEDIUM": Criticality.WARNING,
}
INFORMATIONAL_ONLY = ("NOT_DEPLOYED", "NOT_READY_TO_DEPLOY")
RULE_ANALYSIS_FEATURE = "RULE_ANALYSIS"


def _pct(used: Any, total: Any) -> Optional[float]:
    used_value, total_value = to_float(used), to_float(total)
    if used_value is None or not total_value:
        return None
    return round(100.0 * used_value / total_value, 2)


def _join(values: Iterable[Any]) -> str:
    return ", ".join(str(value) for value in values)[:MAX_PROPERTY_CHARS]


def _iso(epoch_ms: Optional[int]) -> Optional[str]:
    if not epoch_ms:
        return None
    moment = datetime.fromtimestamp(epoch_ms / 1000, tz=timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _metric(target: Object, key: str, value: Any) -> None:
    number = to_float(value)
    if number is not None:
        target.with_metric(key, number)


def _prop(target: Object, key: str, value: Any) -> None:
    if value is None or value == "":
        return
    if isinstance(value, bool):
        value = "true" if value else "false"
    if isinstance(value, str):
        value = value[:MAX_PROPERTY_CHARS]
    target.with_property(key, value)


def _emit_resources(target: Object, data: Dict[str, Any]) -> None:
    cpu = data.get("cpu") or []
    for index, key in enumerate(("cpu|used_cores_1m", "cpu|used_cores_5m", "cpu|used_cores_15m")):
        if index < len(cpu):
            _metric(target, key, cpu[index])
    _metric(target, "cpu|allocated_cores", data.get("allocated_cpu"))
    if len(cpu) > 1:
        _metric(target, "cpu|utilization_pct", _pct(cpu[1], data.get("allocated_cpu")))
    _metric(target, "memory|used_gb", data.get("memory"))
    _metric(target, "memory|allocated_gb", data.get("allocated_memory"))
    _metric(target, "memory|utilization_pct", _pct(data.get("memory"), data.get("allocated_memory")))
    _metric(target, "storage|used_gb", data.get("storage"))
    _metric(target, "storage|allocated_gb", data.get("allocated_storage"))
    _metric(target, "storage|utilization_pct", _pct(data.get("storage"), data.get("allocated_storage")))


def _emit_rollup(target: Object, rollup: Rollup) -> None:
    _metric(target, "rules|total", rollup.total)
    _metric(target, "rules|active", rollup.active)
    _metric(target, "rules|unused", rollup.unused)
    _metric(target, "rules|never_hit", rollup.never_hit)
    _metric(target, "rules|stale", rollup.stale)
    _metric(target, "rules|unused_pct", rollup.unused_pct)
    _metric(target, "rules|new", rollup.new)
    _metric(target, "rules|disabled", rollup.disabled)
    _metric(target, "rules|exempt", rollup.exempt)
    _metric(target, "rules|unknown", rollup.unknown)
    _metric(target, "rules|hits_total", rollup.hits_total)
    _metric(target, "rules|hits_delta", rollup.hits_delta)


class Collection:
    def __init__(
        self,
        settings: Settings,
        ssp: SspClient,
        tls: TlsConfig,
        suite_client: Any,
        now_ms: int,
        nsx_factory: Optional[Callable[[str], NsxClient]] = None,
    ) -> None:
        self.settings = settings
        self.ssp = ssp
        self.tls = tls
        self.suite_client = suite_client
        self.now_ms = now_ms
        self.result = CollectResult()
        self.errors: List[str] = []
        self.sites: Dict[str, Object] = {}
        self.site_payloads: List[Dict[str, Any]] = []
        self.rule_analysis_deployed: Optional[bool] = None
        self.sites_loaded = False
        self.nsx_factory = nsx_factory or self._default_nsx_client
        self.platform = self.result.object(
            ADAPTER_KIND,
            OBJ_PLATFORM,
            settings.ssp_host,
            identifiers=[Identifier("platform_id", settings.platform_id)],
        )

    def run(self) -> CollectResult:
        started = time.time()
        if self._collect_platform():
            self._section("features", self._collect_features)
            self._section("services", self._collect_services)
            self._section("nodes", self._collect_nodes)
            self._section("cluster metrics", self._collect_cluster_metrics)
            self._section("alarms", self._collect_alarms)
            self._section("backup", self._collect_backup)
            self._section("licensing", self._collect_licenses)
            self._section("sites", self._collect_sites)
            self._section("rule analysis", self._collect_rule_analysis)
            self._section("rules", self._collect_rules)
        _metric(self.platform, "collection|duration_s", round(time.time() - started, 2))
        _metric(self.platform, "collection|sections_failed", len(self.errors))
        self.platform.with_property("collection|errors", _join(self.errors) or "none")
        return self.result

    def _section(self, name: str, step: Callable[[], None]) -> None:
        try:
            step()
        except ApiError as error:
            logger.warning("Section %s failed: %s", name, error)
            self.errors.append(f"{name}: {error.summary()}")
        except Exception as error:  # A bad payload must not cost other sections.
            logger.exception("Section %s failed", name)
            self.errors.append(f"{name}: {type(error).__name__}: {error}"[:300])

    # ---------------------------------------------------------------- platform
    def _collect_platform(self) -> bool:
        try:
            status = self.ssp.platform_status()
        except ApiError as error:
            # The object is still emitted so the unreachable alert can fire.
            logger.error("SSP API unreachable: %s", error)
            # Platform state stays unset: an unreachable API is not proof SSP is down.
            _metric(self.platform, "health|api_reachable", 0)
            self.platform.with_property("health|api_error", error.summary())
            self.platform.with_property("health|platform_status", "UNREACHABLE")
            self.errors.append(f"platform: {error.summary()}")
            return False

        target = self.platform
        _metric(target, "health|api_reachable", 1)
        target.with_property("health|api_error", "none")
        health = status.get("health")
        _metric(target, "health|platform_state", HEALTH_CODES.get(str(health)))
        _prop(target, "health|platform_status", health)
        _emit_resources(target, status)

        network = status.get("network_data_flow") or {}
        for key in ("transmit", "receive", "total"):
            _metric(target, f"network|{key}", network.get(key))

        desired = status.get("desired_state") or {}
        realized = status.get("realized_state") or {}
        _metric(target, "capacity|node_count", status.get("node_count"))
        _metric(target, "capacity|workers_desired", desired.get("worker_node_replica"))
        _metric(target, "capacity|workers_realized", realized.get("worker_node_replica"))
        _metric(target, "capacity|controllers_desired", desired.get("controller_node_replica"))
        _metric(target, "capacity|controllers_realized", realized.get("controller_node_replica"))

        transition = realized.get("form_factor_transition") or {}
        for key, field in (
            ("config|cluster_id", "cluster_id"),
            ("config|cluster_name", "cluster_name"),
            ("config|product_version", "product_version"),
            ("config|k8s_version", "k8s_version"),
            ("config|ingress_url", "ingress_url"),
            ("config|message_bus_endpoint", "message_bus_endpoint"),
        ):
            _prop(target, key, status.get(field))
        _prop(target, "config|form_factor", desired.get("form_factor") or status.get("form_factor"))
        _prop(target, "config|form_factor_realized", realized.get("form_factor"))
        _prop(target, "config|form_factor_transition", transition.get("phase") or "NONE")
        return True

    def _collect_features(self) -> None:
        payload = self.ssp.feature_health()
        counts = {"up": 0, "degraded": 0, "down": 0}
        features = payload.get("features") or []
        self.rule_analysis_deployed = any(
            feature.get("name") == RULE_ANALYSIS_FEATURE
            and feature.get("status") not in INFORMATIONAL_ONLY
            for feature in features
        )
        for feature in features:
            name = str(feature.get("name"))
            target = self.result.object(
                ADAPTER_KIND,
                OBJ_FEATURE,
                name,
                identifiers=[
                    Identifier("platform_id", self.settings.platform_id),
                    Identifier("feature_name", name),
                ],
            )
            self.platform.add_child(target)

            status = str(feature.get("status"))
            code = HEALTH_CODES.get(status)
            _metric(target, "status|state", code)
            _prop(target, "status|text", status)
            if code is not None:
                counts[_bucket(code)] += 1

            services = feature.get("services") or []
            service_counts = {"up": 0, "degraded": 0, "down": 0}
            not_up = []
            ready = 0
            total = 0
            for service in services:
                service_code = HEALTH_CODES.get(str(service.get("status")), 0)
                service_counts[_bucket(service_code)] += 1
                if service_code != 100:
                    not_up.append(service.get("name"))
                for component in service.get("components") or []:
                    ready += int(component.get("ready_replica") or 0)
                    total += int(component.get("total_replica") or 0)
            _metric(target, "services|total", len(services))
            for key, value in service_counts.items():
                _metric(target, f"services|{key}", value)
            _prop(target, "services|not_up", _join(not_up) or "none")
            _metric(target, "replicas|ready", ready)
            _metric(target, "replicas|total", total)
            _metric(target, "replicas|ready_pct", _pct(ready, total))

        _metric(self.platform, "features|total", len(features))
        for key, value in counts.items():
            _metric(self.platform, f"features|{key}", value)

    def _collect_services(self) -> None:
        payload = self.ssp.services_status()
        counts = {"up": 0, "degraded": 0, "down": 0}
        services = payload.get("data") or []
        for service in services:
            name = str(service.get("service_name"))
            target = self.result.object(
                ADAPTER_KIND,
                OBJ_SERVICE,
                name,
                identifiers=[
                    Identifier("platform_id", self.settings.platform_id),
                    Identifier("service_name", name),
                ],
            )
            self.platform.add_child(target)
            health = str(service.get("health"))
            code = HEALTH_CODES.get(health)
            _metric(target, "status|state", code)
            _prop(target, "status|text", health)
            if code is not None:
                counts[_bucket(code)] += 1
            _emit_resources(target, service)

        _metric(self.platform, "services|total", len(services))
        for key, value in counts.items():
            _metric(self.platform, f"services|{key}", value)
        messaging = payload.get("messaging_service") or {}
        for key in ("byte_in_rate", "byte_out_rate", "request_rate"):
            _metric(self.platform, f"messaging|{key}", messaging.get(key))

    def _collect_nodes(self) -> None:
        for node in self.ssp.latest_time_series("SspNode", list(NODE_KEYS), self.now_ms):
            node_id = node["resource_id"] or node["display_name"]
            target = self.result.object(
                ADAPTER_KIND,
                OBJ_NODE,
                node["display_name"] or node_id,
                identifiers=[
                    Identifier("platform_id", self.settings.platform_id),
                    Identifier("node_id", node_id),
                ],
            )
            self.platform.add_child(target)
            for key, metric in NODE_KEYS.items():
                _metric(target, metric, node["values"].get(key))

    def _collect_cluster_metrics(self) -> None:
        resources = self.ssp.latest_time_series(
            "SspCluster", list(CLUSTER_KEYS), self.now_ms
        )
        if resources:
            for key, metric in CLUSTER_KEYS.items():
                _metric(self.platform, metric, resources[0]["values"].get(key))

    def _collect_alarms(self) -> None:
        alarms = self.ssp.open_alarms()
        counts = {severity: 0 for severity in ALARM_SEVERITIES}
        for alarm in alarms:
            severity = str(alarm.get("severity"))
            if severity in counts:
                counts[severity] += 1
        _metric(self.platform, "alarms|open_total", len(alarms))
        for severity, count in counts.items():
            _metric(self.platform, f"alarms|open_{severity.lower()}", count)
        if self.settings.forward_alarms:
            self._forward_alarms(alarms)

    def _forward_alarms(self, alarms: Sequence[Dict[str, Any]]) -> None:
        ranked = sorted(
            (alarm for alarm in alarms if alarm.get("severity") in ALARM_CRITICALITY),
            key=lambda alarm: ALARM_SEVERITIES.index(alarm["severity"]),
        )
        seen = set()
        for alarm in ranked:
            feature = alarm.get("feature_display_name") or alarm.get("feature_name")
            message = (
                f"SSP alarm [{alarm['severity']}] {feature}: "
                f"{alarm.get('summary') or alarm.get('event_type_display_name')}"
            )
            if message in seen:
                continue
            seen.add(message)
            self.platform.with_event(
                message=message,
                criticality=ALARM_CRITICALITY[alarm["severity"]],
                auto_cancel=True,
            )
            if len(seen) >= MAX_FORWARDED_ALARMS:
                break

    def _collect_backup(self) -> None:
        latest = self.ssp.latest_backup()
        if latest:
            status = str(latest.get("status"))
            _prop(self.platform, "backup|last_status", status)
            _metric(self.platform, "backup|last_state", BACKUP_CODES.get(status))
        else:
            _prop(self.platform, "backup|last_status", "NONE")

        success = self.ssp.latest_backup("SUCCESS")
        finished = (success or {}).get("backup_end_time")
        _metric(self.platform, "backup|has_success", 1 if finished else 0)
        if finished:
            hours = (self.now_ms - int(finished)) / MS_PER_HOUR
            _metric(self.platform, "backup|hours_since_success", round(max(hours, 0), 2))
            _prop(self.platform, "backup|last_success_time", _iso(int(finished)))

    def _collect_licenses(self) -> None:
        licenses = self.ssp.licenses()
        _metric(self.platform, "license|count", len(licenses))
        expiries = [
            int(item["expiration_date"])
            for item in licenses
            if item.get("expiration_date")
        ]
        if expiries:
            earliest = min(expiries)
            _metric(
                self.platform,
                "license|days_to_expiry",
                round((earliest - self.now_ms) / MS_PER_DAY, 1),
            )
            _prop(self.platform, "license|earliest_expiry", _iso(earliest))

    # ------------------------------------------------------------------- sites
    def _collect_sites(self) -> None:
        self.site_payloads = [
            site
            for site in self.ssp.sites()
            if site.get("site_type", "NSX_MANAGER") == "NSX_MANAGER"
        ]
        self.sites_loaded = True
        for site in self.site_payloads:
            site_id = str(site.get("id"))
            target = self._site_object(site_id, site.get("site_name") or site_id)
            status = site.get("status") or {}
            connection = status.get("connection_status")
            cluster = status.get("cluster_status")
            _metric(target, "status|connection_state", CONNECTION_CODES.get(str(connection)))
            _metric(target, "status|cluster_state", SITE_CLUSTER_CODES.get(str(cluster)))
            _prop(target, "status|connection_status", connection)
            _prop(target, "status|cluster_status", cluster)
            for key, field in (
                ("status|infra_agent_up", "infrastructure_sync_agent_status"),
                ("status|inventory_agent_up", "inventory_sync_agent_status"),
            ):
                state = (status.get(field) or {}).get("status")
                if state:
                    _metric(target, key, 1 if state == "UP" else 0)

            failed = [
                condition.get("name")
                for condition in status.get("conditions") or []
                if condition.get("state") == "FAIL"
            ]
            _metric(target, "status|failed_conditions", len(failed))
            _prop(target, "status|failed_condition_names", _join(failed) or "none")

            connection_info = site.get("site_connection_info") or {}
            _prop(target, "config|site_name", site.get("site_name"))
            _prop(target, "config|site_type", site.get("site_type"))
            _prop(target, "config|nsx_version", status.get("nsx_version"))
            _prop(target, "config|hostname", connection_info.get("hostname"))
            _prop(target, "config|nsx_cluster_id", status.get("nsx_cluster_id"))

    def _site_object(self, site_id: str, name: str) -> Object:
        target = self.sites.get(site_id)
        if target is None:
            target = self.result.object(
                ADAPTER_KIND,
                OBJ_SITE,
                name,
                identifiers=[
                    Identifier("platform_id", self.settings.platform_id),
                    Identifier("site_id", site_id),
                ],
            )
            self.platform.add_child(target)
            self.sites[site_id] = target
        return target

    def _collect_rule_analysis(self) -> None:
        if self.rule_analysis_deployed is False:
            return  # Not activated on this SSP, which is not a fault.
        for site in self.site_payloads:
            site_id = str(site.get("id"))
            summary = self.ssp.rule_analysis_summary(site_id)
            if summary:
                self._emit_rule_analysis(self.sites[site_id], summary)

    def _emit_rule_analysis(self, target: Object, summary: Dict[str, Any]) -> None:
        latest = summary.get("latest_active_config_analysis_activity_summary") or {}
        counts = {
            str(item.get("anomaly_type")): int(item.get("count") or 0)
            for item in latest.get("anomalies_summary") or []
        }
        for anomaly in ANOMALY_TYPES:
            _metric(target, f"analysis|{anomaly.lower()}", counts.get(anomaly, 0))
        _metric(target, "analysis|anomalies_total", sum(counts.values()))
        _metric(target, "analysis|rules_analyzed", latest.get("rules_analyzed_count"))
        _metric(target, "analysis|rules_ignored", latest.get("rules_ignored_count"))
        if latest.get("is_stale") is not None:
            _metric(target, "analysis|report_is_stale", 1 if latest.get("is_stale") else 0)
        finished = latest.get("end_time")
        if finished:
            hours = (self.now_ms - int(finished)) / MS_PER_HOUR
            _metric(target, "analysis|age_hours", round(max(hours, 0), 2))
        _prop(target, "analysis|last_status", latest.get("status"))
        _prop(target, "analysis|failure_reason", latest.get("failure_reason"))

    # ------------------------------------------------------------------- rules
    def _default_nsx_client(self, host: str) -> NsxClient:
        return NsxClient(
            ApiClient(
                f"https://{host}",
                self.settings.nsx_username or "",
                self.settings.nsx_password or "",
                self.tls,
                timeout=self.settings.http_timeout,
            )
        )

    def _map_nsx_managers(self) -> Dict[str, NsxClient]:
        """Pairs each configured NSX Manager with its onboarded site."""
        clients: Dict[str, NsxClient] = {}
        if not self.settings.nsx_enabled:
            return clients
        lookup: Dict[str, str] = {}
        for site in self.site_payloads:
            site_id = str(site.get("id"))
            info = site.get("site_connection_info") or {}
            names = [
                info.get("hostname"),
                site.get("manager_hostname"),
                site.get("virtual_ip"),
            ]
            names.extend(info.get("host_addresses") or [])
            names.extend(site.get("cluster_manager_ips") or [])
            for name in names:
                if name:
                    lookup[str(name).lower()] = site_id

        for manager in self.settings.nsx_managers:
            site_id = lookup.get(manager.lower())
            if site_id is None and len(self.site_payloads) == 1:
                site_id = str(self.site_payloads[0].get("id"))
            if site_id is None:
                self.errors.append(
                    f"rules: NSX Manager {manager} matches no site onboarded to SSP"
                )
                continue
            clients[site_id] = self.nsx_factory(manager)
        return clients

    def _collect_rules(self) -> None:
        if not self.sites_loaded:
            # Rule identity includes the site, so guessing would create new objects.
            self.errors.append("rules: skipped because the site list is unavailable")
            return
        aliases = {
            str((site.get("status") or {}).get("nsx_cluster_id")): str(site.get("id"))
            for site in self.site_payloads
        }
        collector = RuleCollector(
            self.settings,
            self.ssp,
            self._map_nsx_managers(),
            [str(site.get("id")) for site in self.site_payloads],
            self.suite_client,
            self.now_ms,
            rule_analysis_enabled=self.rule_analysis_deployed is not False,
            site_aliases=aliases,
        )
        report = collector.run()
        self._emit_rules(report)
        self.errors.extend(f"rules: {message}" for message in report.errors)

    def _emit_rules(self, report: RuleReport) -> None:
        tracking = report.tracking_ok
        policy_objects: Dict[Any, Object] = {}

        for site_id, rollup in report.sites.items():
            if site_id not in self.sites:
                self._site_object(site_id, site_id)
            if tracking:
                _emit_rollup(self.sites[site_id], rollup)

        for (site_id, policy_path), rollup in report.policies.items():
            target = self._policy_object(site_id, policy_path, report)
            policy_objects[(site_id, policy_path)] = target
            self.sites[site_id].add_child(target)
            if tracking:
                _emit_rollup(target, rollup)

        for rule in report.rules:
            parent = policy_objects[(rule.site_id, rule.policy_path)]
            target = self._rule_object(rule)
            parent.add_child(target)
            self._emit_rule(target, rule, report.evaluations.get((rule.site_id, rule.path)))

        platform = self.platform
        if tracking:
            _emit_rollup(platform, report.platform)
        _metric(platform, "rules|tracking_ok", 1 if tracking else 0)
        _metric(platform, "rules|coverage_complete", 1 if report.coverage_complete else 0)
        _metric(platform, "rules|truncated", report.truncated)
        _prop(platform, "rules|hit_source", report.hit_source)
        _prop(platform, "rules|inventory_source", report.inventory_source or "NONE")
        _prop(platform, "rules|metric_keys", _join(report.metric_keys))
        platform.with_property(
            "rules|unused_threshold_days", self.settings.unused_threshold_days
        )

    def _policy_object(
        self, site_id: str, policy_path: str, report: RuleReport
    ) -> Object:
        meta = report.policy_meta.get((site_id, policy_path), {})
        name = str(meta.get("name") or policy_path.rsplit("/", 1)[-1])
        target = self.result.object(
            ADAPTER_KIND,
            OBJ_POLICY,
            name,
            identifiers=[
                Identifier("platform_id", self.settings.platform_id),
                Identifier("site_id", site_id),
                Identifier("path", policy_path),
            ],
        )
        _prop(target, "config|path", policy_path)
        _prop(target, "config|category", meta.get("category"))
        if meta.get("sequence_number") is not None:
            target.with_property("config|sequence_number", meta["sequence_number"])
        _prop(target, "config|system_owned", meta.get("system_owned"))
        return target

    def _rule_object(self, rule: Rule) -> Object:
        return self.result.object(
            ADAPTER_KIND,
            OBJ_RULE,
            rule.name,
            identifiers=[
                Identifier("platform_id", self.settings.platform_id),
                Identifier("site_id", rule.site_id),
                Identifier("path", rule.path),
            ],
        )

    def _emit_rule(
        self, target: Object, rule: Rule, evaluation: Optional[Evaluation]
    ) -> None:
        _metric(target, "hits|total", rule.hits)
        _metric(target, "hits|sessions", rule.sessions)
        _metric(target, "hits|packets", rule.packets)
        _metric(target, "hits|bytes", rule.bytes)
        _metric(target, "hits|popularity_index", rule.popularity)
        _prop(target, "hits|evidence", rule.hit_evidence)

        if rule.rule_id is not None:
            target.with_property("config|rule_id", rule.rule_id)
        _prop(target, "config|path", rule.path)
        _prop(target, "config|policy_name", rule.policy_name or rule.policy_path.rsplit("/", 1)[-1])
        _prop(target, "config|action", rule.action)
        _prop(target, "config|direction", rule.direction)
        _prop(target, "config|ip_protocol", rule.ip_protocol)
        _prop(target, "config|source_groups", _join(rule.source_groups))
        _prop(target, "config|destination_groups", _join(rule.destination_groups))
        _prop(target, "config|services", _join(rule.services))
        _prop(target, "config|scope", _join(rule.scope))
        _prop(target, "config|disabled", rule.disabled)
        _prop(target, "config|logged", rule.logged)
        _prop(target, "config|notes", rule.notes)
        _prop(target, "config|is_default", rule.is_default)
        _prop(target, "config|inventory_source", rule.inventory_source)
        _prop(target, "config|created", _iso(rule.create_ms))
        _prop(target, "config|last_modified", _iso(rule.modified_ms))
        _prop(target, "config|last_modified_user", rule.modified_user)

        if evaluation is None:
            return  # Tracking is unavailable, so stored state is left untouched.
        _metric(target, "hits|delta", evaluation.hits_delta)
        _metric(target, "usage|is_unused", 1 if evaluation.is_unused else 0)
        _metric(target, "usage|days_since_last_hit", _round(evaluation.days_since_last_hit))
        _metric(target, "usage|age_days", evaluation.age_days)
        _metric(target, "tracking|first_seen_epoch_s", evaluation.first_seen_ms // 1000)
        _metric(
            target,
            "tracking|last_hit_epoch_s",
            (evaluation.last_hit_ms or 0) // 1000,
        )
        _prop(target, "usage|state", evaluation.state)
        _prop(target, "usage|last_hit_time", _iso(evaluation.last_hit_ms) or "never observed")
        _prop(target, "usage|last_hit_confidence", evaluation.confidence)
        _prop(target, "hits|counter_reset", evaluation.counter_reset)


def _bucket(code: int) -> str:
    if code >= 100:
        return "up"
    return "degraded" if code > 0 else "down"


def _round(value: Optional[float]) -> Optional[float]:
    return round(value, 2) if value is not None else None


def build_ssp_client(settings: Settings, tls: TlsConfig) -> SspClient:
    return SspClient(
        ApiClient(
            f"https://{settings.ssp_host}:{settings.ssp_port}",
            settings.ssp_username,
            settings.ssp_password,
            tls,
            timeout=settings.http_timeout,
        )
    )


def run_collection(adapter_instance: Any, now_ms: Optional[int] = None) -> CollectResult:
    settings = Settings.from_adapter_instance(adapter_instance)
    tls = tls_config_from_adapter(adapter_instance, settings.validate_certificates)
    ssp = build_ssp_client(settings, tls)
    try:
        return Collection(
            settings,
            ssp,
            tls,
            adapter_instance.get_suite_api_client(),
            now_ms if now_ms is not None else int(time.time() * 1000),
        ).run()
    finally:
        ssp.api.close()


__all__ = ["run_collection", "build_ssp_client", "policy_path_of", "UNASSIGNED_SITE"]
