"""A mock of the SSP, NSX, and VCF Operations Suite APIs.

Request and response shapes follow the published references: the SSP public
OpenAPI 5.2.0, the SSP Metrics and Firewall Rule Analysis API references, the NSX
Policy API, and the Suite API. It proves the adapter's logic against those
contracts. It does not prove a live SSP behaves the same way, which is what
tools/ssp_probe.py is for.
"""
from __future__ import annotations

import base64
import threading
import uuid
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Tuple

from flask import Flask
from flask import jsonify
from flask import request
from werkzeug.serving import make_server

DAY = 86_400_000
SSP_USER = ("auditor", "ssp-pass")
NSX_USER = ("audit", "nsx-pass")
BASE_NOW = 1_790_000_000_000


@dataclass
class MockRule:
    site: str
    policy: str
    rule_id: str
    name: str
    hits: int = 0
    grow: int = 0  # Hits added per day by advance()
    created: int = 0
    modified: int = 0
    disabled: bool = False
    number: int = 0
    system_owned: bool = False

    @property
    def path(self) -> str:
        return (
            f"/infra/domains/default/security-policies/{self.policy}"
            f"/rules/{self.rule_id}"
        )


@dataclass
class World:
    now: int = BASE_NOW
    health: str = "UP"
    feature_status: Dict[str, str] = field(
        default_factory=lambda: {
            "RULE_ANALYSIS": "UP",
            "METRICS": "UP",
            "NDR": "UP",
            "INTELLIGENCE": "UP",
        }
    )
    service_health: Dict[str, str] = field(
        default_factory=lambda: {
            "MESSAGING": "UP",
            "ANALYTICS": "UP",
            "DATA_STORAGE": "UP",
            "PLATFORM_SERVICES": "UP",
        }
    )
    storage_used: float = 820.0
    sites: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    rules: List[MockRule] = field(default_factory=list)
    alarms: List[Dict[str, Any]] = field(default_factory=list)
    history: Dict[str, List[Tuple[int, float]]] = field(default_factory=dict)
    last_backup: Optional[Dict[str, Any]] = None
    backup_list_key: str = "result"
    licenses: List[Dict[str, Any]] = field(default_factory=list)
    fail: Dict[str, int] = field(default_factory=dict)  # Path substring to status
    flaky: Dict[str, int] = field(default_factory=dict)  # Path substring to failures left
    metrics_empty: bool = False
    metrics_prefix: str = ""
    omit_from_metrics: List[str] = field(default_factory=list)
    metric_site_ids: Dict[str, str] = field(default_factory=dict)  # Site id remapping
    metric_uses_uuids: bool = False
    calls: List[str] = field(default_factory=list)
    suite_down: bool = False
    resources: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    max_page: int = 100_000

    def advance(self, days: float) -> None:
        self.now += int(days * DAY)
        for rule in self.rules:
            rule.hits += int(rule.grow * days)

    def rule(self, rule_id: str) -> MockRule:
        return next(item for item in self.rules if item.rule_id == rule_id)

    def policies(self, site: str) -> Dict[str, List[MockRule]]:
        grouped: Dict[str, List[MockRule]] = {}
        for rule in self.rules:
            if rule.site == site:
                grouped.setdefault(rule.policy, []).append(rule)
        return grouped

    def ingest(self, collection: Dict[str, Any]) -> None:
        """Stores a collection the way VCF Operations would."""
        for item in collection.get("result", []):
            key = item["key"]
            if key["objectKind"] != "dfw_rule":
                continue
            identifiers = {i["key"]: i["value"] for i in key["identifiers"]}
            resource_id = str(
                uuid.uuid5(uuid.NAMESPACE_URL, repr(sorted(identifiers.items())))
            )
            record = self.resources.setdefault(
                resource_id, {"key": key, "identifiers": identifiers, "stats": {}}
            )
            for metric in item.get("metrics", []):
                record["stats"][metric["key"]] = metric["numberValue"]


def default_world() -> World:
    world = World()
    old = world.now - 200 * DAY
    world.rules = [
        MockRule("site-a", "app-tier", "web-allow", "Web Allow", 1000, 50, old, old, number=1001),
        MockRule("site-a", "app-tier", "never", "Legacy FTP", 0, 0, old, old, number=1002),
        MockRule("site-a", "app-tier", "stale", "Old Batch Job", 500, 0, old, old, number=1003),
        MockRule("site-a", "app-tier", "fresh", "Added Last Week", 0, 0, world.now - 5 * DAY, world.now - 5 * DAY, number=1004),
        MockRule("site-a", "app-tier", "off", "Disabled Rule", 0, 0, old, old, True, 1005),
        MockRule("site-a", "app-tier", "glass", "BREAKGLASS Admin", 0, 0, old, old, number=1006),
        MockRule("site-a", "app-tier", "edited", "Edited Recently", 0, 0, old, world.now - 3 * DAY, number=1007),
        MockRule("site-a", "default-layer3-section", "default-layer3-rule", "Default Layer3 Rule", 9000, 100, old, old, number=2, system_owned=True),
        MockRule("site-b", "west-app", "west-active", "West Active", 40, 10, old, old, number=3001),
        MockRule("site-b", "west-app", "west-never", "West Never", 0, 0, old, old, number=3002),
    ]
    world.history = {
        world.rule("stale").path: [(world.now - (30 - d) * DAY, 500.0) for d in range(30)],
        world.rule("web-allow").path: [
            (world.now - (30 - d) * DAY, 100.0 + d) for d in range(30)
        ],
    }
    world.alarms = [
        _alarm("a1", "CRITICAL", "Storage almost full"),
        _alarm("a2", "HIGH", "Kafka lag rising"),
        _alarm("a3", "HIGH", "Kafka lag rising"),
        _alarm("a4", "MEDIUM", "Certificate expires soon"),
        _alarm("a5", "INFORMATIONAL", "Upgrade available"),
    ]
    world.last_backup = {
        "id": "b1",
        "status": "SUCCESS",
        "backup_end_time": world.now - 6 * 3_600_000,
        "backup_type": "FULL_BACKUP",
    }
    world.licenses = [
        {"license_id": "L1", "expiration_date": world.now + 200 * DAY},
        {"license_id": "L2", "expiration_date": world.now + 45 * DAY},
    ]
    return world


def _alarm(alarm_id: str, severity: str, summary: str) -> Dict[str, Any]:
    return {
        "id": alarm_id,
        "severity": severity,
        "state": "OPEN",
        "summary": summary,
        "feature_name": "ssp",
        "feature_display_name": "Security Services Platform",
    }


def site_payload(site_id: str, name: str, hostname: str, connection: str = "HEALTHY") -> Dict[str, Any]:
    return {
        "id": site_id,
        "site_name": name,
        "site_type": "NSX_MANAGER",
        "site_connection_info": {"hostname": hostname, "connection_type": "DYNAMIC"},
        "cluster_manager_ips": ["192.0.2.9"],
        "virtual_ip": f"{site_id}.vip",
        "status": {
            "connection_status": connection,
            "cluster_status": "STABLE",
            "nsx_version": "9.1.1.0.24000000",
            "nsx_cluster_id": f"cluster-{site_id}",
            "infrastructure_sync_agent_status": {"status": "UP"},
            "inventory_sync_agent_status": {"status": "UP"},
            "conditions": [
                {"name": "ConnectionEstablished", "state": "PASS"},
                {"name": "CommonAgentReady", "state": "PASS"},
            ],
        },
    }


def _guard(world: World, path: str) -> Optional[Tuple[Any, int]]:
    world.calls.append(f"{request.method} {path}")
    for fragment, status in world.fail.items():
        if fragment in path:
            return jsonify({"error_code": status, "error_message": "injected failure"}), status
    for fragment, remaining in list(world.flaky.items()):
        if fragment in path and remaining > 0:
            world.flaky[fragment] = remaining - 1
            return jsonify({"error_message": "rate limited"}), 429
    return None


def _authorized(expected: Tuple[str, str]) -> bool:
    token = base64.b64encode(f"{expected[0]}:{expected[1]}".encode()).decode()
    return request.headers.get("Authorization") == f"Basic {token}"


def _page(items: List[Any], offset: int, size: int, cap: int) -> List[Any]:
    return items[offset : offset + min(size, cap)]


def create_ssp_app(world: World) -> Flask:
    app = Flask("mock-ssp")

    @app.before_request
    def checks() -> Any:
        if request.path.startswith("/suite-api"):
            return None
        if not _authorized(SSP_USER):
            return jsonify({"error_code": 401, "error_message": "Unauthorized"}), 401
        return _guard(world, request.path)

    @app.get("/ssp/cluster/monitor/platform/status")
    def platform_status() -> Any:
        return jsonify(
            {
                "health": world.health,
                "cpu": [10.0, 13.0, 12.0],
                "memory": 120.0,
                "storage": world.storage_used,
                "allocated_cpu": 65.0,
                "allocated_memory": 200.0,
                "allocated_storage": 1024.0,
                "cluster_id": "a1b2c3d4",
                "cluster_name": "ssp-cluster",
                "message_bus_endpoint": "messagebus.example.com:9092",
                "node_count": 8,
                "k8s_version": "1.30.1",
                "network_data_flow": {"transmit": 34.7, "receive": 24.2, "total": 58.9},
                "ingress_url": "ssp.example.com:443",
                "form_factor": "LARGE",
                "product_version": "5.2.0-0.0-25669670",
                "desired_state": {
                    "form_factor": "LARGE",
                    "controller_node_replica": 3,
                    "worker_node_replica": 5,
                },
                "realized_state": {
                    "form_factor": "LARGE",
                    "controller_node_replica": 3,
                    "worker_node_replica": 5,
                },
            }
        )

    @app.get("/ssp/cluster/monitor/feature/health")
    def feature_health() -> Any:
        features = []
        for name, status in world.feature_status.items():
            ready = 2 if status == "UP" else 1
            features.append(
                {
                    "name": name,
                    "status": status,
                    "services": [
                        {
                            "name": f"{name.lower()}-api",
                            "status": status if status in ("UP", "PARTIALLY_UP", "DOWN") else "UP",
                            "components": [
                                {
                                    "name": f"{name.lower()}-api",
                                    "status": "UP",
                                    "ready_replica": ready,
                                    "total_replica": 2,
                                }
                            ],
                        }
                    ],
                }
            )
        return jsonify({"status": world.health, "migration_in_progress": False, "features": features})

    @app.get("/ssp/cluster/monitor/services/status")
    def services_status() -> Any:
        data = [
            {
                "service_name": name,
                "health": health,
                "cpu": [1.0, 2.0, 1.5],
                "memory": 8.0,
                "storage": 100.5,
                "allocated_cpu": 8.0,
                "allocated_memory": 16.0,
                "allocated_storage": 200.0,
            }
            for name, health in world.service_health.items()
        ]
        return jsonify(
            {
                "data": data,
                "messaging_service": {"byte_in_rate": 3.5, "byte_out_rate": 24.8, "request_rate": 12.5},
            }
        )

    @app.get("/ssp/sites")
    def sites() -> Any:
        offset = int(request.args.get("offset", 0))
        size = int(request.args.get("page_size", 1000))
        items = list(world.sites.values())
        page = _page(items, offset, size, world.max_page)
        return jsonify({"sites": page, "total_result_count": len(items)})

    @app.post("/ssp/alarms")
    def alarms() -> Any:
        body = request.get_json(silent=True) or {}
        offset = int(body.get("offset", 0))
        size = int(body.get("page_size", 1000))
        items = [a for a in world.alarms if a["state"] in (body.get("states") or ["OPEN"])]
        page = _page(items, offset, size, world.max_page)
        return jsonify({"results": page, "total_result_count": len(items)})

    @app.get("/ssp/backup/status")
    def backups() -> Any:
        wanted = request.args.get("status")
        record = world.last_backup
        if record is None or (wanted and record["status"] != wanted):
            return jsonify({world.backup_list_key: []})
        return jsonify({world.backup_list_key: [record]})

    @app.get("/ssp/licensing-client/licenses")
    def licenses() -> Any:
        return jsonify({"results": world.licenses, "total_result_count": len(world.licenses)})

    def metrics_routes(prefix: str) -> None:
        def require_prefix() -> Optional[Tuple[Any, int]]:
            if prefix != world.metrics_prefix:
                return jsonify({"error_message": "Not Found"}), 404
            return None

        @app.get(f"{prefix}/metrics/key-info", endpoint=f"keys{prefix}")
        def key_info() -> Any:
            blocked = require_prefix()
            if blocked:
                return blocked
            return jsonify(
                {
                    "results": [
                        {
                            "key": "fw_rule_stats.hits",
                            "unit": "METRIC_COUNT",
                            "value_type": "DOUBLE",
                            "is_point_in_time": True,
                            "is_time_series": True,
                        },
                        {
                            "key": "fw_rule_stats.sessions",
                            "unit": "METRIC_COUNT",
                            "value_type": "DOUBLE",
                            "is_point_in_time": True,
                            "is_time_series": True,
                        },
                        {
                            "key": "fw_rule_stats.max_hits",
                            "unit": "METRIC_COUNT",
                            "value_type": "DOUBLE",
                            "is_point_in_time": True,
                            "is_time_series": True,
                        },
                        {
                            "key": "fw_rule_stats.rule_name",
                            "unit": "STRING",
                            "value_type": "STRING",
                            "is_point_in_time": True,
                            "is_time_series": False,
                        },
                    ]
                }
            )

        @app.post(f"{prefix}/metrics/point-in-time/data", endpoint=f"pit{prefix}")
        def point_in_time() -> Any:
            blocked = require_prefix()
            if blocked:
                return blocked
            body = request.get_json()
            size = min(int(body.get("page_size", 100)), world.max_page)
            page_number = int(body.get("page_number", 1))
            rows = []
            if not world.metrics_empty:
                rows = [
                    r
                    for r in world.rules
                    if r.hits > 0 and r.rule_id not in world.omit_from_metrics
                ]
            rows.sort(key=lambda item: item.hits, reverse=True)
            start = (page_number - 1) * size
            page = rows[start : start + size]
            results = []
            for key in body["keys"]:
                factor = 1 if key.endswith("hits") else 2
                results.append(
                    {
                        "key": key,
                        "units": "METRIC_COUNT",
                        "result_count_per_key": len(rows),
                        "metrics_data": [
                            {
                                "obj_id": "Distributed",
                                "resource_id": str(r.number) if world.metric_uses_uuids else r.path,
                                "resource_ref_id": str(r.number),
                                "node_id": "",
                                "site_id": world.metric_site_ids.get(r.site, r.site),
                                "display_name": r.name,
                                "timestamp": world.now,
                                "value": str(r.hits * factor),
                            }
                            for r in page
                        ],
                    }
                )
            return jsonify({"sort_by": "METRIC_VALUE", "sort_ascending": False, "resource_types": ["Rule"], "results": results})

        @app.post(f"{prefix}/metrics/data", endpoint=f"ts{prefix}")
        def time_series() -> Any:
            blocked = require_prefix()
            if blocked:
                return blocked
            body = request.get_json()
            kind = body.get("resource_type")
            if kind == "Rule":
                return jsonify(_rule_history(world, body))
            if kind == "SspNode":
                return jsonify(_nodes(world, body))
            if kind == "SspCluster":
                return jsonify(_cluster(world, body))
            return jsonify({"results": []})

    metrics_routes("")
    metrics_routes("/ssp")

    @app.post("/firewall/rule-analysis/summaries")
    def analysis_summary() -> Any:
        site = (request.get_json().get("site_ids") or [""])[0]
        return jsonify(
            {
                "rule_analysis_summary": [
                    {
                        "rule_analysis_activity_in_progress": False,
                        "latest_active_config_analysis_activity_summary": {
                            "status": "SUCCESS",
                            "end_time": world.now - 26 * 3_600_000,
                            "is_stale": False,
                            "anomalies_summary": [
                                {"anomaly_type": "SHADOW", "count": 2},
                                {"anomaly_type": "REDUNDANCY", "count": 3 if site == "site-a" else 0},
                            ],
                            "rules_analyzed_count": 120,
                            "rules_ignored_count": 4,
                        },
                    }
                ]
            }
        )

    @app.post("/firewall/rule-analysis/firewall-rules/action/query")
    def analysis_rules() -> Any:
        body = request.get_json()
        site = (body.get("site_ids") or [""])[0]
        offset = int(body.get("offset", 0))
        size = int(body.get("page_size", 1000))
        rows = [r for r in world.rules if r.site == site]
        page = _page(rows, offset, size, world.max_page)
        return jsonify(
            {
                "firewall_rules": [_nsx_rule(r, policy_name=r.policy) for r in page],
                "total_result_count": len(rows),
            }
        )

    add_suite_routes(app, world)
    return app


def _rule_history(world: World, body: Dict[str, Any]) -> Dict[str, Any]:
    size = min(int(body.get("page_size", 100)), world.max_page)
    number = int(body.get("page_number", 1))
    paths = sorted(world.history)
    start = (number - 1) * size
    results = []
    for path in paths[start : start + size]:
        rule = next(r for r in world.rules if r.path == path)
        results.append(
            {
                "resource_id": path,
                "site_id": rule.site,
                "display_name": rule.name,
                "key_results": [
                    {
                        "key": body["keys"][0],
                        "results": [
                            {
                                "object_id": "Distributed",
                                "data": [
                                    {"time": t, "value": str(v), "is_partial": False}
                                    for t, v in world.history[path]
                                ],
                            }
                        ],
                    }
                ],
            }
        )
    return {"resource_type": "Rule", "results": results, "total_results": len(paths)}


def _nodes(world: World, body: Dict[str, Any]) -> Dict[str, Any]:
    results = []
    for index in range(3):
        name = f"ssp-worker-{index}"
        results.append(
            {
                "resource_id": name,
                "display_name": name,
                "key_results": [
                    {
                        "key": key,
                        "results": [
                            {
                                "data": [
                                    {"time": world.now - 600_000, "value": str(10 + index)},
                                    {"time": world.now - 300_000, "value": str(20 + index)},
                                ]
                            }
                        ],
                    }
                    for key in body["keys"]
                ],
            }
        )
    return {"resource_type": "SspNode", "results": results}


def _cluster(world: World, body: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "resource_type": "SspCluster",
        "results": [
            {
                "resource_id": "cluster",
                "key_results": [
                    {"key": key, "results": [{"data": [{"time": world.now, "value": "41.5"}]}]}
                    for key in body["keys"]
                ],
            }
        ],
    }


def _nsx_rule(rule: MockRule, policy_name: str = "") -> Dict[str, Any]:
    payload = {
        "id": rule.rule_id,
        "display_name": rule.name,
        "path": rule.path,
        "parent_path": rule.path.rsplit("/rules/", 1)[0],
        "rule_id": rule.number,
        "action": "ALLOW",
        "direction": "IN_OUT",
        "ip_protocol": "IPV4_IPV6",
        "disabled": rule.disabled,
        "logged": False,
        "source_groups": ["/infra/domains/default/groups/web"],
        "destination_groups": ["ANY"],
        "services": ["/infra/services/HTTPS"],
        "scope": ["ANY"],
        "sequence_number": rule.number,
        "_create_time": rule.created,
        "_last_modified_time": rule.modified,
        "_last_modified_user": "admin",
        "_system_owned": rule.system_owned,
    }
    if policy_name:
        payload["policy_name"] = policy_name
    return payload


def create_nsx_app(world: World, site: str) -> Flask:
    app = Flask(f"mock-nsx-{site}")
    base = "/policy/api/v1/infra/domains"

    @app.before_request
    def checks() -> Any:
        if not _authorized(NSX_USER):
            return jsonify({"error_message": "Unauthorized"}), 401
        return _guard(world, request.path)

    def cursor_page(items: List[Any]) -> Any:
        offset = int(request.args.get("cursor", 0))
        size = min(int(request.args.get("page_size", 1000)), world.max_page)
        page = items[offset : offset + size]
        next_offset = offset + len(page)
        payload: Dict[str, Any] = {"results": page, "result_count": len(items)}
        if next_offset < len(items):
            payload["cursor"] = str(next_offset)
        return jsonify(payload)

    @app.get(base)
    def domains() -> Any:
        return cursor_page([{"id": "default", "display_name": "default"}])

    @app.get(f"{base}/<domain>/security-policies")
    def policies(domain: str) -> Any:
        items = [
            {
                "id": name,
                "display_name": name.replace("-", " ").title(),
                "path": f"/infra/domains/{domain}/security-policies/{name}",
                "category": "Application",
                "sequence_number": 10,
                "_system_owned": name.startswith("default-"),
            }
            for name in world.policies(site)
        ]
        return cursor_page(items)

    @app.get(f"{base}/<domain>/security-policies/<policy>/rules")
    def rules(domain: str, policy: str) -> Any:
        return cursor_page([_nsx_rule(r) for r in world.policies(site).get(policy, [])])

    @app.get(f"{base}/<domain>/security-policies/<policy>/statistics")
    def statistics(domain: str, policy: str) -> Any:
        rows = [
            {
                "rule": r.path,
                "internal_rule_id": str(r.number),
                "hit_count": r.hits,
                "session_count": r.hits // 2,
                "packet_count": r.hits * 10,
                "byte_count": r.hits * 1000,
                "popularity_index": 7,
            }
            for r in world.policies(site).get(policy, [])
        ]
        return jsonify(
            {
                "results": [
                    {
                        "enforcement_point": "/infra/sites/default/enforcement-points/default",
                        "statistics": {"results": rows, "result_count": len(rows)},
                    }
                ],
                "result_count": 1,
            }
        )

    return app


def add_suite_routes(app: Flask, world: World) -> None:
    @app.post("/suite-api/api/auth/token/acquire")
    def acquire() -> Any:
        if world.suite_down:
            return jsonify({"message": "down"}), 503
        return jsonify({"token": "mock-token"})

    @app.post("/suite-api/api/auth/token/release")
    def release() -> Any:
        return "", 200

    @app.post("/suite-api/api/resources/query")
    def resources() -> Any:
        if world.suite_down:
            return jsonify({"message": "down"}), 503
        page = int(request.args.get("page", 0))
        size = int(request.args.get("pageSize", 1000))
        items = sorted(world.resources.items())
        chunk = items[page * size : (page + 1) * size]
        return jsonify(
            {
                "pageInfo": {"totalCount": len(items), "page": page, "pageSize": size},
                "resourceList": [
                    {
                        "identifier": resource_id,
                        "resourceKey": {
                            "name": record["key"]["name"],
                            "adapterKindKey": record["key"]["adapterKind"],
                            "resourceKindKey": record["key"]["objectKind"],
                            "resourceIdentifiers": [
                                {
                                    "identifierType": {"name": name, "isPartOfUniqueness": True},
                                    "value": value,
                                }
                                for name, value in record["identifiers"].items()
                            ],
                        },
                    }
                    for resource_id, record in chunk
                ],
            }
        )

    @app.post("/suite-api/api/resources/stats/latest/query")
    def latest() -> Any:
        if world.suite_down:
            return jsonify({"message": "down"}), 503
        body = request.get_json()
        values = []
        for resource_id in body["resourceId"]:
            record = world.resources.get(resource_id)
            if record is None:
                continue
            stats = [
                {
                    "statKey": {"key": key},
                    "timestamps": [world.now],
                    "data": [record["stats"][key]],
                }
                for key in body["statKey"]
                if key in record["stats"]
            ]
            values.append({"resourceId": resource_id, "stat-list": {"stat": stats}})
        return jsonify({"values": values})


class ServerThread:
    def __init__(self, app: Flask, ssl_context: Any = None) -> None:
        self.server = make_server("127.0.0.1", 0, app, threaded=True, ssl_context=ssl_context)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "ServerThread":
        self.thread.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self.server.shutdown()
        self.thread.join(timeout=5)
