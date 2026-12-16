#!/usr/bin/env python3
"""Read-only preflight against a real SSP (and optionally NSX). Run this first.

It calls every endpoint the pack depends on and reports what actually came back,
so any difference from the published API references shows up before you spend
time on a build. Nothing is changed on SSP or NSX.

    python3 tools/ssp_probe.py --ssp ssp.lab.local --user ops-auditor
    python3 tools/ssp_probe.py --ssp ssp.lab.local --user ops-auditor \
        --nsx nsx-vip.lab.local --nsx-user ops-auditor --insecure

Passwords are prompted for, or read from SSP_PASSWORD and NSX_PASSWORD. The report
written to probe_report.json holds response field names and types, never values,
so it is safe to share when asking for help with a mismatch.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
from pathlib import Path
from typing import Any
from typing import Callable
from typing import Dict
from typing import List
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

from constants import RULE_HITS_KEY  # noqa: E402
from constants import RULE_OBJ_DISTRIBUTED  # noqa: E402
from constants import RULE_RESOURCE  # noqa: E402
from http_client import ApiClient  # noqa: E402
from http_client import ApiError  # noqa: E402
from http_client import TlsConfig  # noqa: E402
from nsx_client import merge_statistics  # noqa: E402
from nsx_client import NsxClient  # noqa: E402
from ssp_client import SspClient  # noqa: E402

GREEN, RED, YELLOW, RESET = "\033[32m", "\033[31m", "\033[33m", "\033[0m"


def shape(value: Any, depth: int = 0) -> Any:
    """Reduces a payload to field names and types, dropping every value."""
    if depth > 6:
        return "..."
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            # Keyed by resource, so the keys are values themselves.
            sample = next(iter(value.values()))
            return {"<resource>": shape(sample, depth + 1), "count": len(value)}
        return {key: shape(item, depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        return [shape(value[0], depth + 1), f"({len(value)} items)"] if value else []
    return type(value).__name__


class Probe:
    def __init__(self) -> None:
        self.results: List[Dict[str, Any]] = []
        self.failures = 0
        self.warnings = 0

    def check(
        self,
        name: str,
        step: Callable[[], Any],
        required: bool = True,
        note: Optional[Callable[[Any], str]] = None,
    ) -> Any:
        started = time.time()
        record: Dict[str, Any] = {"check": name}
        try:
            payload = step()
        except ApiError as error:
            elapsed = time.time() - started
            colour, label = (RED, "FAIL") if required else (YELLOW, "WARN")
            if required:
                self.failures += 1
            else:
                self.warnings += 1
            print(f"{colour}{label}{RESET}  {name} ({elapsed:.1f}s)\n      {error.summary()}")
            record.update(status=label, status_code=error.status)
            self.results.append(record)
            return None
        elapsed = time.time() - started
        detail = note(payload) if note else ""
        print(f"{GREEN}PASS{RESET}  {name} ({elapsed:.1f}s) {detail}")
        record.update(status="PASS", shape=shape(payload))
        self.results.append(record)
        return payload

    def warn(self, message: str) -> None:
        self.warnings += 1
        print(f"{YELLOW}WARN{RESET}  {message}")
        self.results.append({"check": "note", "status": "WARN"})


def tls_from_args(args: argparse.Namespace) -> TlsConfig:
    if args.insecure:
        return TlsConfig(verify=False)
    if args.ca_file:
        return TlsConfig(ca_pem=Path(args.ca_file).read_text())
    return TlsConfig()


def probe_ssp(probe: Probe, ssp: SspClient) -> None:
    now = int(time.time() * 1000)
    print("\nPlatform health")
    platform = probe.check(
        "Platform status",
        ssp.platform_status,
        note=lambda p: f"health={p.get('health')} version={p.get('product_version')}",
    )
    if platform is None:
        print("Stopping: nothing else can work until platform status does.")
        return
    probe.check(
        "Feature health",
        ssp.feature_health,
        note=lambda p: f"{len(p.get('features') or [])} features",
    )
    probe.check(
        "Service status",
        ssp.services_status,
        required=False,
        note=lambda p: f"{len(p.get('data') or [])} categories",
    )
    sites = probe.check("Sites", ssp.sites, note=lambda p: f"{len(p)} sites") or []
    probe.check("Open alarms", ssp.open_alarms, required=False, note=lambda p: f"{len(p)} open")
    probe.check("Latest backup", ssp.latest_backup, required=False)
    probe.check("Licenses", ssp.licenses, required=False, note=lambda p: f"{len(p)} licenses")

    print("\nMetrics API")
    keys = probe.check(
        f"Metric keys for {RULE_RESOURCE}",
        lambda: ssp.metric_key_info(RULE_RESOURCE),
        note=lambda p: f"{len(p)} keys",
    )
    print(f"      Metrics prefix in use: {ssp._prefix.get('metrics', '(unresolved)')!r}")
    if keys:
        for item in keys:
            print(
                f"      {item.get('key')}: point_in_time={item.get('is_point_in_time')} "
                f"time_series={item.get('is_time_series')} unit={item.get('unit')}"
            )
        if RULE_HITS_KEY not in [item.get("key") for item in keys]:
            probe.warn(f"{RULE_HITS_KEY} is not listed. Rule hits will not work from SSP.")

    rows = probe.check(
        "Rule hit counters",
        lambda: ssp.point_in_time(RULE_RESOURCE, [RULE_HITS_KEY], RULE_OBJ_DISTRIBUTED),
        note=lambda p: f"{len(p.get(RULE_HITS_KEY) or [])} rules reported",
    )
    if rows:
        hit_rows = rows.get(RULE_HITS_KEY) or []
        if not hit_rows:
            probe.warn(
                "Rule hit query returned no rows. The adapter will not infer zero "
                "hits from this. Check that metrics reach SSP, or use NSX statistics."
            )
        elif not str(hit_rows[0].get("resource_id", "")).startswith("/"):
            probe.warn(
                "resource_id is not an NSX path. Rule matching relies on the path, "
                f"so check this value: {hit_rows[0].get('resource_id')}"
            )

    probe.check(
        "Rule hit history (30 days, daily)",
        lambda: ssp.rule_hit_history(
            RULE_HITS_KEY, RULE_OBJ_DISTRIBUTED, now - 30 * 86_400_000, now
        ),
        required=False,
        note=lambda p: f"{len(p)} rules with history",
    )
    probe.check(
        "Node metrics",
        lambda: ssp.latest_time_series(
            "SspNode",
            ["ssp_node.avg_cpu_usage_pct", "ssp_node.avg_mem_usage_pct", "ssp_node.avg_disk_usage_pct"],
            now,
        ),
        required=False,
        note=lambda p: f"{len(p)} nodes",
    )
    probe.check(
        "Cluster metrics",
        lambda: ssp.latest_time_series("SspCluster", ["ssp_cluster.avg_cpu_usage_pct"], now),
        required=False,
    )

    print("\nRule Analysis (needed for the inventory when NSX is not configured)")
    for site in sites:
        site_id = str(site.get("id"))
        probe.check(
            f"Analysis summary, site {sites.index(site) + 1}",
            lambda sid=site_id: ssp.rule_analysis_summary(sid),
            required=False,
        )
        inventory = probe.check(
            f"Rule inventory, site {sites.index(site) + 1}",
            lambda sid=site_id: ssp.rule_analysis_rules(sid),
            required=False,
            note=lambda p: f"{len(p)} rules",
        )
        if inventory and rows:
            known = {rule.get("path") for rule in inventory}
            reported = {
                row.get("resource_id")
                for row in rows.get(RULE_HITS_KEY) or []
                if row.get("site_id") in (site_id, "", None)
            }
            matched = len(known & reported)
            print(f"      {matched} of {len(reported)} metric rows match an inventory path")
            if reported and not matched:
                probe.warn("No metric rows match the inventory, so the join key needs review.")


def probe_nsx(probe: Probe, nsx: NsxClient) -> None:
    print("\nNSX Policy API")
    domains = probe.check("Domains", nsx.domains, note=lambda p: f"{p}")
    if not domains:
        return
    policies = probe.check(
        "Security policies",
        lambda: nsx.policies(domains[0]),
        note=lambda p: f"{len(p)} in {domains[0]}",
    )
    if not policies:
        return
    policy = policies[0]
    probe.check(
        "Rules in the first policy",
        lambda: nsx.rules(domains[0], policy["id"]),
        note=lambda p: f"{len(p)} rules",
    )
    raw = probe.check(
        "Statistics for the first policy",
        lambda: nsx.api.get_json(
            f"/policy/api/v1/infra/domains/{domains[0]}/security-policies/{policy['id']}/statistics"
        ),
    )
    if raw is not None:
        merged = merge_statistics(raw)
        print(f"      Parsed counters for {len(merged)} rules")
        if not merged:
            probe.warn("No counters parsed. Share probe_report.json to review the shape.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--ssp", required=True, help="SSP FQDN or IP")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--user", required=True, help="SSP username (auditor role is enough)")
    parser.add_argument("--nsx", help="NSX Manager VIP")
    parser.add_argument("--nsx-user", help="NSX username")
    parser.add_argument("--insecure", action="store_true", help="Skip certificate validation (lab only)")
    parser.add_argument("--ca-file", help="PEM file of CA certificates to trust")
    parser.add_argument("--report", default="probe_report.json")
    args = parser.parse_args()

    tls = tls_from_args(args)
    password = os.environ.get("SSP_PASSWORD") or getpass.getpass("SSP password: ")
    probe = Probe()
    ssp = SspClient(ApiClient(f"https://{args.ssp}:{args.port}", args.user, password, tls))
    probe_ssp(probe, ssp)

    if args.nsx:
        nsx_password = os.environ.get("NSX_PASSWORD") or getpass.getpass("NSX password: ")
        nsx = NsxClient(ApiClient(f"https://{args.nsx}", args.nsx_user or args.user, nsx_password, tls))
        probe_nsx(probe, nsx)

    Path(args.report).write_text(json.dumps(probe.results, indent=2))
    print(f"\n{probe.failures} failed, {probe.warnings} warnings. Report: {args.report}")
    return 1 if probe.failures else 0


if __name__ == "__main__":
    sys.exit(main())
