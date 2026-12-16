"""End-to-end collections over HTTPS against the mock APIs, across simulated days."""
import pytest

from conftest import metric
from conftest import prop


def states(snapshot):
    return {r["key"]["name"]: prop(r, "usage|state") for r in snapshot.of_kind("dfw_rule")}


# ------------------------------------------------------------------ platform health
def test_platform_metrics(harness):
    platform = harness.run().platform
    assert metric(platform, "health|platform_state") == 100
    assert metric(platform, "health|api_reachable") == 1
    assert prop(platform, "config|product_version").startswith("5.2.0")
    assert metric(platform, "cpu|utilization_pct") == pytest.approx(20.0)
    assert metric(platform, "memory|utilization_pct") == pytest.approx(60.0)
    assert metric(platform, "storage|utilization_pct") == pytest.approx(80.08)
    assert metric(platform, "network|total") == pytest.approx(58.9)
    assert metric(platform, "capacity|workers_realized") == 5
    assert metric(platform, "messaging|request_rate") == pytest.approx(12.5)
    assert metric(platform, "cluster_metrics|cpu_pct") == pytest.approx(41.5)
    assert metric(platform, "collection|sections_failed") == 0
    assert prop(platform, "collection|errors") == "none"


def test_degraded_platform_and_feature(harness):
    harness.world.health = "PARTIALLY_UP"
    harness.world.feature_status["NDR"] = "PARTIALLY_UP"
    harness.world.feature_status["INTELLIGENCE"] = "DOWN"
    harness.world.feature_status["METRICS"] = "DEPLOYMENT_IN_PROGRESS"
    snapshot = harness.run()
    assert metric(snapshot.platform, "health|platform_state") == 50
    assert metric(snapshot.platform, "features|up") == 1
    assert metric(snapshot.platform, "features|degraded") == 1
    assert metric(snapshot.platform, "features|down") == 1

    down = snapshot.get("ssp_feature", "INTELLIGENCE")
    assert metric(down, "status|state") == 0
    assert prop(down, "services|not_up") == "intelligence-api"
    assert metric(down, "replicas|ready_pct") == 50

    deploying = snapshot.get("ssp_feature", "METRICS")
    assert metric(deploying, "status|state") is None  # No false alert during deployment.
    assert prop(deploying, "status|text") == "DEPLOYMENT_IN_PROGRESS"


def test_service_categories(harness):
    harness.world.service_health["MESSAGING"] = "DEGRADED"
    snapshot = harness.run()
    messaging = snapshot.get("ssp_service", "MESSAGING")
    assert metric(messaging, "status|state") == 50
    assert metric(messaging, "cpu|utilization_pct") == 25
    assert metric(snapshot.platform, "services|degraded") == 1


def test_nodes_take_the_latest_point(harness):
    snapshot = harness.run()
    nodes = snapshot.of_kind("ssp_node")
    assert len(nodes) == 3
    assert metric(snapshot.get("ssp_node", "ssp-worker-1"), "usage|cpu_pct") == 21


def test_alarms_and_forwarded_events(harness):
    snapshot = harness.run()
    platform = snapshot.platform
    assert metric(platform, "alarms|open_total") == 5
    assert metric(platform, "alarms|open_critical") == 1
    assert metric(platform, "alarms|open_high") == 2
    messages = [event["message"] for event in platform.get("events", [])]
    assert len(messages) == 3  # Duplicate HIGH collapsed, informational left out.
    assert any(message.startswith("SSP alarm [CRITICAL]") for message in messages)


def test_alarm_forwarding_can_be_turned_off(harness):
    snapshot = harness.run({"forward_alarms": "false"})
    assert not snapshot.platform.get("events")


def test_backup_and_license(harness):
    platform = harness.run().platform
    assert metric(platform, "backup|has_success") == 1
    assert metric(platform, "backup|hours_since_success") == pytest.approx(6.0)
    assert metric(platform, "backup|last_state") == 100
    assert metric(platform, "license|count") == 2
    assert metric(platform, "license|days_to_expiry") == pytest.approx(45.0)


def test_backup_list_key_from_the_terraform_provider(harness):
    harness.world.backup_list_key = "results"
    platform = harness.run().platform
    assert metric(platform, "backup|has_success") == 1
    assert prop(platform, "backup|last_status") == "SUCCESS"


def test_no_backup_ever(harness):
    harness.world.last_backup = None
    platform = harness.run().platform
    assert metric(platform, "backup|has_success") == 0
    assert metric(platform, "backup|hours_since_success") is None
    assert prop(platform, "backup|last_status") == "NONE"


def test_site_status_and_analysis(harness):
    harness.world.sites["site-b"]["status"]["connection_status"] = "UNHEALTHY"
    harness.world.sites["site-b"]["status"]["conditions"][0]["state"] = "FAIL"
    snapshot = harness.run()
    east = snapshot.get("ssp_site", "nsx-east")
    west = snapshot.get("ssp_site", "nsx-west")
    assert metric(east, "status|connection_state") == 100
    assert metric(west, "status|connection_state") == 0
    assert metric(west, "status|failed_conditions") == 1
    assert prop(west, "status|failed_condition_names") == "ConnectionEstablished"
    assert metric(east, "analysis|shadow") == 2
    assert metric(east, "analysis|redundancy") == 3
    assert metric(east, "analysis|anomalies_total") == 5
    assert metric(east, "analysis|duplicate") == 0
    assert metric(east, "analysis|age_hours") == pytest.approx(26.0)


def test_ssp_unreachable_still_reports_the_platform(harness):
    harness.world.fail["/ssp/cluster/monitor/platform/status"] = 500
    snapshot = harness.run()
    platform = snapshot.platform
    assert metric(platform, "health|api_reachable") == 0
    assert metric(platform, "health|platform_state") is None
    assert prop(platform, "health|platform_status") == "UNREACHABLE"
    assert "HTTP 500" in prop(platform, "health|api_error")
    assert not snapshot.of_kind("dfw_rule")


def test_wrong_password_is_reported(harness):
    from aria.ops.adapter_instance import AdapterInstance
    from collector import run_collection
    from conftest import instance_json

    data = instance_json(harness.ssp_port)
    data["credential_config"]["credential_fields"][1]["value"] = "wrong"
    payload = run_collection(AdapterInstance(data)).get_json()
    platform = payload["result"][0]
    assert "HTTP 401" in prop(platform, "health|api_error")


def test_one_failed_section_keeps_the_rest(harness):
    harness.world.fail["/ssp/cluster/monitor/services/status"] = 500
    snapshot = harness.run()
    assert not snapshot.of_kind("ssp_service")
    assert snapshot.of_kind("ssp_feature")
    assert snapshot.of_kind("dfw_rule")
    assert metric(snapshot.platform, "collection|sections_failed") == 1
    assert "services" in prop(snapshot.platform, "collection|errors")


def test_transient_429_is_retried(harness, monkeypatch):
    harness.world.flaky["/ssp/cluster/monitor/feature/health"] = 2
    import http_client

    original = http_client.Retry.sleep
    monkeypatch.setattr(http_client.Retry, "sleep", lambda self, response=None: None)
    snapshot = harness.run()
    monkeypatch.setattr(http_client.Retry, "sleep", original)
    assert snapshot.of_kind("ssp_feature")
    assert metric(snapshot.platform, "collection|sections_failed") == 0


# ------------------------------------------------------------------------ rule usage
def test_first_collection_with_nsx(harness):
    snapshot = harness.run(nsx=True)
    result = states(snapshot)
    assert result["Web Allow"] == "ACTIVE"
    assert result["Legacy FTP"] == "UNUSED_NEVER_HIT"
    assert result["Added Last Week"] == "NEW"
    assert result["Disabled Rule"] == "DISABLED"
    assert result["BREAKGLASS Admin"] == "EXEMPT"
    assert result["Edited Recently"] == "NEW"
    assert result["Default Layer3 Rule"] == "EXEMPT"
    assert result["West Never"] == "UNUSED_NEVER_HIT"
    assert prop(snapshot.platform, "rules|hit_source") == "SSP_METRICS+NSX_STATISTICS"
    assert prop(snapshot.platform, "rules|inventory_source") == "NSX_POLICY"
    assert metric(snapshot.platform, "rules|coverage_complete") == 1


def test_zero_is_proven_by_nsx_and_inferred_without_it(harness):
    with_nsx = harness.run(nsx=True, store=False)
    assert prop(with_nsx.rule("Legacy FTP"), "hits|evidence") == "NSX_STATISTICS"
    without = harness.run(store=False)
    assert prop(without.rule("Legacy FTP"), "hits|evidence") == "INFERRED_ZERO"
    assert prop(without.rule("Web Allow"), "hits|evidence") == "SSP_METRICS"


def test_history_seeds_the_last_hit(harness):
    snapshot = harness.run()
    web = snapshot.rule("Web Allow")
    assert prop(web, "usage|last_hit_confidence") == "HISTORY"
    assert metric(web, "usage|days_since_last_hit") == pytest.approx(1.0)
    stale = snapshot.rule("Old Batch Job")
    assert prop(stale, "usage|last_hit_confidence") == "HISTORY"
    assert metric(stale, "usage|days_since_last_hit") == pytest.approx(30.0)
    assert prop(stale, "usage|state") == "ACTIVE"  # 30 days is under the threshold.
    baseline = snapshot.rule("West Active")
    assert prop(baseline, "usage|last_hit_confidence") == "BASELINE"


def test_rule_goes_stale_then_recovers_over_time(harness):
    world = harness.world
    harness.run()

    world.advance(1)
    second = harness.run()
    assert metric(second.rule("Web Allow"), "hits|delta") == 50
    assert prop(second.rule("Web Allow"), "usage|last_hit_confidence") == "OBSERVED"
    assert metric(second.rule("Old Batch Job"), "hits|delta") == 0

    world.advance(58)  # 89 days since the last hit.
    third = harness.run()
    assert prop(third.rule("Old Batch Job"), "usage|state") == "ACTIVE"

    world.advance(2)  # 91 days.
    fourth = harness.run()
    stale = fourth.rule("Old Batch Job")
    assert prop(stale, "usage|state") == "UNUSED_STALE"
    assert metric(stale, "usage|is_unused") == 1
    assert metric(stale, "usage|days_since_last_hit") == pytest.approx(91.0)

    world.rule("stale").hits += 1
    world.advance(0.01)
    fifth = harness.run()
    recovered = fifth.rule("Old Batch Job")
    assert prop(recovered, "usage|state") == "ACTIVE"
    assert metric(recovered, "hits|delta") == 1
    assert metric(recovered, "usage|is_unused") == 0


def test_new_rule_is_judged_after_the_grace_period(harness):
    harness.run()
    harness.world.advance(26)
    assert states(harness.run())["Added Last Week"] == "UNUSED_NEVER_HIT"


def test_rollups_match_the_rule_states(harness):
    snapshot = harness.run(nsx=True)
    platform = snapshot.platform
    assert metric(platform, "rules|total") == 10
    assert metric(platform, "rules|never_hit") == 2
    assert metric(platform, "rules|stale") == 0
    assert metric(platform, "rules|unused") == 2
    assert metric(platform, "rules|active") == 3
    assert metric(platform, "rules|new") == 2
    assert metric(platform, "rules|disabled") == 1
    assert metric(platform, "rules|exempt") == 2
    assert metric(platform, "rules|unused_pct") == pytest.approx(40.0)

    east = snapshot.get("ssp_site", "nsx-east")
    west = snapshot.get("ssp_site", "nsx-west")
    assert metric(east, "rules|total") + metric(west, "rules|total") == 10
    assert metric(west, "rules|unused_pct") == pytest.approx(50.0)

    policy = snapshot.get("dfw_policy", "App Tier")
    assert metric(policy, "rules|total") == 7
    assert metric(policy, "rules|never_hit") == 1
    assert prop(policy, "config|category") == "Application"


def test_ssp_only_uses_rule_analysis_for_inventory(harness):
    snapshot = harness.run()
    assert prop(snapshot.platform, "rules|inventory_source") == "SSP_RULE_ANALYSIS"
    assert prop(snapshot.platform, "rules|hit_source") == "SSP_METRICS"
    assert metric(snapshot.platform, "rules|coverage_complete") == 1
    assert states(snapshot)["Legacy FTP"] == "UNUSED_NEVER_HIT"
    assert prop(snapshot.rule("Web Allow"), "config|policy_name") == "app-tier"


def test_nsx_only_mode_does_not_touch_ssp_metrics(harness):
    snapshot = harness.run({"hit_source": "NSX_STATISTICS"}, nsx=True)
    assert prop(snapshot.platform, "rules|hit_source") == "NSX_STATISTICS"
    assert not [c for c in harness.world.calls if "point-in-time" in c]
    web = snapshot.rule("Web Allow")
    assert metric(web, "hits|total") == 1000
    assert metric(web, "hits|packets") == 10000
    assert metric(web, "hits|popularity_index") == 7


def test_ssp_counters_win_when_both_exist(harness):
    snapshot = harness.run(nsx=True)
    web = snapshot.rule("Web Allow")
    assert prop(web, "hits|evidence") == "SSP_METRICS"
    assert metric(web, "hits|sessions") == 2000  # From the SSP sessions key.
    assert metric(web, "hits|popularity_index") == 7  # NSX-only field still added.


def test_empty_metrics_never_mark_everything_unused(harness):
    harness.world.metrics_empty = True
    snapshot = harness.run()
    assert set(states(snapshot).values()) <= {"UNKNOWN", "DISABLED", "EXEMPT"}
    assert metric(snapshot.platform, "rules|unused") == 0
    assert metric(snapshot.platform, "rules|coverage_complete") == 0
    assert "no rows" in prop(snapshot.platform, "collection|errors")


def test_metric_site_ids_may_be_nsx_cluster_ids(harness):
    harness.world.metric_site_ids = {"site-a": "cluster-site-a", "site-b": "cluster-site-b"}
    snapshot = harness.run()
    assert prop(snapshot.rule("Web Allow"), "hits|evidence") == "SSP_METRICS"
    assert prop(snapshot.rule("Web Allow"), "usage|state") == "ACTIVE"
    assert prop(snapshot.rule("Web Allow"), "usage|last_hit_confidence") == "HISTORY"
    assert len(snapshot.of_kind("ssp_site")) == 2  # No extra sites from the mismatch.


def test_unknown_metric_site_ids_join_on_a_unique_path(harness):
    harness.world.metric_site_ids = {"site-a": "other-a", "site-b": "other-b"}
    snapshot = harness.run()
    assert metric(snapshot.rule("Web Allow"), "hits|total") == 1000
    assert states(snapshot)["Web Allow"] == "ACTIVE"


def test_a_failed_join_never_marks_rules_unused(harness):
    harness.world.metric_uses_uuids = True
    snapshot = harness.run()
    assert metric(snapshot.platform, "rules|unused") == 0
    assert set(states(snapshot).values()) <= {"UNKNOWN", "DISABLED", "EXEMPT"}
    assert "match no rule" in prop(snapshot.platform, "collection|errors")
    assert metric(snapshot.platform, "rules|coverage_complete") == 0


def test_a_failed_join_falls_back_to_nsx(harness):
    harness.world.metric_uses_uuids = True
    snapshot = harness.run(nsx=True)
    assert states(snapshot)["Web Allow"] == "ACTIVE"
    assert prop(snapshot.rule("Web Allow"), "hits|evidence") == "NSX_STATISTICS"


def test_a_site_without_metrics_is_not_called_unused(harness):
    harness.world.omit_from_metrics = ["west-active"]
    snapshot = harness.run()
    result = states(snapshot)
    assert result["West Active"] == "UNKNOWN"
    assert result["West Never"] == "UNKNOWN"
    assert result["Legacy FTP"] == "UNUSED_NEVER_HIT"  # Other site is unaffected.
    assert metric(snapshot.platform, "rules|coverage_complete") == 0
    assert "no rows for site site-b" in prop(snapshot.platform, "collection|errors")


def test_empty_metrics_fall_back_to_nsx(harness):
    harness.world.metrics_empty = True
    snapshot = harness.run(nsx=True)
    assert prop(snapshot.platform, "rules|hit_source") == "NSX_STATISTICS"
    assert states(snapshot)["Legacy FTP"] == "UNUSED_NEVER_HIT"
    assert metric(snapshot.rule("Web Allow"), "hits|total") == 1000


def test_no_inventory_keeps_hit_rules_visible_but_claims_nothing(harness):
    harness.world.fail["/firewall/rule-analysis/firewall-rules"] = 404
    snapshot = harness.run()
    platform = snapshot.platform
    assert metric(platform, "rules|coverage_complete") == 0
    assert snapshot.rule("Web Allow") is not None
    names = {r["key"]["name"] for r in snapshot.of_kind("dfw_rule")}
    assert "Legacy FTP" not in names  # It cannot be known without an inventory.
    assert metric(platform, "rules|never_hit") == 0
    assert prop(snapshot.rule("Web Allow"), "config|inventory_source") == "METRICS_ONLY"


def test_rule_analysis_not_deployed_is_not_a_fault(harness):
    del harness.world.feature_status["RULE_ANALYSIS"]
    snapshot = harness.run(nsx=True)
    assert not [c for c in harness.world.calls if "rule-analysis" in c]
    assert metric(snapshot.platform, "collection|sections_failed") == 0
    assert metric(snapshot.platform, "rules|coverage_complete") == 1
    assert metric(snapshot.get("ssp_site", "nsx-east"), "analysis|anomalies_total") is None


def test_rule_analysis_not_deployed_without_nsx_explains_the_gap(harness):
    del harness.world.feature_status["RULE_ANALYSIS"]
    snapshot = harness.run()
    assert metric(snapshot.platform, "rules|coverage_complete") == 0
    assert "not deployed" in prop(snapshot.platform, "collection|errors")


def test_history_is_read_once_not_every_cycle(harness):
    world = harness.world
    harness.run()
    first = len([c for c in world.calls if c.endswith("/metrics/data")])
    world.advance(1)
    world.rule("never").hits = 3  # First hits on a rule that is already tracked.
    world.calls.clear()
    snapshot = harness.run()
    later = len([c for c in world.calls if c.endswith("/metrics/data")])
    assert later == first - 1  # Only the node and cluster queries remain.
    assert prop(snapshot.rule("Legacy FTP"), "usage|state") == "ACTIVE"
    assert prop(snapshot.rule("Legacy FTP"), "usage|last_hit_confidence") == "OBSERVED"


def test_suite_api_outage_does_not_restart_the_clock(harness):
    world = harness.world
    harness.run()
    world.advance(61)
    harness.run()

    world.advance(35)
    world.suite_down = True
    during = harness.run()
    assert metric(during.platform, "rules|tracking_ok") == 0
    assert metric(during.platform, "rules|unused") is None
    rule = during.rule("Old Batch Job")
    assert metric(rule, "hits|total") == 500
    assert prop(rule, "usage|state") is None
    assert metric(rule, "tracking|last_hit_epoch_s") is None
    assert "tracking skipped" in prop(during.platform, "collection|errors")

    world.suite_down = False
    after = harness.run()
    assert metric(after.platform, "rules|tracking_ok") == 1
    stale = after.rule("Old Batch Job")
    assert prop(stale, "usage|state") == "UNUSED_STALE"
    assert metric(stale, "usage|days_since_last_hit") == pytest.approx(126.0)


def test_no_suite_access_is_reported_not_guessed(harness):
    snapshot = harness.run(suite=False)
    assert metric(snapshot.platform, "rules|tracking_ok") == 0
    assert prop(snapshot.rule("Legacy FTP"), "usage|state") is None


def test_rule_dropping_out_of_metrics_is_not_a_reset(harness):
    world = harness.world
    harness.run()
    world.advance(1)
    world.omit_from_metrics.append("stale")
    snapshot = harness.run()
    rule = snapshot.rule("Old Batch Job")
    assert metric(rule, "hits|total") == 500
    assert prop(rule, "hits|evidence") == "INFERRED_ZERO"
    assert prop(rule, "hits|counter_reset") == "false"
    assert prop(rule, "usage|state") == "ACTIVE"


def test_nsx_counter_reset_keeps_history(harness):
    world = harness.world
    harness.run({"hit_source": "NSX_STATISTICS"}, nsx=True)
    world.advance(1)
    world.rule("stale").hits = 0
    snapshot = harness.run({"hit_source": "NSX_STATISTICS"}, nsx=True)
    rule = snapshot.rule("Old Batch Job")
    assert prop(rule, "hits|counter_reset") == "true"
    assert metric(rule, "tracking|last_hit_epoch_s") > 0


def test_sites_failure_skips_rules_rather_than_guessing(harness):
    harness.world.fail["/ssp/sites"] = 500
    snapshot = harness.run()
    assert not snapshot.of_kind("dfw_rule")
    assert not snapshot.of_kind("ssp_site")
    assert "skipped because the site list" in prop(snapshot.platform, "collection|errors")


def test_ssp_only_policies_get_their_names(harness):
    snapshot = harness.run()
    assert snapshot.get("dfw_policy", "app-tier")


def test_rule_limit_is_enforced_and_reported(harness):
    snapshot = harness.run({"max_rule_objects": "4"})
    assert len(snapshot.of_kind("dfw_rule")) == 4
    assert metric(snapshot.platform, "rules|truncated") == 6
    assert "exceeds the limit" in prop(snapshot.platform, "collection|errors")


def test_unmatched_nsx_manager_is_reported(harness):
    from aria.ops.adapter_instance import AdapterInstance
    from collector import run_collection
    from conftest import Snapshot
    from conftest import instance_json

    data = instance_json(
        harness.ssp_port,
        harness.ssp_port,
        {"nsx_managers": "nsx-unknown.lab.local"},
        nsx=True,
    )
    snapshot = Snapshot(run_collection(AdapterInstance(data), now_ms=harness.world.now).get_json())
    assert "matches no site" in prop(snapshot.platform, "collection|errors")
    assert snapshot.of_kind("dfw_rule")  # Falls back to Rule Analysis.


def test_nsx_manager_matches_on_manager_hostname(harness):
    world = harness.world
    site = world.sites["site-a"]
    site["manager_hostname"] = site["site_connection_info"].pop("hostname")
    snapshot = harness.run(nsx=True)
    assert "matches no site" not in (prop(snapshot.platform, "collection|errors") or "")
    assert prop(snapshot.rule("Legacy FTP"), "hits|evidence") == "NSX_STATISTICS"


def test_nsx_manager_matches_a_static_address(harness):
    site = harness.world.sites["site-a"]
    info = site["site_connection_info"]
    info["host_addresses"] = [info.pop("hostname")]
    info["connection_type"] = "STATIC"
    snapshot = harness.run(nsx=True)
    assert "matches no site" not in (prop(snapshot.platform, "collection|errors") or "")


def test_nsx_outage_falls_back_to_rule_analysis(harness):
    harness.world.fail["/policy/api/v1/infra/domains"] = 503
    snapshot = harness.run(nsx=True)
    assert prop(snapshot.platform, "rules|inventory_source") == "SSP_RULE_ANALYSIS"
    assert states(snapshot)["Legacy FTP"] == "UNUSED_NEVER_HIT"


def test_metrics_found_under_the_ssp_prefix(harness):
    harness.world.metrics_prefix = "/ssp"
    snapshot = harness.run()
    assert prop(snapshot.platform, "rules|hit_source") == "SSP_METRICS"
    assert metric(snapshot.get("ssp_node", "ssp-worker-0"), "usage|disk_pct") == 20


# -------------------------------------------------------------------------- paging
def test_all_lists_page_to_completion(harness, monkeypatch):
    import ssp_client
    import nsx_client

    original_ssp = ssp_client.SspClient.__init__
    original_nsx = nsx_client.NsxClient.__init__
    monkeypatch.setattr(
        ssp_client.SspClient,
        "__init__",
        lambda self, api, page_size=2: original_ssp(self, api, 2),
    )
    monkeypatch.setattr(
        nsx_client.NsxClient,
        "__init__",
        lambda self, api, page_size=2: original_nsx(self, api, 2),
    )
    snapshot = harness.run(nsx=True)
    assert len(snapshot.of_kind("dfw_rule")) == 10
    assert metric(snapshot.platform, "alarms|open_total") == 5
    assert len(snapshot.of_kind("ssp_site")) == 2
    pit_calls = [c for c in harness.world.calls if "point-in-time" in c]
    assert len(pit_calls) == 2  # Four rules have hits, read at two per page.
    hits = {r["key"]["name"]: metric(r, "hits|total") for r in snapshot.of_kind("dfw_rule")}
    assert hits["Web Allow"] == 1000 and hits["West Active"] == 40


def test_server_side_page_cap_is_handled(harness):
    harness.world.max_page = 3
    snapshot = harness.run(nsx=True)
    assert len(snapshot.of_kind("dfw_rule")) == 10
    assert metric(snapshot.platform, "alarms|open_total") == 5
    hits = {r["key"]["name"]: metric(r, "hits|total") for r in snapshot.of_kind("dfw_rule")}
    assert hits["West Active"] == 40  # The fourth row, past the capped first page.
    assert prop(snapshot.rule("Web Allow"), "usage|last_hit_confidence") == "HISTORY"


# ------------------------------------------------------------------ result structure
def test_relationships_form_the_tree(harness):
    snapshot = harness.run(nsx=True)
    children = {}
    for link in snapshot.relationships:
        children[(link["parent"]["objectKind"], link["parent"]["name"])] = [
            (child["objectKind"], child["name"]) for child in link["children"]
        ]
    top = children[("ssp_platform", "127.0.0.1")]
    assert ("ssp_site", "nsx-east") in top
    assert ("ssp_feature", "NDR") in top
    assert ("ssp_service", "MESSAGING") in top
    assert ("ssp_node", "ssp-worker-0") in top
    assert ("dfw_policy", "App Tier") in children[("ssp_site", "nsx-east")]
    assert ("dfw_rule", "Web Allow") in children[("dfw_policy", "App Tier")]


def test_object_identity_is_stable_when_the_api_is_down(harness):
    up = harness.run().platform["key"]["identifiers"]
    harness.world.fail["/ssp/cluster/monitor/platform/status"] = 500
    down = harness.run().platform["key"]["identifiers"]
    assert up == down


def test_same_rule_path_on_two_sites_stays_separate(harness):
    world = harness.world
    from mock_server import MockRule

    source = world.rule("web-allow")
    world.rules.append(
        MockRule("site-b", source.policy, source.rule_id, "Web Allow West", 5, 1, source.created, source.modified, number=9)
    )
    snapshot = harness.run(nsx=True)
    keys = {
        tuple(sorted((i["key"], i["value"]) for i in r["key"]["identifiers"]))
        for r in snapshot.of_kind("dfw_rule")
    }
    assert len(keys) == len(snapshot.of_kind("dfw_rule")) == 11


def test_every_read_only(harness):
    harness.run(nsx=True)
    posts = {c.split(" ", 1)[1] for c in harness.world.calls if c.startswith("POST")}
    allowed = {
        "/ssp/alarms",
        "/metrics/data",
        "/metrics/point-in-time/data",
        "/firewall/rule-analysis/summaries",
    }
    assert posts <= allowed
    assert not [c for c in harness.world.calls if c.split(" ")[0] in ("PUT", "PATCH", "DELETE")]
