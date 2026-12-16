"""The object model. VCF Operations generates describe.xml from this."""
from __future__ import annotations

from aria.ops.definition.adapter_definition import AdapterDefinition
from aria.ops.definition.units import Units
from constants import ADAPTER_INSTANCE_KIND
from constants import ADAPTER_KIND
from constants import ADAPTER_NAME
from constants import ANOMALY_TYPES
from constants import C_NSX_PASS
from constants import C_NSX_USER
from constants import C_SSP_PASS
from constants import C_SSP_USER
from constants import CREDENTIAL_KIND
from constants import HIT_AUTO
from constants import HIT_NSX
from constants import HIT_SSP
from constants import OBJ_FEATURE
from constants import OBJ_NODE
from constants import OBJ_PLATFORM
from constants import OBJ_POLICY
from constants import OBJ_RULE
from constants import OBJ_SERVICE
from constants import OBJ_SITE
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

PERCENT = Units.RATIO.PERCENT
DAYS = Units.TIME.DAYS
HOURS = Units.TIME.HOURS
SECONDS = Units.TIME.SECONDS
GIGABYTES = Units.DATA_SIZE.GIGABYTE
BYTES = Units.DATA_SIZE.BYTE
CORES = Units.MISC.CORES

STATE_HELP = "100 = up, 50 = degraded, 0 = down"


def _define_rule_rollup(group) -> None:  # type: ignore[no-untyped-def]
    group.define_metric("total", "Total Rules", is_discrete=True, is_key_attribute=True)
    group.define_metric("active", "Active Rules", is_discrete=True)
    group.define_metric("unused", "Unused Rules", is_discrete=True, is_key_attribute=True)
    group.define_metric("never_hit", "Unused - Never Hit", is_discrete=True)
    group.define_metric("stale", "Unused - Stale", is_discrete=True)
    group.define_metric("unused_pct", "Unused Rules (%)", unit=PERCENT, is_key_attribute=True)
    group.define_metric("new", "New Rules (Grace Period)", is_discrete=True)
    group.define_metric("disabled", "Disabled Rules", is_discrete=True)
    group.define_metric("exempt", "Exempt Rules", is_discrete=True)
    group.define_metric("unknown", "Rules With Unknown Usage", is_discrete=True)
    group.define_metric("hits_total", "Hits (Cumulative)")
    group.define_metric("hits_delta", "Hits (Last Collection)")


def _define_resources(object_type) -> None:  # type: ignore[no-untyped-def]
    cpu = object_type.define_group("cpu", "CPU")
    cpu.define_metric("used_cores_1m", "Used (1 Min Avg)", unit=CORES)
    cpu.define_metric("used_cores_5m", "Used (5 Min Avg)", unit=CORES)
    cpu.define_metric("used_cores_15m", "Used (15 Min Avg)", unit=CORES)
    cpu.define_metric("allocated_cores", "Allocated", unit=CORES)
    cpu.define_metric("utilization_pct", "Utilization (%)", unit=PERCENT, is_key_attribute=True)
    memory = object_type.define_group("memory", "Memory")
    memory.define_metric("used_gb", "Used", unit=GIGABYTES)
    memory.define_metric("allocated_gb", "Allocated", unit=GIGABYTES)
    memory.define_metric("utilization_pct", "Utilization (%)", unit=PERCENT, is_key_attribute=True)
    storage = object_type.define_group("storage", "Storage")
    storage.define_metric("used_gb", "Used", unit=GIGABYTES)
    storage.define_metric("allocated_gb", "Allocated", unit=GIGABYTES)
    storage.define_metric("utilization_pct", "Utilization (%)", unit=PERCENT, is_key_attribute=True)


def build_definition() -> AdapterDefinition:
    definition = AdapterDefinition(
        ADAPTER_KIND,
        ADAPTER_NAME,
        ADAPTER_INSTANCE_KIND,
        f"{ADAPTER_NAME} Adapter Instance",
    )

    definition.define_string_parameter(
        P_SSP_HOST,
        "SSP FQDN or IP",
        description="The SSP ingress address, as used for the SSP UI.",
    )
    definition.define_string_parameter(
        P_NSX_MANAGERS,
        "NSX Manager VIPs",
        description="Optional, comma separated. Gives an authoritative rule "
        "inventory and proven zero-hit counters. Each entry must match an NSX "
        "site onboarded to SSP. Without it, the rule inventory comes from SSP "
        "Rule Analysis.",
        required=False,
        advanced=True,
    )
    definition.define_int_parameter(
        P_UNUSED_DAYS,
        "Unused Rule Threshold (days)",
        description="A rule with no hits for this many days is reported as unused.",
        default=90,
        advanced=True,
    )
    definition.define_int_parameter(
        P_GRACE_DAYS,
        "New Rule Grace Period (days)",
        description="A rule created or changed within this period is not judged.",
        default=30,
        advanced=True,
    )
    definition.define_string_parameter(
        P_EXEMPT_REGEX,
        "Exempt Rule Pattern",
        description="Optional regular expression matched against rule and policy "
        "names, for rules that are expected to stay quiet such as break-glass or "
        "disaster recovery rules.",
        required=False,
        advanced=True,
    )
    definition.define_enum_parameter(
        P_HIT_SOURCE,
        [HIT_AUTO, HIT_SSP, HIT_NSX],
        "Rule Hit Source",
        description="AUTO uses SSP metrics, and fills gaps from NSX when NSX "
        "Managers are configured.",
        default=HIT_AUTO,
        advanced=True,
    )
    definition.define_int_parameter(
        P_MAX_RULES,
        "Maximum Rule Objects",
        description="Protects VCF Operations from unexpected object growth.",
        default=20000,
        advanced=True,
    )
    definition.define_enum_parameter(
        P_FORWARD_ALARMS,
        ["true", "false"],
        "Forward SSP Alarms as Events",
        description="Raises open SSP alarms of medium severity or higher as events.",
        default="true",
        advanced=True,
    )
    definition.define_enum_parameter(
        P_VALIDATE_CERTS,
        ["true", "false"],
        "Validate Certificates",
        description="Validates SSP and NSX certificates against those accepted in "
        "VCF Operations. Turn off only in a lab.",
        default="true",
        advanced=True,
    )
    definition.define_int_parameter(
        P_SSP_PORT, "SSP HTTPS Port", default=443, required=False, advanced=True
    )
    definition.define_int_parameter(
        P_HTTP_TIMEOUT,
        "HTTP Timeout (seconds)",
        default=60,
        required=False,
        advanced=True,
    )
    # A reserved key read by the collector to size the adapter container.
    definition.define_int_parameter(
        "container_memory_limit",
        "Adapter Memory Limit (MB)",
        description="Maximum memory for the container running this adapter instance.",
        default=1024,
        advanced=True,
    )

    credential = definition.define_credential_type(CREDENTIAL_KIND, "SSP Credential")
    credential.define_string_parameter(C_SSP_USER, "SSP Username")
    credential.define_password_parameter(C_SSP_PASS, "SSP Password")
    credential.define_string_parameter(C_NSX_USER, "NSX Username", required=False)
    credential.define_password_parameter(C_NSX_PASS, "NSX Password", required=False)

    _define_platform(definition)
    _define_feature(definition)
    _define_service(definition)
    _define_node(definition)
    _define_site(definition)
    _define_policy(definition)
    _define_rule(definition)
    return definition


def _define_platform(definition: AdapterDefinition) -> None:
    platform = definition.define_object_type(OBJ_PLATFORM, "SSP Platform")
    platform.define_string_identifier("platform_id", "Platform ID")

    health = platform.define_group("health", "Health")
    health.define_metric("platform_state", f"Platform State ({STATE_HELP})", is_key_attribute=True)
    health.define_metric("api_reachable", "API Reachable (1 = yes)", is_discrete=True)
    health.define_string_property("platform_status", "Platform Status")
    health.define_string_property("api_error", "API Error")

    features = platform.define_group("features", "Features")
    for key, label in (("total", "Total"), ("up", "Up"), ("degraded", "Degraded"), ("down", "Down")):
        features.define_metric(key, label, is_discrete=True)
    services = platform.define_group("services", "Service Categories")
    for key, label in (("total", "Total"), ("up", "Up"), ("degraded", "Degraded"), ("down", "Down")):
        services.define_metric(key, label, is_discrete=True)

    _define_resources(platform)

    network = platform.define_group("network", "Network")
    network.define_metric("transmit", "Transmit Rate")
    network.define_metric("receive", "Receive Rate")
    network.define_metric("total", "Total Rate")

    capacity = platform.define_group("capacity", "Capacity")
    capacity.define_metric("node_count", "Nodes", is_discrete=True)
    capacity.define_metric("workers_desired", "Worker Nodes Desired", is_discrete=True)
    capacity.define_metric("workers_realized", "Worker Nodes Realized", is_discrete=True)
    capacity.define_metric("controllers_desired", "Controller Nodes Desired", is_discrete=True)
    capacity.define_metric("controllers_realized", "Controller Nodes Realized", is_discrete=True)

    messaging = platform.define_group("messaging", "Messaging")
    messaging.define_metric("byte_in_rate", "Bytes In Rate")
    messaging.define_metric("byte_out_rate", "Bytes Out Rate")
    messaging.define_metric("request_rate", "Request Rate")

    cluster = platform.define_group("cluster_metrics", "Cluster Metrics")
    cluster.define_metric("cpu_pct", "CPU Usage (%)", unit=PERCENT)
    cluster.define_metric("memory_pct", "Memory Usage (%)", unit=PERCENT)
    cluster.define_metric("disk_pct", "Disk Usage (%)", unit=PERCENT)

    alarms = platform.define_group("alarms", "SSP Alarms")
    alarms.define_metric("open_total", "Open", is_discrete=True, is_key_attribute=True)
    alarms.define_metric("open_critical", "Open Critical", is_discrete=True)
    alarms.define_metric("open_high", "Open High", is_discrete=True)
    alarms.define_metric("open_medium", "Open Medium", is_discrete=True)
    alarms.define_metric("open_informational", "Open Informational", is_discrete=True)

    backup = platform.define_group("backup", "Backup")
    backup.define_metric("has_success", "Successful Backup Exists (1 = yes)", is_discrete=True)
    backup.define_metric("hours_since_success", "Time Since Last Success", unit=HOURS)
    backup.define_metric("last_state", f"Last Backup State ({STATE_HELP})")
    backup.define_string_property("last_status", "Last Backup Status")
    backup.define_string_property("last_success_time", "Last Successful Backup")

    license_group = platform.define_group("license", "Licensing")
    license_group.define_metric("count", "Licenses", is_discrete=True)
    license_group.define_metric("days_to_expiry", "Days to Earliest Expiry", unit=DAYS)
    license_group.define_string_property("earliest_expiry", "Earliest Expiry")

    rules = platform.define_group("rules", "DFW Rules")
    _define_rule_rollup(rules)
    rules.define_metric("tracking_ok", "Usage Tracking Healthy (1 = yes)", is_discrete=True)
    rules.define_metric("coverage_complete", "Inventory and Counters Complete (1 = yes)", is_discrete=True)
    rules.define_metric("truncated", "Rules Not Collected", is_discrete=True)
    rules.define_string_property("hit_source", "Hit Source In Use")
    rules.define_string_property("inventory_source", "Inventory Source In Use")
    rules.define_string_property("metric_keys", "Rule Metric Keys In Use")
    rules.define_numeric_property("unused_threshold_days", "Unused Threshold (days)")

    collection = platform.define_group("collection", "Collection")
    collection.define_metric("duration_s", "Duration", unit=SECONDS)
    collection.define_metric("sections_failed", "Sections Failed", is_discrete=True)
    collection.define_string_property("errors", "Last Errors")

    config = platform.define_group("config", "Configuration")
    config.define_string_property("cluster_id", "Cluster ID")
    config.define_string_property("cluster_name", "Cluster Name")
    config.define_string_property("product_version", "Product Version")
    config.define_string_property("k8s_version", "Kubernetes Version")
    config.define_string_property("form_factor", "Form Factor (Desired)")
    config.define_string_property("form_factor_realized", "Form Factor (Realized)")
    config.define_string_property("form_factor_transition", "Form Factor Transition")
    config.define_string_property("ingress_url", "Ingress URL")
    config.define_string_property("message_bus_endpoint", "Message Bus Endpoint")


def _define_feature(definition: AdapterDefinition) -> None:
    feature = definition.define_object_type(OBJ_FEATURE, "SSP Feature")
    feature.define_string_identifier("platform_id", "Platform ID")
    feature.define_string_identifier("feature_name", "Feature")

    status = feature.define_group("status", "Status")
    status.define_metric("state", f"State ({STATE_HELP})", is_key_attribute=True)
    status.define_string_property("text", "Status")

    services = feature.define_group("services", "Services")
    for key, label in (("total", "Total"), ("up", "Up"), ("degraded", "Degraded"), ("down", "Down")):
        services.define_metric(key, label, is_discrete=True)
    services.define_string_property("not_up", "Services Not Up")

    replicas = feature.define_group("replicas", "Replicas")
    replicas.define_metric("ready", "Ready", is_discrete=True)
    replicas.define_metric("total", "Total", is_discrete=True)
    replicas.define_metric("ready_pct", "Ready (%)", unit=PERCENT)


def _define_service(definition: AdapterDefinition) -> None:
    service = definition.define_object_type(OBJ_SERVICE, "SSP Service Category")
    service.define_string_identifier("platform_id", "Platform ID")
    service.define_string_identifier("service_name", "Service Category")

    status = service.define_group("status", "Status")
    status.define_metric("state", f"State ({STATE_HELP})", is_key_attribute=True)
    status.define_string_property("text", "Status")
    _define_resources(service)


def _define_node(definition: AdapterDefinition) -> None:
    node = definition.define_object_type(OBJ_NODE, "SSP Node")
    node.define_string_identifier("platform_id", "Platform ID")
    node.define_string_identifier("node_id", "Node ID")

    usage = node.define_group("usage", "Usage")
    usage.define_metric("cpu_pct", "CPU (%)", unit=PERCENT, is_key_attribute=True)
    usage.define_metric("memory_pct", "Memory (%)", unit=PERCENT, is_key_attribute=True)
    usage.define_metric("disk_pct", "Disk (%)", unit=PERCENT, is_key_attribute=True)


def _define_site(definition: AdapterDefinition) -> None:
    site = definition.define_object_type(OBJ_SITE, "NSX Site")
    site.define_string_identifier("platform_id", "Platform ID")
    site.define_string_identifier("site_id", "Site ID")

    status = site.define_group("status", "Status")
    status.define_metric("connection_state", f"Connection State ({STATE_HELP})", is_key_attribute=True)
    status.define_metric("cluster_state", f"Cluster State ({STATE_HELP})")
    status.define_metric("infra_agent_up", "Infrastructure Sync Agent Up (1 = yes)", is_discrete=True)
    status.define_metric("inventory_agent_up", "Inventory Sync Agent Up (1 = yes)", is_discrete=True)
    status.define_metric("failed_conditions", "Failed Conditions", is_discrete=True)
    status.define_string_property("connection_status", "Connection Status")
    status.define_string_property("cluster_status", "Cluster Status")
    status.define_string_property("failed_condition_names", "Failed Condition Names")

    config = site.define_group("config", "Configuration")
    config.define_string_property("site_name", "Site Name")
    config.define_string_property("site_type", "Site Type")
    config.define_string_property("nsx_version", "NSX Version")
    config.define_string_property("hostname", "Hostname")
    config.define_string_property("nsx_cluster_id", "NSX Cluster ID")

    rules = site.define_group("rules", "DFW Rules")
    _define_rule_rollup(rules)

    analysis = site.define_group("analysis", "Rule Analysis")
    for anomaly in ANOMALY_TYPES:
        analysis.define_metric(anomaly.lower(), anomaly.title(), is_discrete=True)
    analysis.define_metric("anomalies_total", "Anomalies", is_discrete=True, is_key_attribute=True)
    analysis.define_metric("rules_analyzed", "Rules Analyzed", is_discrete=True)
    analysis.define_metric("rules_ignored", "Rules Ignored", is_discrete=True)
    analysis.define_metric("age_hours", "Time Since Last Analysis", unit=HOURS)
    analysis.define_metric("report_is_stale", "Report Is Stale (1 = yes)", is_discrete=True)
    analysis.define_string_property("last_status", "Last Analysis Status")
    analysis.define_string_property("failure_reason", "Failure Reason")


def _define_policy(definition: AdapterDefinition) -> None:
    policy = definition.define_object_type(OBJ_POLICY, "DFW Security Policy")
    policy.define_string_identifier("platform_id", "Platform ID")
    policy.define_string_identifier("site_id", "Site ID")
    policy.define_string_identifier("path", "Policy Path")

    rules = policy.define_group("rules", "DFW Rules")
    _define_rule_rollup(rules)

    config = policy.define_group("config", "Configuration")
    config.define_string_property("path", "Path")
    config.define_string_property("category", "Category")
    config.define_numeric_property("sequence_number", "Sequence Number")
    config.define_string_property("system_owned", "System Owned")


def _define_rule(definition: AdapterDefinition) -> None:
    rule = definition.define_object_type(OBJ_RULE, "DFW Rule")
    rule.define_string_identifier("platform_id", "Platform ID")
    rule.define_string_identifier("site_id", "Site ID")
    rule.define_string_identifier("path", "Rule Path")

    hits = rule.define_group("hits", "Hits")
    hits.define_metric("total", "Hits (Cumulative)", is_key_attribute=True)
    hits.define_metric("delta", "Hits (Last Collection)", is_key_attribute=True)
    hits.define_metric("sessions", "Sessions (Cumulative)")
    hits.define_metric("packets", "Packets (Cumulative)")
    hits.define_metric("bytes", "Bytes (Cumulative)", unit=BYTES)
    hits.define_metric("popularity_index", "Popularity Index")
    hits.define_string_property("evidence", "Counter Source")
    hits.define_string_property("counter_reset", "Counter Reset Detected")

    usage = rule.define_group("usage", "Usage")
    usage.define_metric("is_unused", "Unused (1 = yes)", is_discrete=True, is_key_attribute=True)
    usage.define_metric("days_since_last_hit", "Days Since Last Hit", unit=DAYS, is_key_attribute=True)
    usage.define_metric("age_days", "Days Since Created or Changed", unit=DAYS)
    usage.define_string_property("state", "Usage State")
    usage.define_string_property("last_hit_time", "Last Hit Time")
    usage.define_string_property("last_hit_confidence", "Last Hit Source")

    # Read back through the Suite API on the next collection.
    tracking = rule.define_group("tracking", "Tracking")
    tracking.define_metric("last_hit_epoch_s", "Last Hit (Epoch Seconds)")
    tracking.define_metric("first_seen_epoch_s", "First Seen (Epoch Seconds)")

    config = rule.define_group("config", "Configuration")
    config.define_numeric_property("rule_id", "Rule ID")
    config.define_string_property("path", "Path")
    config.define_string_property("policy_name", "Policy")
    config.define_string_property("action", "Action")
    config.define_string_property("direction", "Direction")
    config.define_string_property("ip_protocol", "IP Protocol")
    config.define_string_property("source_groups", "Sources")
    config.define_string_property("destination_groups", "Destinations")
    config.define_string_property("services", "Services")
    config.define_string_property("scope", "Applied To")
    config.define_string_property("disabled", "Disabled")
    config.define_string_property("logged", "Logged")
    config.define_string_property("notes", "Notes")
    config.define_string_property("is_default", "Default Rule")
    config.define_string_property("inventory_source", "Inventory Source")
    config.define_string_property("created", "Created")
    config.define_string_property("last_modified", "Last Modified")
    config.define_string_property("last_modified_user", "Last Modified By")
