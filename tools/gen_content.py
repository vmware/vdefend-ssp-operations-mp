#!/usr/bin/env python3
"""Generates the pack's alerts, traversal, list views, dashboards, and icons.

Keeping one source here means every metric key is checked by the tests in a single
pass. Run it after changing thresholds or layouts, then commit the generated files:

    python3 tools/gen_content.py

The dashboard and view structures follow real exports from VCF Operations, because
the SDK publishes no schema for them.
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Sequence
from typing import Tuple
from xml.sax.saxutils import escape
from xml.sax.saxutils import quoteattr

ROOT = Path(__file__).resolve().parent.parent
KIND = "vDefendSSP"
NAMESPACE = uuid.uuid5(uuid.NAMESPACE_DNS, "vdefend-ssp.management-pack")

PLATFORM = "ssp_platform"
FEATURE = "ssp_feature"
SERVICE = "ssp_service"
NODE = "ssp_node"
SITE = "ssp_site"
POLICY = "dfw_policy"
RULE = "dfw_rule"

KIND_LABELS = {
    PLATFORM: "SSP Platform",
    FEATURE: "SSP Feature",
    SERVICE: "SSP Service Category",
    NODE: "SSP Node",
    SITE: "NSX Site",
    POLICY: "DFW Security Policy",
    RULE: "DFW Rule",
}


def stable_id(*parts: str) -> str:
    return str(uuid.uuid5(NAMESPACE, "/".join(parts)))


# ------------------------------------------------------------------------- alerts
TYPE_APPLICATION = 15
SUB_AVAILABILITY = 18
SUB_PERFORMANCE = 19
SUB_CAPACITY = 20
SUB_COMPLIANCE = 21
SUB_CONFIGURATION = 22

# (symptom id, severity, metric key, operator, value)
Symptom = Tuple[str, str, str, str, float]

ALERTS: List[Dict[str, Any]] = [
    {
        "id": "api_unreachable",
        "kind": PLATFORM,
        "name": "SSP API is unreachable from the collector",
        "description": "The adapter could not read platform status from SSP. The API error is on the object as Health|API Error.",
        "severity": "critical",
        "impact": "health",
        "subtype": SUB_AVAILABILITY,
        "symptoms": [("api_unreachable", "critical", "health|api_reachable", "=", 0)],
        "recommendation": "Check the Health|API Error property, then SSP ingress, DNS, the certificate, and the account. An HTTP 401 or 403 points to the credential or role.",
    },
    {
        "id": "platform_down",
        "kind": PLATFORM,
        "name": "SSP platform is down",
        "description": "SSP reports overall platform health as DOWN.",
        "severity": "critical",
        "impact": "health",
        "subtype": SUB_AVAILABILITY,
        "symptoms": [("platform_down", "critical", "health|platform_state", "=", 0)],
        "recommendation": "Review the SSP Feature and Service Category objects to find what is down, then use the SSP Installer diagnostics page for pods and nodes.",
    },
    {
        "id": "platform_degraded",
        "kind": PLATFORM,
        "name": "SSP platform is degraded",
        "description": "SSP reports overall platform health as partially up or degraded.",
        "severity": "warning",
        "impact": "health",
        "subtype": SUB_AVAILABILITY,
        "symptoms": [("platform_degraded", "warning", "health|platform_state", "=", 50)],
        "recommendation": "Review the SSP Feature objects for services that are not up. The Services Not Up property names them.",
    },
    {
        "id": "platform_storage",
        "kind": PLATFORM,
        "name": "SSP storage utilization is high",
        "description": "Platform storage is running out. SSP pauses flow ingestion when disk pressure is high.",
        "severity": "automatic",
        "impact": "risk",
        "subtype": SUB_CAPACITY,
        "symptoms": [
            ("platform_storage_warning", "warning", "storage|utilization_pct", ">=", 85),
            ("platform_storage_critical", "critical", "storage|utilization_pct", ">=", 95),
        ],
        "recommendation": "Review flow retention and consider scaling the form factor or storage. Check which Service Category holds the most storage.",
    },
    {
        "id": "platform_memory",
        "kind": PLATFORM,
        "name": "SSP memory utilization is high",
        "description": "Platform memory use has stayed above the threshold.",
        "severity": "warning",
        "impact": "risk",
        "subtype": SUB_CAPACITY,
        "symptoms": [("platform_memory", "warning", "memory|utilization_pct", ">=", 90)],
        "recommendation": "Review SSP Service Category memory, and consider scaling the form factor.",
    },
    {
        "id": "platform_cpu",
        "kind": PLATFORM,
        "name": "SSP CPU utilization is high",
        "description": "Platform CPU use has stayed above the threshold.",
        "severity": "warning",
        "impact": "risk",
        "subtype": SUB_PERFORMANCE,
        "wait": 3,
        "symptoms": [("platform_cpu", "warning", "cpu|utilization_pct", ">=", 85)],
        "recommendation": "Review SSP Service Category CPU, and consider scaling the form factor.",
    },
    {
        "id": "feature_down",
        "kind": FEATURE,
        "name": "SSP feature is down",
        "description": "A deployed vDefend feature on SSP reports DOWN.",
        "severity": "critical",
        "impact": "health",
        "subtype": SUB_AVAILABILITY,
        "symptoms": [("feature_down", "critical", "status|state", "=", 0)],
        "recommendation": "Check the Services Not Up and Replicas values on this object, then review the feature on the SSP System page.",
    },
    {
        "id": "feature_degraded",
        "kind": FEATURE,
        "name": "SSP feature is degraded",
        "description": "A deployed vDefend feature on SSP is partially up.",
        "severity": "warning",
        "impact": "health",
        "subtype": SUB_AVAILABILITY,
        "symptoms": [("feature_degraded", "warning", "status|state", "=", 50)],
        "recommendation": "Check the Services Not Up and Replicas values on this object.",
    },
    {
        "id": "service_unhealthy",
        "kind": SERVICE,
        "name": "SSP service category is unhealthy",
        "description": "A platform service category reports DOWN or degraded.",
        "severity": "automatic",
        "impact": "health",
        "subtype": SUB_AVAILABILITY,
        "symptoms": [
            ("service_degraded", "warning", "status|state", "=", 50),
            ("service_down", "critical", "status|state", "=", 0),
        ],
        "recommendation": "Review the affected service on the SSP System page, and its resource use on this object.",
    },
    {
        "id": "node_disk",
        "kind": NODE,
        "name": "SSP node disk usage is high",
        "description": "Disk use on an SSP Kubernetes node is above the threshold.",
        "severity": "automatic",
        "impact": "risk",
        "subtype": SUB_CAPACITY,
        "symptoms": [
            ("node_disk_warning", "warning", "usage|disk_pct", ">=", 85),
            ("node_disk_critical", "critical", "usage|disk_pct", ">=", 95),
        ],
        "recommendation": "Review storage on the node, and review SSP capacity for the deployed form factor.",
    },
    {
        "id": "alarms_critical",
        "kind": PLATFORM,
        "name": "SSP has open critical alarms",
        "description": "One or more critical alarms are open on SSP. They are also raised as events on this object.",
        "severity": "critical",
        "impact": "health",
        "subtype": SUB_AVAILABILITY,
        "symptoms": [("alarms_critical", "critical", "alarms|open_critical", ">", 0)],
        "recommendation": "Open System, Alarms in SSP, and follow the recommended action and KB article on each alarm.",
    },
    {
        "id": "alarms_high",
        "kind": PLATFORM,
        "name": "SSP has open high severity alarms",
        "description": "One or more high severity alarms are open on SSP.",
        "severity": "immediate",
        "impact": "health",
        "subtype": SUB_AVAILABILITY,
        "symptoms": [("alarms_high", "immediate", "alarms|open_high", ">", 0)],
        "recommendation": "Open System, Alarms in SSP, and follow the recommended action on each alarm.",
    },
    {
        "id": "site_disconnected",
        "kind": SITE,
        "name": "NSX site connection to SSP is unhealthy",
        "description": "SSP reports an unhealthy connection to this NSX site. Rule metrics and inventory from the site may stop updating.",
        "severity": "critical",
        "impact": "health",
        "subtype": SUB_AVAILABILITY,
        "symptoms": [("site_disconnected", "critical", "status|connection_state", "=", 0)],
        "recommendation": "Check the Failed Condition Names property, NSX Manager reachability from SSP, and certificates.",
    },
    {
        "id": "site_agents",
        "kind": SITE,
        "name": "SSP sync agent on the NSX site is not up",
        "description": "An SSP sync agent on this NSX site is not up, so its configuration and inventory may be stale.",
        "severity": "warning",
        "impact": "health",
        "subtype": SUB_AVAILABILITY,
        "symptom_operator": "or",
        "symptoms": [
            ("site_infra_agent", "warning", "status|infra_agent_up", "=", 0),
            ("site_inventory_agent", "warning", "status|inventory_agent_up", "=", 0),
        ],
        "recommendation": "Review the site on the SSP Sites page, and the agent status on NSX Manager.",
    },
    {
        "id": "backup_missing",
        "kind": PLATFORM,
        "name": "SSP has no successful backup",
        "description": "SSP has no record of a successful backup.",
        "severity": "warning",
        "impact": "risk",
        "subtype": SUB_CONFIGURATION,
        "symptoms": [("backup_missing", "warning", "backup|has_success", "=", 0)],
        "recommendation": "Configure and run SSP backups before relying on the platform for security operations.",
    },
    {
        "id": "backup_stale",
        "kind": PLATFORM,
        "name": "SSP backup is out of date",
        "description": "The most recent successful SSP backup is older than 48 hours.",
        "severity": "warning",
        "impact": "risk",
        "subtype": SUB_CONFIGURATION,
        "symptoms": [("backup_stale", "warning", "backup|hours_since_success", ">", 48)],
        "recommendation": "Check the recurring backup schedule and the backup target. Adjust this threshold if your schedule is less frequent.",
    },
    {
        "id": "backup_failed",
        "kind": PLATFORM,
        "name": "Last SSP backup failed",
        "description": "The most recent SSP backup attempt failed.",
        "severity": "immediate",
        "impact": "risk",
        "subtype": SUB_CONFIGURATION,
        "symptoms": [("backup_failed", "immediate", "backup|last_state", "=", 0)],
        "recommendation": "Review the backup error in SSP, then check the backup target and its credentials.",
    },
    {
        "id": "license_expiring",
        "kind": PLATFORM,
        "name": "SSP license is expiring",
        "description": "The earliest license on SSP is close to expiry.",
        "severity": "automatic",
        "impact": "risk",
        "subtype": SUB_COMPLIANCE,
        "symptoms": [
            ("license_warning", "warning", "license|days_to_expiry", "<", 30),
            ("license_critical", "critical", "license|days_to_expiry", "<", 7),
        ],
        "recommendation": "Renew the license through License Hub before it expires.",
    },
    {
        "id": "site_unused_rules",
        "kind": SITE,
        "name": "High share of unused DFW rules on the NSX site",
        "description": "At least 20 percent of the judged DFW rules on this site are unused.",
        "severity": "info",
        "impact": "efficiency",
        "subtype": SUB_COMPLIANCE,
        "symptoms": [("site_unused_rules", "info", "rules|unused_pct", ">=", 20)],
        "recommendation": "Open the Rule Hits and Unused Rules dashboard. Confirm each rule with its owner, because a quiet rule can still be needed, such as for disaster recovery or quarterly jobs. Add intended exceptions to the Exempt Rule Pattern.",
    },
    {
        "id": "policy_unused_rules",
        "kind": POLICY,
        "name": "Most rules in the DFW policy are unused",
        "description": "At least half of the judged rules in this security policy are unused.",
        "severity": "info",
        "impact": "efficiency",
        "subtype": SUB_COMPLIANCE,
        "symptoms": [("policy_unused_rules", "info", "rules|unused_pct", ">=", 50)],
        "recommendation": "Review whether this policy is still needed, and confirm with its owner before removing any rule.",
    },
    {
        "id": "rule_conflicts",
        "kind": SITE,
        "name": "Rule Analysis found contradicting DFW rules",
        "description": "The latest Rule Analysis reported contradictions between rules on this site.",
        "severity": "warning",
        "impact": "risk",
        "subtype": SUB_COMPLIANCE,
        "symptoms": [("rule_conflicts", "warning", "analysis|contradiction", ">", 0)],
        "recommendation": "Open Security, Distributed Firewall, Rule Analysis in NSX Manager and review the contradiction anomalies.",
    },
    {
        "id": "analysis_old",
        "kind": SITE,
        "name": "Rule Analysis has not run recently",
        "description": "The latest Rule Analysis finished more than eight days ago.",
        "severity": "info",
        "impact": "efficiency",
        "subtype": SUB_CONFIGURATION,
        "symptoms": [("analysis_old", "info", "analysis|age_hours", ">", 192)],
        "recommendation": "Check the Auto Analysis schedule. Adjust this threshold if you run analysis monthly or quarterly.",
    },
    {
        "id": "tracking_off",
        "kind": PLATFORM,
        "name": "DFW rule usage tracking is not running",
        "description": "The adapter could not read previous rule state from VCF Operations, so rule usage was not evaluated. Stored state is preserved.",
        "severity": "warning",
        "impact": "health",
        "subtype": SUB_CONFIGURATION,
        "wait": 3,
        "symptoms": [("tracking_off", "warning", "rules|tracking_ok", "=", 0)],
        "recommendation": "Check Collection|Last Errors on this object, and that the Cloud Proxy can reach the Suite API.",
    },
    {
        "id": "coverage_partial",
        "kind": PLATFORM,
        "name": "DFW rule inventory or counters are incomplete",
        "description": "Rule usage is based on partial data, so some rules may be missing or show as unknown.",
        "severity": "warning",
        "impact": "health",
        "subtype": SUB_CONFIGURATION,
        "wait": 3,
        "symptoms": [("coverage_partial", "warning", "rules|coverage_complete", "=", 0)],
        "recommendation": "Activate Rule Analysis on SSP, or add NSX Manager VIPs and NSX credentials to the adapter instance.",
    },
    {
        "id": "rules_truncated",
        "kind": PLATFORM,
        "name": "DFW rule count exceeds the configured limit",
        "description": "Some rules were not collected because of the Maximum Rule Objects setting.",
        "severity": "warning",
        "impact": "health",
        "subtype": SUB_CONFIGURATION,
        "symptoms": [("rules_truncated", "warning", "rules|truncated", ">", 0)],
        "recommendation": "Raise Maximum Rule Objects after checking VCF Operations sizing.",
    },
    {
        "id": "collection_partial",
        "kind": PLATFORM,
        "name": "SSP collection is partly failing",
        "description": "One or more collection sections have failed, while others still report.",
        "severity": "info",
        "impact": "health",
        "subtype": SUB_CONFIGURATION,
        "wait": 3,
        "symptoms": [("collection_partial", "info", "collection|sections_failed", ">", 0)],
        "recommendation": "Read Collection|Last Errors on this object. An HTTP 403 on one section usually means the account role needs widening.",
    },
]


def _symptom_id(symptom: str) -> str:
    return f"SymptomDefinition-{KIND}-{symptom}"


def _recommendation_id(alert: str) -> str:
    return f"Recommendation-{KIND}-{alert}"


def render_alerts() -> str:
    lines = ['<?xml version="1.0" encoding="UTF-8"?>', "<alertContent>", "    <AlertDefinitions>"]
    for alert in ALERTS:
        symptoms = alert["symptoms"]
        lines.append(
            f'        <AlertDefinition adapterKind="{KIND}" '
            f"description={quoteattr(alert['description'])} "
            f'id="AlertDefinition-{KIND}-{alert["id"]}" '
            f"name={quoteattr(alert['name'])} "
            f'resourceKind="{alert["kind"]}" subType="{alert["subtype"]}" '
            f'type="{TYPE_APPLICATION}" waitCycle="1" cancelCycle="1">'
        )
        lines.append(f'            <State severity="{alert["severity"]}">')
        if len(symptoms) == 1:
            lines.append(
                '                <SymptomSet applyOn="self" aggregation="any" '
                f'operator="and" ref="{_symptom_id(symptoms[0][0])}"/>'
            )
        else:
            lines.append(
                '                <SymptomSet applyOn="self" aggregation="any" operator="or">'
            )
            for symptom in symptoms:
                lines.append(f'                    <Symptom ref="{_symptom_id(symptom[0])}"/>')
            lines.append("                </SymptomSet>")
        lines.append(f'                <Impact key="{alert["impact"]}" type="badge"/>')
        lines.append("                <Recommendations>")
        lines.append(
            f'                    <Recommendation priority="1" ref="{_recommendation_id(alert["id"])}"/>'
        )
        lines.append("                </Recommendations>")
        lines.append("            </State>")
        lines.append("        </AlertDefinition>")
    lines.append("    </AlertDefinitions>")
    lines.append("    <SymptomDefinitions>")
    for alert in ALERTS:
        for symptom_id, severity, key, operator, value in alert["symptoms"]:
            wait = alert.get("wait", 2)
            lines.append(
                f'        <SymptomDefinition adapterKind="{KIND}" '
                f'id="{_symptom_id(symptom_id)}" '
                f"name={quoteattr(alert['name'] + ' (' + severity + ')')} "
                f'resourceKind="{alert["kind"]}" waitCycle="{wait}" cancelCycle="2">'
            )
            lines.append(f'            <State severity="{severity}">')
            lines.append(
                f'                <Condition instanced="false" key="{key}" '
                f"operator={quoteattr(operator)} thresholdType=\"static\" "
                f'type="metric" value="{value}" valueType="numeric"/>'
            )
            lines.append("            </State>")
            lines.append("        </SymptomDefinition>")
    lines.append("    </SymptomDefinitions>")
    lines.append("    <Recommendations>")
    for alert in ALERTS:
        lines.append(f'        <Recommendation key="{_recommendation_id(alert["id"])}">')
        lines.append(f"            <Description>{escape(alert['recommendation'])}</Description>")
        lines.append("        </Recommendation>")
    lines.append("    </Recommendations>")
    lines.append("</alertContent>")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------- traversal
def render_traversal() -> str:
    def node(kind: str, relation: str = "child") -> str:
        return f"{KIND}::{kind}::{relation}"

    root = f"{KIND}::{PLATFORM}"
    paths = [
        f"{root}||{node(FEATURE)}",
        f"{root}||{node(SERVICE)}",
        f"{root}||{node(NODE)}",
        f"{root}||{node(SITE)}||{node(POLICY)}||{node(RULE)}",
    ]
    body = "\n".join(f'            <ResourcePath path="{path}"/>' for path in paths)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<AdapterKind key="{KIND}" version="1">
    <TraversalSpecKinds>
        <TraversalSpecKind name="vDefend SSP Environment"
                           rootAdapterKind="{KIND}" rootResourceKind="{PLATFORM}"
                           usedFor="ALL"
                           description="Navigate from an SSP platform to its features, services, nodes, NSX sites, policies, and rules.">
{body}
        </TraversalSpecKind>
    </TraversalSpecKinds>
</AdapterKind>
"""


# -------------------------------------------------------------------------- views
Column = Tuple[str, str, bool, Optional[str]]  # key, label, is property, unit


def _column(kind: str, column: Column, sort: bool) -> str:
    key, label, is_property, unit = column
    unit_line = f'<Property name="preferredUnitId" value="{unit}"/>' if unit else ""
    sort_line = '<Property name="sortCriteria" value="false"/>' if sort else ""
    return f"""<Item><Value>
<Property name="objectType" value="RESOURCE"/>
<Property name="attributeKey" value="{key}"/>
{unit_line}
<Property name="isStringAttribute" value="{str(is_property).lower()}"/>
<Property name="adapterKind" value="{KIND}"/>
<Property name="resourceKind" value="{kind}"/>
<Property name="rollUpType" value="NONE"/>
<Property name="rollUpCount" value="0"/>
<Property name="transformations"><List><Item value="CURRENT"/></List></Property>
<Property name="isProperty" value="{str(is_property).lower()}"/>
<Property name="displayName" value={quoteattr(label)}/>
{sort_line}
<Property name="addTimestampAsColumn" value="false"/>
<Property name="isShowRelativeTimestamp" value="false"/>
</Value></Item>"""


def _filter(metric_key: str, value: float) -> str:
    condition = [
        [
            {
                "condition": "EQUALS",
                "transform": "CURRENT",
                "metricKey": metric_key,
                "metricValue": {"isStringMetric": False, "value": value},
                "businessHours": False,
                "filterType": "metrics",
            }
        ]
    ]
    return json.dumps(condition, separators=(",", ":"))


VIEWS: List[Dict[str, Any]] = [
    {
        "id": "unused_rules",
        "title": "vDefend SSP - Unused DFW Rules",
        "description": "DFW rules with no hits for the unused threshold, or never hit since they were created.",
        "kind": RULE,
        "filter": ("usage|is_unused", 1),
        "sort_column": 3,
        "columns": [
            ("config|policy_name", "Policy", True, None),
            ("usage|state", "Usage State", True, None),
            ("hits|total", "Hits (Cumulative)", False, None),
            ("usage|days_since_last_hit", "Days Since Last Hit", False, "days"),
            ("usage|last_hit_confidence", "Last Hit Source", True, None),
            ("hits|evidence", "Counter Source", True, None),
            ("config|action", "Action", True, None),
            ("config|source_groups", "Sources", True, None),
            ("config|destination_groups", "Destinations", True, None),
            ("config|services", "Services", True, None),
            ("config|last_modified", "Last Modified", True, None),
            ("config|path", "Path", True, None),
        ],
    },
    {
        "id": "busiest_rules",
        "title": "vDefend SSP - Busiest DFW Rules",
        "description": "DFW rules by hits in the last collection.",
        "kind": RULE,
        "sort_column": 1,
        "columns": [
            ("config|policy_name", "Policy", True, None),
            ("hits|delta", "Hits (Last Collection)", False, None),
            ("hits|total", "Hits (Cumulative)", False, None),
            ("usage|state", "Usage State", True, None),
            ("config|action", "Action", True, None),
        ],
    },
    {
        "id": "policy_hygiene",
        "title": "vDefend SSP - Policy Rule Hygiene",
        "description": "Rule usage per DFW security policy.",
        "kind": POLICY,
        "sort_column": 4,
        "columns": [
            ("config|category", "Category", True, None),
            ("rules|total", "Rules", False, None),
            ("rules|active", "Active", False, None),
            ("rules|unused", "Unused", False, None),
            ("rules|unused_pct", "Unused (%)", False, "percent"),
            ("rules|never_hit", "Never Hit", False, None),
            ("rules|stale", "Stale", False, None),
            ("rules|disabled", "Disabled", False, None),
            ("rules|hits_delta", "Hits (Last Collection)", False, None),
        ],
    },
    {
        "id": "feature_health",
        "title": "vDefend SSP - Feature Health",
        "description": "Status of the vDefend features deployed on SSP.",
        "kind": FEATURE,
        "columns": [
            ("status|text", "Status", True, None),
            ("services|up", "Services Up", False, None),
            ("services|total", "Services", False, None),
            ("services|not_up", "Services Not Up", True, None),
            ("replicas|ready_pct", "Replicas Ready (%)", False, "percent"),
        ],
    },
    {
        "id": "service_health",
        "title": "vDefend SSP - Service Categories",
        "description": "Health and resource use of the SSP service categories.",
        "kind": SERVICE,
        "columns": [
            ("status|text", "Status", True, None),
            ("cpu|utilization_pct", "CPU (%)", False, "percent"),
            ("memory|utilization_pct", "Memory (%)", False, "percent"),
            ("storage|utilization_pct", "Storage (%)", False, "percent"),
        ],
    },
    {
        "id": "node_usage",
        "title": "vDefend SSP - Nodes",
        "description": "Resource use of SSP Kubernetes nodes.",
        "kind": NODE,
        "sort_column": 2,
        "columns": [
            ("usage|cpu_pct", "CPU (%)", False, "percent"),
            ("usage|memory_pct", "Memory (%)", False, "percent"),
            ("usage|disk_pct", "Disk (%)", False, "percent"),
        ],
    },
    {
        "id": "site_status",
        "title": "vDefend SSP - NSX Sites",
        "description": "Connection status and rule hygiene per onboarded NSX site.",
        "kind": SITE,
        "columns": [
            ("status|connection_status", "Connection", True, None),
            ("status|cluster_status", "Cluster", True, None),
            ("config|nsx_version", "NSX Version", True, None),
            ("rules|total", "Rules", False, None),
            ("rules|unused_pct", "Unused (%)", False, "percent"),
            ("analysis|anomalies_total", "Anomalies", False, None),
            ("analysis|last_status", "Last Analysis", True, None),
        ],
    },
]


def render_view(view: Dict[str, Any]) -> str:
    view_id = stable_id("view", view["id"])
    kind = view["kind"]
    filter_attribute = ""
    if view.get("filter"):
        filter_attribute = f" filter={quoteattr(_filter(*view['filter']))}"
    sort_index = view.get("sort_column")
    columns = "\n".join(
        _column(kind, column, index == sort_index)
        for index, column in enumerate(view["columns"])
    )
    short = view["id"]
    return f"""<ViewDef id="{view_id}">
<Title>{escape(view['title'])}</Title>
<Description>{escape(view['description'])}</Description>
<SubjectType adapterKind="{KIND}"{filter_attribute} resourceKind="{kind}" type="descendant"/>
<SubjectType adapterKind="{KIND}"{filter_attribute} resourceKind="{kind}" type="self"/>
<Usage>dashboard</Usage>
<Usage>report</Usage>
<Usage>details</Usage>
<Usage>content</Usage>
<Controls>
<Control id="time-interval-selector_{short}" type="time-interval-selector" visible="false">
<Property name="advancedTimeMode" value="false"/>
<Property name="unit" value="DAYS"/>
<Property name="count" value="7"/>
</Control>
<Control id="attributes-selector_{short}" type="attributes-selector" visible="false">
<Property name="attributeInfos"><List>
{columns}
</List></Property>
</Control>
<Control id="pagination-control_{short}" type="pagination-control" visible="true">
<Property name="start" value="0"/>
<Property name="size" value="50"/>
</Control>
<Control id="metadata_{short}" type="metadata" visible="false">
<Property name="maxPointsCount" value="5000"/>
<Property name="hideObjectNameColumn" value="false"/>
<Property name="listTopResultSize" value="-1"/>
</Control>
</Controls>
<DataProviders>
<DataProvider dataType="list-view" id="list-view_{short}"/>
</DataProviders>
<Presentation type="list"/>
</ViewDef>"""


def render_views() -> str:
    body = "\n".join(render_view(view) for view in VIEWS)
    return f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Content>
<Views>
{body}
</Views>
</Content>
"""


# --------------------------------------------------------------------- dashboards
def internal_kind(kinds: Sequence[str], kind: str) -> str:
    return f"resourceKind:id:{kinds.index(kind)}_::_"


def _tag_filter(kind_id: str) -> Dict[str, Any]:
    return {
        "path": [f"/source/kind/kind:{kind_id}"],
        "value": {
            "bus": [],
            "adapterKind": [],
            "kind": [kind_id],
            "exclaim": False,
            "healthRange": [],
            "maintenanceSchedule": [],
            "adapterInstance": [],
            "collector": [],
            "tier": [],
            "state": [],
            "tag": [],
            "day": [],
            "status": [],
        },
    }


def _widget(
    dashboard: str, name: str, kind: str, title: str, coords: Tuple[int, int, int, int], config: Dict[str, Any]
) -> Dict[str, Any]:
    x, y, width, height = coords
    merged = {
        "title": title,
        "refreshInterval": 300,
        "refreshContent": {"refreshContent": True},
    }
    merged.update(config)
    return {
        "collapsed": False,
        "id": stable_id("widget", dashboard, name),
        "gridsterCoords": {"x": x, "y": y, "w": width, "h": height},
        "type": kind,
        "title": title,
        "config": merged,
        "height": -1,
    }


def platform_picker(dashboard: str, kinds: Sequence[str], coords: Tuple[int, int, int, int]) -> Dict[str, Any]:
    kind_id = internal_kind(kinds, PLATFORM)
    return _widget(
        dashboard,
        "picker",
        "ResourceList",
        "1. Select an SSP Platform",
        coords,
        {
            "mode": "all",
            "filterMode": "tagPicker",
            "tagFilter": _tag_filter(kind_id),
            "resource": [],
            "relationshipMode": {"relationshipMode": 0},
            "additionalColumns": [],
            "depth": 1,
            "customFilter": {
                "filter": [{"resourceKind": _custom_filter_kind(PLATFORM), "filterTypes": []}],
                "excludedResources": None,
                "includedResources": None,
            },
            "selectFirstRow": {"selectFirstRow": True},
            "selfProvider": {"selfProvider": False},
        },
    )


def _custom_filter_kind(kind: str) -> str:
    """Encodes a resource kind the way dashboard exports do: length-prefixed fields."""
    return f"002{len(KIND):03d}{KIND}{kind}"


def scoreboard(
    dashboard: str,
    name: str,
    title: str,
    coords: Tuple[int, int, int, int],
    kinds: Sequence[str],
    kind: str,
    metrics: Sequence[Tuple[str, str]],
    columns: int = 4,
) -> Dict[str, Any]:
    kind_id = internal_kind(kinds, kind)
    entries = [
        {
            "metricUnitId": -1,
            "unit": "Auto",
            "metricName": label,
            "metricKey": key,
            "isStringMetric": False,
            "resourceKindName": KIND_LABELS[kind],
            "id": stable_id("metric", dashboard, name, key),
            "resourceKindId": kind_id,
            "colorMethod": 1,
        }
        for key, label in metrics
    ]
    return _widget(
        dashboard,
        name,
        "Scoreboard",
        title,
        coords,
        {
            "visualTheme": 6,
            "maxCellCount": 100,
            "showMetricName": {"showMetricName": True},
            "showDT": {"showDT": False},
            "relationshipMode": 0,
            "valueSize": 24,
            "boxHeight": None,
            "showResourceName": {"showResourceName": False},
            "roundDecimals": None,
            "showMetricUnit": {"showMetricUnit": True},
            "mode": {"layoutMode": "fixedView"},
            "labelSize": 12,
            "metric": {"mode": "resourceKind", "resourceMetrics": [], "resourceKindMetrics": entries},
            "showSparkline": {"showSparkline": True},
            "boxColumns": columns,
            "periodLength": "last24Hour",
            "selfProvider": {"selfProvider": False},
            "resInteractionMode": None,
        },
    )


def view_widget(dashboard: str, view_key: str, title: str, coords: Tuple[int, int, int, int]) -> Dict[str, Any]:
    return _widget(
        dashboard,
        view_key,
        "View",
        title,
        coords,
        {
            "resource": None,
            "traversalSpecId": "",
            "isUpdatedView": True,
            "chartViewItems": [],
            "selectFirstRow": {"selectFirstRow": False},
            "selfProvider": {"selfProvider": False},
            "viewDefinitionId": stable_id("view", view_key),
        },
    )


def metric_chart(
    dashboard: str,
    name: str,
    title: str,
    coords: Tuple[int, int, int, int],
    kinds: Sequence[str],
    kind: str,
    metrics: Sequence[Tuple[str, str]],
) -> Dict[str, Any]:
    kind_id = internal_kind(kinds, kind)
    entries = [
        {
            "colorMethod": 1,
            "id": stable_id("chart", dashboard, name, key),
            "isStringMetric": False,
            "metricKey": key,
            "label": label,
            "metricUnitId": None,
            "orangeBound": None,
            "redBound": None,
            "resourceKindId": kind_id,
            "resourceKindName": KIND_LABELS[kind],
            "unit": None,
            "yellowBound": None,
        }
        for key, label in metrics
    ]
    return _widget(
        dashboard,
        name,
        "MetricChart",
        title,
        coords,
        {
            "metric": {"mode": "resourceKind", "resourceKindMetrics": entries},
            "selfProvider": {"selfProvider": False},
        },
    )


def alert_list(dashboard: str, title: str, coords: Tuple[int, int, int, int]) -> Dict[str, Any]:
    return _widget(
        dashboard,
        "alerts",
        "AlertList",
        title,
        coords,
        {
            "alertImpact": [],
            "mode": "resource",
            "tagFilter": None,
            "alertAction": [],
            "criticalityLevel": [],
            "state": [],
            "type": [],
            "status": [0],
            "relationshipMode": {"relationshipMode": [-1, 0]},
            "selfProvider": {"selfProvider": False},
        },
    )


def text_widget(dashboard: str, title: str, html: str, coords: Tuple[int, int, int, int]) -> Dict[str, Any]:
    return _widget(
        dashboard,
        "notes",
        "TextDisplay",
        title,
        coords,
        {
            "editorData": html,
            "locationFile": "",
            "locationUrl": "",
            "titleLocalized": title,
            "viewModeHTML": True,
        },
    )


def dashboard_document(key: str, name: str, description: str, kinds: Sequence[str], widgets: List[Dict[str, Any]]) -> Dict[str, Any]:
    picker = widgets[0]["id"]
    interactions = [
        {"widgetIdProvider": picker, "type": "resourceId", "widgetIdReceiver": widget["id"]}
        for widget in widgets[1:]
        if widget["type"] != "TextDisplay"
    ]
    return {
        "uuid": stable_id("document", key),
        "entries": {
            "resourceKind": [
                {
                    "resourceKindKey": kind,
                    "internalId": f"resourceKind:id:{index}_::_",
                    "adapterKindKey": KIND,
                }
                for index, kind in enumerate(kinds)
            ]
        },
        "dashboards": [
            {
                "id": stable_id("dashboard", key),
                "name": f"vDefend SSP/{name}",
                "namePath": "vDefend SSP",
                "description": description,
                "shared": True,
                "temporary": False,
                "hidden": False,
                "autoswitchEnabled": False,
                "importAttempts": 0,
                "importComplete": True,
                "columnProportion": "1",
                "columnCount": 1,
                "gridsterMaxColumns": 12,
                "homeTab": False,
                "rank": 0,
                "disabled": False,
                "locked": False,
                "states": [],
                "dashboardNavigations": {},
                "adapterName": KIND,
                "widgets": widgets,
                "widgetInteractions": interactions,
            }
        ],
    }


def health_dashboard() -> Dict[str, Any]:
    key = "health"
    kinds = [PLATFORM]
    widgets = [
        platform_picker(key, kinds, (1, 1, 4, 5)),
        scoreboard(
            key,
            "kpis",
            "2. Platform Health",
            (5, 1, 8, 5),
            kinds,
            PLATFORM,
            [
                ("health|platform_state", "Platform State"),
                ("features|down", "Features Down"),
                ("features|degraded", "Features Degraded"),
                ("alarms|open_critical", "Critical Alarms"),
                ("alarms|open_high", "High Alarms"),
                ("cpu|utilization_pct", "CPU"),
                ("memory|utilization_pct", "Memory"),
                ("storage|utilization_pct", "Storage"),
                ("backup|hours_since_success", "Hours Since Backup"),
                ("license|days_to_expiry", "Days to License Expiry"),
            ],
            columns=5,
        ),
        alert_list(key, "3. Active Alerts", (1, 6, 12, 6)),
        view_widget(key, "feature_health", "4. Features", (1, 12, 6, 7)),
        view_widget(key, "service_health", "5. Service Categories", (7, 12, 6, 7)),
        view_widget(key, "site_status", "6. NSX Sites", (1, 19, 6, 6)),
        view_widget(key, "node_usage", "7. Nodes", (7, 19, 6, 6)),
        metric_chart(
            key,
            "trend",
            "8. Resource Trend",
            (1, 25, 12, 8),
            kinds,
            PLATFORM,
            [
                ("cpu|utilization_pct", "CPU (%)"),
                ("memory|utilization_pct", "Memory (%)"),
                ("storage|utilization_pct", "Storage (%)"),
            ],
        ),
    ]
    return dashboard_document(
        key,
        "Platform Health",
        "Health of the Security Services Platform, its features, services, nodes, and NSX sites.",
        kinds,
        widgets,
    )


def rules_dashboard() -> Dict[str, Any]:
    key = "rules"
    kinds = [PLATFORM]
    notes = (
        "<div><b>How to read this page</b></div>"
        "<div><b>Never hit</b> means the counter is at zero, and the rule is past the new rule grace period.</div>"
        "<div><b>Stale</b> means no counter movement for the unused threshold, 90 days by default.</div>"
        "<div>Days Since Last Hit is a lower bound unless Last Hit Source is OBSERVED.</div>"
        "<div><b>Confirm with the rule owner before removing a rule.</b> "
        "Disaster recovery and quarterly jobs can stay quiet for months.</div>"
    )
    widgets = [
        platform_picker(key, kinds, (1, 1, 4, 5)),
        scoreboard(
            key,
            "kpis",
            "2. DFW Rule Summary",
            (5, 1, 8, 5),
            kinds,
            PLATFORM,
            [
                ("rules|total", "Rules"),
                ("rules|active", "Active"),
                ("rules|unused", "Unused"),
                ("rules|unused_pct", "Unused (%)"),
                ("rules|never_hit", "Never Hit"),
                ("rules|stale", "Stale"),
                ("rules|new", "New"),
                ("rules|disabled", "Disabled"),
                ("rules|exempt", "Exempt"),
                ("rules|hits_delta", "Hits (Last Collection)"),
            ],
            columns=5,
        ),
        view_widget(key, "unused_rules", "3. Unused Rules", (1, 6, 12, 9)),
        view_widget(key, "busiest_rules", "4. Busiest Rules", (1, 15, 6, 8)),
        view_widget(key, "policy_hygiene", "5. Policy Rule Hygiene", (7, 15, 6, 8)),
        metric_chart(
            key,
            "trend",
            "6. Unused Rule Trend",
            (1, 23, 8, 8),
            kinds,
            PLATFORM,
            [
                ("rules|unused", "Unused"),
                ("rules|never_hit", "Never Hit"),
                ("rules|stale", "Stale"),
            ],
        ),
        text_widget(key, "How to Read This Page", notes, (9, 23, 4, 8)),
    ]
    return dashboard_document(
        key,
        "Rule Hits and Unused Rules",
        "Which DFW rules are hit, and which have gone unused.",
        kinds,
        widgets,
    )


# -------------------------------------------------------------------------- icons
def render_icons() -> None:
    from PIL import Image
    from PIL import ImageDraw

    palette = {
        KIND: "#1D6FA5",
        PLATFORM: "#1D6FA5",
        FEATURE: "#2E8B57",
        SERVICE: "#3F7CAC",
        NODE: "#5B6C7D",
        SITE: "#7A5C99",
        POLICY: "#B7791F",
        RULE: "#C05621",
    }

    def shield(size: int, color: str) -> Image.Image:
        image = Image.new("RGBA", (size * 4, size * 4), (0, 0, 0, 0))
        draw = ImageDraw.Draw(image)
        s = size * 4
        outline = [
            (s * 0.5, s * 0.06),
            (s * 0.88, s * 0.2),
            (s * 0.88, s * 0.5),
            (s * 0.78, s * 0.72),
            (s * 0.5, s * 0.94),
            (s * 0.22, s * 0.72),
            (s * 0.12, s * 0.5),
            (s * 0.12, s * 0.2),
        ]
        draw.polygon(outline, fill=color)
        draw.line(
            [(s * 0.32, s * 0.5), (s * 0.45, s * 0.63), (s * 0.7, s * 0.34)],
            fill="white",
            width=max(1, int(s * 0.08)),
            joint="curve",
        )
        return image.resize((size, size), Image.LANCZOS)

    shield(256, palette[KIND]).save(ROOT / "vdefend_ssp.png")
    shield(64, palette[KIND]).save(ROOT / "conf/images/AdapterKind" / f"{KIND}.png")
    for kind in KIND_LABELS:
        shield(64, palette[kind]).save(ROOT / "conf/images/ResourceKind" / f"{kind}.png")


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def main() -> None:
    write(ROOT / "content/alertdefs/vdefend_ssp_alerts.xml", render_alerts())
    write(ROOT / "content/traversalspecs/traversal.xml", render_traversal())
    write(ROOT / "content/reports/vdefend_ssp_views/vdefend_ssp_views.xml", render_views())
    for name, document in (
        ("vdefend_ssp_platform_health", health_dashboard()),
        ("vdefend_ssp_rule_hits", rules_dashboard()),
    ):
        write(
            ROOT / f"content/dashboards/{name}/{name}.json",
            json.dumps(document, indent=2) + "\n",
        )
    render_icons()
    symptoms = sum(len(alert["symptoms"]) for alert in ALERTS)
    print(f"{len(ALERTS)} alerts, {symptoms} symptoms, {len(VIEWS)} views, 2 dashboards")


if __name__ == "__main__":
    main()
