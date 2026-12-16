"""Shared constants for the vDefend Security Services Platform management pack."""

ADAPTER_KIND = "vDefendSSP"
ADAPTER_NAME = "vDefend Security Services Platform"
ADAPTER_INSTANCE_KIND = "vDefendSSP_adapter_instance"
CREDENTIAL_KIND = "ssp_credential"

# Object types
OBJ_PLATFORM = "ssp_platform"
OBJ_FEATURE = "ssp_feature"
OBJ_SERVICE = "ssp_service"
OBJ_NODE = "ssp_node"
OBJ_SITE = "ssp_site"
OBJ_POLICY = "dfw_policy"
OBJ_RULE = "dfw_rule"

# Adapter instance parameters
P_SSP_HOST = "ssp_host"
P_SSP_PORT = "ssp_port"
P_NSX_MANAGERS = "nsx_managers"
P_HIT_SOURCE = "hit_source"
P_UNUSED_DAYS = "unused_threshold_days"
P_GRACE_DAYS = "new_rule_grace_days"
P_EXEMPT_REGEX = "exempt_rule_regex"
P_MAX_RULES = "max_rule_objects"
P_FORWARD_ALARMS = "forward_alarms"
P_VALIDATE_CERTS = "validate_certificates"
P_HTTP_TIMEOUT = "http_timeout_seconds"

# Credential fields
C_SSP_USER = "ssp_username"
C_SSP_PASS = "ssp_password"
C_NSX_USER = "nsx_username"
C_NSX_PASS = "nsx_password"

# hit_source values
HIT_AUTO = "AUTO"
HIT_SSP = "SSP_METRICS"
HIT_NSX = "NSX_STATISTICS"

# Evidence for a rule's hit counter
EVIDENCE_SSP = "SSP_METRICS"
EVIDENCE_NSX = "NSX_STATISTICS"
EVIDENCE_INFERRED = "INFERRED_ZERO"  # Rule absent from a populated metrics response
EVIDENCE_NONE = "NONE"

# Rule usage states
STATE_ACTIVE = "ACTIVE"
STATE_NEVER_HIT = "UNUSED_NEVER_HIT"
STATE_STALE = "UNUSED_STALE"
STATE_NEW = "NEW"
STATE_DISABLED = "DISABLED"
STATE_EXEMPT = "EXEMPT"
STATE_UNKNOWN = "UNKNOWN"
UNUSED_STATES = (STATE_NEVER_HIT, STATE_STALE)

# How the "last hit" time is known
CONF_OBSERVED = "OBSERVED"  # The adapter saw the counter move
CONF_HISTORY = "HISTORY"  # Derived from the SSP time-series history
CONF_BASELINE = "BASELINE"  # Counter was already above zero at first observation
CONF_NONE = "NONE"

# Inventory sources
INV_NSX = "NSX_POLICY"
INV_RULE_ANALYSIS = "SSP_RULE_ANALYSIS"
INV_METRICS_ONLY = "METRICS_ONLY"

# SSP Metrics API
RULE_RESOURCE = "Rule"
RULE_OBJ_DISTRIBUTED = "Distributed"
RULE_HITS_KEY = "fw_rule_stats.hits"
RULE_KEY_PREFIX = "fw_rule_stats."
MAX_KEYS_PER_QUERY = 5  # Documented limit for the Metrics APIs
HISTORY_WINDOW_DAYS = 30  # ONE_DAY granularity serves about one month

# Numeric state encoding. Text values are always kept as properties too.
STATE_UP = 100
STATE_DEGRADED = 50
STATE_DOWN = 0

HEALTH_CODES = {
    "UP": STATE_UP,
    "PARTIALLY_UP": STATE_DEGRADED,
    "DEGRADED": STATE_DEGRADED,
    "DOWN": STATE_DOWN,
}
CONNECTION_CODES = {"HEALTHY": STATE_UP, "UNHEALTHY": STATE_DOWN}
SITE_CLUSTER_CODES = {
    "STABLE": STATE_UP,
    "DEGRADED": STATE_DEGRADED,
    "UNAVAILABLE": STATE_DOWN,
}
BACKUP_CODES = {
    "SUCCESS": STATE_UP,
    "COMPLETED_WITH_ERRORS": STATE_DEGRADED,
    "FAILED": STATE_DOWN,
}

ANOMALY_TYPES = (
    "SHADOW",
    "REDUNDANCY",
    "DUPLICATE",
    "CONTRADICTION",
    "IRRELEVANCE",
    "PERMISSIVE",
    "CONSOLIDATION",
)

ALARM_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "INFORMATIONAL")
MAX_FORWARDED_ALARMS = 50
MAX_PROPERTY_CHARS = 1024

MS_PER_HOUR = 3_600_000
MS_PER_DAY = 86_400_000
