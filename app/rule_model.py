"""Rule usage logic. Pure functions with no I/O, so every decision is testable.

An adapter is stateless and the hit counters are cumulative, so "no hit in N days"
cannot be read from any single API call. It is derived by comparing the current
counter with the value VCF Operations stored on the previous collection.

The rules below lean conservative, because a false "unused" can get a live rule
deleted:
  * A rule is never called unused without evidence of its counter.
  * Rules that are new or recently changed are not judged during the grace period.
  * A rule with hits on first sight starts its clock at first observation, unless
    SSP history shows something older.
  * Days since last hit is a lower bound whenever the source is not OBSERVED.
"""
from __future__ import annotations

from dataclasses import dataclass
from dataclasses import field
from typing import Dict
from typing import List
from typing import Optional
from typing import Pattern
from typing import Sequence
from typing import Tuple

from constants import CONF_BASELINE
from constants import CONF_HISTORY
from constants import CONF_NONE
from constants import CONF_OBSERVED
from constants import EVIDENCE_NONE
from constants import INV_NSX
from constants import MS_PER_DAY
from constants import STATE_ACTIVE
from constants import STATE_DISABLED
from constants import STATE_EXEMPT
from constants import STATE_NEVER_HIT
from constants import STATE_NEW
from constants import STATE_STALE
from constants import STATE_UNKNOWN
from constants import UNUSED_STATES


@dataclass
class Rule:
    site_id: str
    path: str
    name: str
    policy_path: str
    policy_name: str = ""
    rule_id: Optional[int] = None
    action: str = ""
    direction: str = ""
    ip_protocol: str = ""
    disabled: bool = False
    logged: bool = False
    system_owned: bool = False
    is_default: bool = False
    is_ignored: bool = False
    source_groups: Sequence[str] = ()
    destination_groups: Sequence[str] = ()
    services: Sequence[str] = ()
    scope: Sequence[str] = ()
    notes: str = ""
    sequence_number: Optional[int] = None
    create_ms: Optional[int] = None
    modified_ms: Optional[int] = None
    modified_user: str = ""
    inventory_source: str = INV_NSX
    hits: Optional[int] = None
    sessions: Optional[int] = None
    packets: Optional[int] = None
    bytes: Optional[int] = None
    popularity: Optional[int] = None
    hit_evidence: str = EVIDENCE_NONE


@dataclass(frozen=True)
class PriorState:
    """What VCF Operations held for the rule after the previous collection."""

    hits: Optional[int]
    last_hit_ms: Optional[int]
    first_seen_ms: Optional[int]


@dataclass(frozen=True)
class Evaluation:
    state: str
    first_seen_ms: int
    last_hit_ms: Optional[int]
    confidence: str
    hits_delta: Optional[int]
    days_since_last_hit: Optional[float]
    age_days: float
    counter_reset: bool = False

    @property
    def is_unused(self) -> bool:
        return self.state in UNUSED_STATES


@dataclass
class Rollup:
    total: int = 0
    active: int = 0
    never_hit: int = 0
    stale: int = 0
    new: int = 0
    disabled: int = 0
    exempt: int = 0
    unknown: int = 0
    hits_total: int = 0
    hits_delta: int = 0

    def add(self, rule: Rule, evaluation: Optional[Evaluation]) -> None:
        self.total += 1
        self.hits_total += rule.hits or 0
        if evaluation is None:
            self.unknown += 1
            return
        self.hits_delta += evaluation.hits_delta or 0
        if evaluation.state == STATE_ACTIVE:
            self.active += 1
        elif evaluation.state == STATE_NEVER_HIT:
            self.never_hit += 1
        elif evaluation.state == STATE_STALE:
            self.stale += 1
        elif evaluation.state == STATE_NEW:
            self.new += 1
        elif evaluation.state == STATE_DISABLED:
            self.disabled += 1
        elif evaluation.state == STATE_EXEMPT:
            self.exempt += 1
        else:
            self.unknown += 1

    @property
    def unused(self) -> int:
        return self.never_hit + self.stale

    @property
    def judged(self) -> int:
        return self.active + self.unused

    @property
    def unused_pct(self) -> float:
        return round(100.0 * self.unused / self.judged, 2) if self.judged else 0.0


def policy_path_of(rule_path: str) -> str:
    head, separator, _ = rule_path.rpartition("/rules/")
    return head if separator else rule_path


def is_exempt(rule: Rule, pattern: Optional[Pattern[str]]) -> bool:
    if rule.system_owned or rule.is_ignored:
        return True
    if pattern is None:
        return False
    return bool(
        pattern.search(rule.name or "") or pattern.search(rule.policy_name or "")
    )


def last_hit_from_series(points: Sequence[Tuple[int, float]]) -> Optional[int]:
    """Finds the latest evidence of a hit in a daily history, oldest point first.

    The API does not state whether the daily value is a running total or a
    per-day count, so the shape of the series decides:
      * Never decreases: a running total, so the last increase is the last hit.
      * Decreases at some point: per-day counts, so the last non-zero day is.

    Returns None when the window shows no activity.
    """
    if len(points) < 1:
        return None
    values = [value for _, value in points]
    if all(later >= earlier for earlier, later in zip(values, values[1:])):
        latest = None
        for index in range(1, len(points)):
            if values[index] > values[index - 1]:
                latest = points[index][0]
        return latest
    for time, value in reversed(points):
        if value > 0:
            return time
    return None


def evaluate(
    rule: Rule,
    prior: Optional[PriorState],
    now_ms: int,
    unused_days: int,
    grace_days: int,
    exempt_pattern: Optional[Pattern[str]] = None,
    history_last_hit_ms: Optional[int] = None,
    history_window_start_ms: Optional[int] = None,
) -> Evaluation:
    """Works out the usage state of one rule at now_ms."""
    # A deleted and recreated rule reuses its path, so older state does not apply.
    if (
        prior is not None
        and rule.create_ms
        and prior.first_seen_ms
        and rule.create_ms > prior.first_seen_ms
    ):
        prior = None

    first_seen = prior.first_seen_ms if prior and prior.first_seen_ms else now_ms
    last_hit = prior.last_hit_ms if prior else None
    confidence = CONF_OBSERVED if last_hit else CONF_NONE
    delta: Optional[int] = None
    reset = False
    hits = rule.hits

    if hits is not None and prior is not None and prior.hits is not None:
        if hits > prior.hits:
            delta = hits - prior.hits
            last_hit = now_ms
            confidence = CONF_OBSERVED
        elif hits < prior.hits:
            # The counter was reset. Any value above zero was earned since then.
            reset = True
            delta = hits
            if hits > 0:
                last_hit = now_ms
                confidence = CONF_OBSERVED
        else:
            delta = 0

    if hits is not None and hits > 0 and not last_hit:
        if history_last_hit_ms:
            last_hit = history_last_hit_ms
            confidence = CONF_HISTORY
        elif history_window_start_ms:
            # History exists and is flat, so the last hit predates the window.
            last_hit = history_window_start_ms
            confidence = CONF_HISTORY
        else:
            last_hit = now_ms
            confidence = CONF_BASELINE

    anchor = max(
        [value for value in (rule.create_ms, rule.modified_ms) if value]
        or [first_seen]
    )
    age_days = max(0.0, (now_ms - anchor) / MS_PER_DAY)
    days_since = (now_ms - last_hit) / MS_PER_DAY if last_hit else None
    days_since = max(0.0, days_since) if days_since is not None else None

    if rule.disabled:
        state = STATE_DISABLED
    elif is_exempt(rule, exempt_pattern):
        state = STATE_EXEMPT
    elif hits is None:
        state = STATE_UNKNOWN  # No counter this cycle, so nothing can be concluded.
    elif last_hit is None:
        state = STATE_NEVER_HIT if age_days >= grace_days else STATE_NEW
    elif days_since is not None and days_since >= unused_days:
        state = STATE_STALE if age_days >= grace_days else STATE_NEW
    else:
        state = STATE_ACTIVE

    return Evaluation(
        state=state,
        first_seen_ms=first_seen,
        last_hit_ms=last_hit,
        confidence=confidence,
        hits_delta=delta,
        days_since_last_hit=days_since,
        age_days=round(age_days, 2),
        counter_reset=reset,
    )


@dataclass
class RuleReport:
    """Everything the object builder needs from the rule pipeline."""

    rules: List[Rule] = field(default_factory=list)
    evaluations: Dict[Tuple[str, str], Evaluation] = field(default_factory=dict)
    policies: Dict[Tuple[str, str], Rollup] = field(default_factory=dict)
    sites: Dict[str, Rollup] = field(default_factory=dict)
    platform: Rollup = field(default_factory=Rollup)
    policy_meta: Dict[Tuple[str, str], Dict[str, object]] = field(default_factory=dict)
    tracking_ok: bool = False
    coverage_complete: bool = False
    truncated: int = 0
    hit_source: str = ""
    inventory_source: str = ""
    metric_keys: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
