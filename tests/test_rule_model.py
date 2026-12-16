"""Decision table for rule usage. These are the rules that protect live firewall rules."""
import re

import pytest

from constants import CONF_BASELINE
from constants import CONF_HISTORY
from constants import CONF_OBSERVED
from constants import STATE_ACTIVE
from constants import STATE_DISABLED
from constants import STATE_EXEMPT
from constants import STATE_NEVER_HIT
from constants import STATE_NEW
from constants import STATE_STALE
from constants import STATE_UNKNOWN
from rule_model import evaluate
from rule_model import last_hit_from_series
from rule_model import policy_path_of
from rule_model import PriorState
from rule_model import Rollup
from rule_model import Rule

DAY = 86_400_000
NOW = 2_000_000_000_000
PATH = "/infra/domains/default/security-policies/p/rules/r"


def make_rule(**fields):
    defaults = dict(
        site_id="s",
        path=PATH,
        name="rule",
        policy_path=policy_path_of(PATH),
        hits=0,
        create_ms=NOW - 200 * DAY,
        modified_ms=NOW - 200 * DAY,
    )
    defaults.update(fields)
    return Rule(**defaults)


def run(rule, prior=None, **kwargs):
    return evaluate(rule, prior, NOW, 90, 30, **kwargs)


def test_old_rule_with_zero_hits_is_never_hit():
    assert run(make_rule()).state == STATE_NEVER_HIT


def test_new_rule_with_zero_hits_is_not_judged():
    assert run(make_rule(create_ms=NOW - 5 * DAY, modified_ms=NOW - 5 * DAY)).state == STATE_NEW


def test_recently_changed_rule_is_not_judged():
    assert run(make_rule(modified_ms=NOW - 3 * DAY)).state == STATE_NEW


def test_unknown_age_uses_first_observation():
    rule = make_rule(create_ms=None, modified_ms=None)
    assert run(rule).state == STATE_NEW
    prior = PriorState(hits=0, last_hit_ms=None, first_seen_ms=NOW - 31 * DAY)
    assert run(rule, prior).state == STATE_NEVER_HIT


def test_missing_counter_is_never_called_unused():
    prior = PriorState(hits=10, last_hit_ms=NOW - 400 * DAY, first_seen_ms=NOW - 500 * DAY)
    assert run(make_rule(hits=None), prior).state == STATE_UNKNOWN
    assert run(make_rule(hits=None)).state == STATE_UNKNOWN


def test_disabled_wins_over_unused():
    assert run(make_rule(disabled=True)).state == STATE_DISABLED


@pytest.mark.parametrize(
    "fields", [{"system_owned": True}, {"is_ignored": True}, {"name": "BREAKGLASS-1"}, {"policy_name": "DR breakglass"}]
)
def test_exempt_rules_are_not_judged(fields):
    assert run(make_rule(**fields), exempt_pattern=re.compile("breakglass", re.I)).state == STATE_EXEMPT


def test_first_sight_with_hits_starts_the_clock_at_baseline():
    result = run(make_rule(hits=500))
    assert result.state == STATE_ACTIVE
    assert result.last_hit_ms == NOW
    assert result.confidence == CONF_BASELINE
    assert result.hits_delta is None


def test_history_date_is_used_on_first_sight():
    result = run(make_rule(hits=500), history_last_hit_ms=NOW - 10 * DAY)
    assert result.last_hit_ms == NOW - 10 * DAY
    assert result.confidence == CONF_HISTORY


def test_flat_history_predates_the_window():
    result = run(make_rule(hits=500), history_window_start_ms=NOW - 30 * DAY)
    assert result.days_since_last_hit == pytest.approx(30)
    assert result.confidence == CONF_HISTORY
    assert result.state == STATE_ACTIVE


def test_counter_movement_is_observed():
    prior = PriorState(hits=100, last_hit_ms=NOW - 80 * DAY, first_seen_ms=NOW - 100 * DAY)
    result = run(make_rule(hits=130), prior)
    assert result.hits_delta == 30
    assert result.last_hit_ms == NOW
    assert result.confidence == CONF_OBSERVED
    assert result.state == STATE_ACTIVE


def test_no_movement_past_threshold_is_stale():
    prior = PriorState(hits=100, last_hit_ms=NOW - 90 * DAY, first_seen_ms=NOW - 100 * DAY)
    result = run(make_rule(hits=100), prior)
    assert result.state == STATE_STALE
    assert result.is_unused
    assert result.hits_delta == 0


def test_no_movement_just_under_threshold_is_active():
    prior = PriorState(hits=100, last_hit_ms=NOW - 89 * DAY, first_seen_ms=NOW - 100 * DAY)
    assert run(make_rule(hits=100), prior).state == STATE_ACTIVE


def test_stale_rule_edited_recently_gets_grace():
    prior = PriorState(hits=100, last_hit_ms=NOW - 120 * DAY, first_seen_ms=NOW - 130 * DAY)
    assert run(make_rule(hits=100, modified_ms=NOW - 2 * DAY), prior).state == STATE_NEW


def test_counter_reset_to_zero_keeps_last_hit():
    prior = PriorState(hits=100, last_hit_ms=NOW - 95 * DAY, first_seen_ms=NOW - 100 * DAY)
    result = run(make_rule(hits=0), prior)
    assert result.counter_reset
    assert result.last_hit_ms == NOW - 95 * DAY
    assert result.state == STATE_STALE


def test_counter_reset_with_new_hits_counts_as_a_hit():
    prior = PriorState(hits=100, last_hit_ms=NOW - 95 * DAY, first_seen_ms=NOW - 100 * DAY)
    result = run(make_rule(hits=7), prior)
    assert result.counter_reset
    assert result.hits_delta == 7
    assert result.state == STATE_ACTIVE


def test_recreated_rule_drops_old_state():
    prior = PriorState(hits=100, last_hit_ms=NOW - 300 * DAY, first_seen_ms=NOW - 400 * DAY)
    rule = make_rule(hits=0, create_ms=NOW - 40 * DAY, modified_ms=NOW - 40 * DAY)
    result = run(rule, prior)
    assert result.first_seen_ms == NOW
    assert result.state == STATE_NEVER_HIT
    assert not result.counter_reset


def test_hits_without_a_stored_last_hit_are_not_called_never_hit():
    # A cycle that skipped tracking stores hits but no last hit.
    prior = PriorState(hits=100, last_hit_ms=None, first_seen_ms=None)
    result = run(make_rule(hits=100), prior)
    assert result.state == STATE_ACTIVE
    assert result.confidence == CONF_BASELINE


def test_first_seen_is_preserved():
    prior = PriorState(hits=1, last_hit_ms=NOW - 1 * DAY, first_seen_ms=NOW - 50 * DAY)
    assert run(make_rule(hits=1), prior).first_seen_ms == NOW - 50 * DAY


@pytest.mark.parametrize(
    "points, expected",
    [
        ([], None),
        ([(1, 5.0)], None),
        ([(1, 5.0), (2, 5.0), (3, 5.0)], None),  # Running total, flat
        ([(1, 5.0), (2, 8.0), (3, 8.0)], 2),  # Running total, last increase on day 2
        ([(1, 0.0), (2, 0.0), (3, 4.0)], 3),  # Monotonic
        ([(1, 4.0), (2, 0.0), (3, 7.0), (4, 0.0)], 3),  # Per-day counts
        ([(1, 4.0), (2, 0.0), (3, 0.0)], 1),  # Per-day counts, quiet since day 1
    ],
)
def test_last_hit_from_series(points, expected):
    assert last_hit_from_series(points) == expected


def test_rollup_math():
    rollup = Rollup()
    for state_fields in (
        dict(prior=None, rule=make_rule()),  # never hit
        dict(prior=None, rule=make_rule(hits=3)),  # active
        dict(prior=None, rule=make_rule(disabled=True)),
        dict(prior=PriorState(5, NOW - 100 * DAY, NOW - 150 * DAY), rule=make_rule(hits=5)),  # stale
    ):
        rule = state_fields["rule"]
        rollup.add(rule, run(rule, state_fields["prior"]))
    rollup.add(make_rule(hits=None), None)
    assert (rollup.total, rollup.active, rollup.never_hit, rollup.stale, rollup.disabled, rollup.unknown) == (5, 1, 1, 1, 1, 1)
    assert rollup.unused == 2
    assert rollup.judged == 3
    assert rollup.unused_pct == pytest.approx(66.67)


def test_rollup_with_nothing_judged_is_zero_percent():
    assert Rollup().unused_pct == 0.0
