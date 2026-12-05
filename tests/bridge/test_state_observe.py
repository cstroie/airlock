from datetime import UTC, datetime, timedelta

from airlock.bridge.state import BridgeState

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)


def test_first_sight_without_age_is_now() -> None:
    state = BridgeState.open(":memory:")
    assert state.observe("1.2", 5, NOW) == NOW


def test_first_sight_of_an_old_study_is_dated_by_the_pacs() -> None:
    state = BridgeState.open(":memory:")
    old = NOW - timedelta(hours=6)
    assert state.observe("1.2", 5, NOW, not_after=old) == old


def test_a_recent_study_keeps_now() -> None:
    state = BridgeState.open(":memory:")
    assert state.observe("1.2", 5, NOW, not_after=NOW + timedelta(hours=1)) == NOW


def test_a_changed_count_is_always_now_even_for_an_old_study() -> None:
    state = BridgeState.open(":memory:")
    old = NOW - timedelta(hours=6)
    state.observe("1.2", 5, NOW - timedelta(minutes=10), not_after=old)
    assert state.observe("1.2", 6, NOW, not_after=old) == NOW


def test_unchanged_count_is_corrected_downwards_only() -> None:
    state = BridgeState.open(":memory:")
    state.observe("1.2", 5, NOW)
    old = NOW - timedelta(hours=6)
    assert state.observe("1.2", 5, NOW + timedelta(minutes=1), not_after=old) == old
    assert state.observe("1.2", 5, NOW + timedelta(minutes=2)) == old  # never moves forward
