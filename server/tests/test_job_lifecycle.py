"""Issue #17 — pure job lifecycle state machine (no database).

Covers: the documented happy-path chain, the absorbing terminal states,
every class of illegal transition, unknown states, and the completeness of
the transition table / timestamp mapping.
"""

import pytest

from job_lifecycle import (
    ALL_STATES,
    LEGAL_TRANSITIONS,
    PROGRESS_STATES,
    STATUS_TIMESTAMP_FIELDS,
    TERMINAL_STATES,
    IllegalTransition,
    is_terminal,
    transition_allowed,
    validate_transition,
)


def test_happy_path_chain_is_fully_legal():
    """created → authorised → queued → running → collected → processed → completed."""
    for current, nxt in zip(PROGRESS_STATES, PROGRESS_STATES[1:]):
        assert transition_allowed(current, nxt), f"{current} -> {nxt} must be legal"


def test_every_terminal_state_is_absorbing():
    for terminal in TERMINAL_STATES:
        assert is_terminal(terminal)
        for any_state in ALL_STATES:
            assert not transition_allowed(terminal, any_state), (
                f"terminal state {terminal} must have no outgoing transitions "
                f"(saw {terminal} -> {any_state})"
            )


def test_terminal_states_are_not_part_of_progression():
    assert not set(TERMINAL_STATES) & set(PROGRESS_STATES)
    assert set(ALL_STATES) == set(PROGRESS_STATES) | set(TERMINAL_STATES)


def test_transition_table_covers_every_state():
    assert set(LEGAL_TRANSITIONS) == set(ALL_STATES)
    for current, allowed in LEGAL_TRANSITIONS.items():
        assert isinstance(allowed, tuple)
        for target in allowed:
            assert target in ALL_STATES
            assert target != current, "no self-transitions"
        if current in TERMINAL_STATES:
            assert allowed == ()


def test_documented_side_exits_are_legal():
    """Authorisation rejection, cancellation, expiry and dispatch failure."""
    assert transition_allowed("created", "rejected")
    assert transition_allowed("authorised", "rejected")
    assert transition_allowed("created", "cancelled")
    assert transition_allowed("authorised", "cancelled")
    assert transition_allowed("queued", "cancelled")
    assert transition_allowed("running", "cancelled")
    assert transition_allowed("created", "expired")
    assert transition_allowed("queued", "expired")
    assert transition_allowed("running", "expired")
    assert transition_allowed("queued", "failed")     # dispatch failure
    assert transition_allowed("running", "failed")    # execution failure
    assert transition_allowed("collected", "failed")  # collection failure
    assert transition_allowed("processed", "failed")  # post-processing failure


@pytest.mark.parametrize(
    "current,new",
    [
        ("created", "queued"),        # must pass through authorisation
        ("created", "running"),       # no dispatch without authorisation
        ("created", "collected"),
        ("created", "completed"),
        ("authorised", "running"),    # must be queued first
        ("authorised", "completed"),
        ("queued", "collected"),      # must actually run first
        ("queued", "completed"),
        ("running", "completed"),     # must pass through collected/processed
        ("running", "processed"),
        ("collected", "completed"),   # must be processed first
        ("collected", "queued"),      # no re-queueing
        ("processed", "queued"),
        ("completed", "queued"),      # terminal absorbing
        ("completed", "running"),     # no resurrection
        ("failed", "queued"),
        ("failed", "running"),
        ("cancelled", "running"),
        ("expired", "queued"),
        ("rejected", "authorised"),
    ],
)
def test_illegal_transitions_are_rejected(current, new):
    assert not transition_allowed(current, new)
    with pytest.raises(IllegalTransition):
        validate_transition(current, new)


def test_validate_transition_returns_none_for_legal_moves():
    assert validate_transition("created", "authorised") is None
    assert validate_transition("processed", "completed") is None


def test_illegal_transition_message_is_actionable():
    with pytest.raises(IllegalTransition) as excinfo:
        validate_transition("created", "running")
    message = str(excinfo.value)
    assert "created" in message and "running" in message
    assert "authorised" in message  # names what *is* allowed


@pytest.mark.parametrize("state", ["paused", "", "Created", "unknown", None, 42])
def test_unknown_states_are_rejected(state):
    assert not transition_allowed(state, "queued")  # type: ignore[arg-type]
    with pytest.raises(IllegalTransition):
        validate_transition(state, "queued")  # type: ignore[arg-type]


def test_timestamp_mapping_covers_every_enterable_state():
    """Every state except ``created`` (set on INSERT) records a timestamp."""
    assert set(STATUS_TIMESTAMP_FIELDS) == set(ALL_STATES) - {"created"}
    terminal_fields = {STATUS_TIMESTAMP_FIELDS[s] for s in TERMINAL_STATES}
    assert terminal_fields == {"terminal_at"}
    assert STATUS_TIMESTAMP_FIELDS["running"] == "started_at"
    assert STATUS_TIMESTAMP_FIELDS["completed"] == "completed_at"
