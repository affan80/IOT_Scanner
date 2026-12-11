"""Durable job lifecycle state machine (Project 3, issue #17).

The orchestration engine (parent issue #4) drives every scan through a single
validated state machine. This module is the *pure*, dependency-free definition
of that machine: the state vocabulary, the legal transition table, and the
validation helpers. Persistence lives in :mod:`job_models`, DB-backed
operations in :mod:`job_service`.

Progression (happy path)::

    created -> authorised -> queued -> running -> collected
            -> processed -> completed

Terminal states (no outgoing transitions)::

    failed     execution, collection or processing failed; an explicit
               failure code + reason are recorded and evidence retained
    cancelled  aborted by an authorised user (or worker policy) before or
               during execution
    expired    deadline passed while queued or running (enforced by #19)
    rejected   authorisation refused before dispatch (org, scope, profile
               or approval check failed at the authorisation gate)

Design rules (issue #4 / #17):
- Every transition is validated; illegal transitions are rejected loudly and
  never silently coerced.
- Terminal states are absorbing: a finished job can never be resurrected,
  re-run or re-queued. A new job must be created instead.
- ``failed`` requires an explicit failure code and human-readable reason:
  the engine never reports success when execution or collection failed.
- The state machine never touches the database, so it can be unit-tested
  exhaustively without fixtures.
"""

from __future__ import annotations

# Ordered happy-path progression. ``completed`` is deliberately part of the
# progression list (not terminal by name) yet has no outgoing transitions.
PROGRESS_STATES = (
    "created",
    "authorised",
    "queued",
    "running",
    "collected",
    "processed",
    "completed",
)

TERMINAL_STATES = ("failed", "cancelled", "expired", "rejected")

ALL_STATES = PROGRESS_STATES + TERMINAL_STATES

#: current state -> states it may legally move to. Terminal states map to ()
#: and are therefore absorbing. The table *is* the documentation; keep it in
#: sync with docs/JOB_LIFECYCLE.md.
LEGAL_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "created": ("authorised", "rejected", "cancelled", "expired"),
    "authorised": ("queued", "rejected", "cancelled", "expired"),
    "queued": ("running", "failed", "cancelled", "expired"),
    "running": ("collected", "failed", "cancelled", "expired"),
    "collected": ("processed", "failed", "cancelled", "expired"),
    "processed": ("completed", "failed", "cancelled", "expired"),
    "completed": (),
    "failed": (),
    "cancelled": (),
    "expired": (),
    "rejected": (),
}

#: status -> the ScanJob timestamp column that records when the job entered
#: that status (see job_models.ScanJob). Terminal states share ``terminal_at``.
STATUS_TIMESTAMP_FIELDS: dict[str, str] = {
    "authorised": "authorised_at",
    "queued": "queued_at",
    "running": "started_at",
    "collected": "collected_at",
    "processed": "processed_at",
    "completed": "completed_at",
    "failed": "terminal_at",
    "cancelled": "terminal_at",
    "expired": "terminal_at",
    "rejected": "terminal_at",
}

#: Orchestration-level failure codes, in addition to the adapter-level
#: closed vocabulary ``tools.contract.ERROR_CODES`` (reused verbatim so a
#: job failure carries the same code its adapter emitted).
ORCHESTRATION_FAILURE_CODES = (
    "deadline-exceeded",      # deadline passed before/at execution (#19)
    "cancelled-by-user",      # authorised user aborted the job
    "authorisation-rejected", # org/scope/profile/approval gate refused
    "adapter-unregistered",   # tool no longer in the registry at dispatch
    "worker-lost",            # worker died; job recovered to a terminal state
)


class IllegalTransition(ValueError):
    """Raised when a status change violates LEGAL_TRANSITIONS."""

    def __init__(self, current: str, new: str) -> None:
        self.current = current
        self.new = new
        allowed = ", ".join(LEGAL_TRANSITIONS.get(current, ())) or "<none>"
        super().__init__(
            f"illegal job transition {current!r} -> {new!r} "
            f"(allowed from {current!r}: {allowed})"
        )


def is_terminal(state: str) -> bool:
    """True when *state* is an absorbing terminal state."""
    return state in TERMINAL_STATES


def transition_allowed(current: str, new: str) -> bool:
    """True when ``current -> new`` is a legal transition."""
    if current not in ALL_STATES or new not in ALL_STATES:
        return False
    return new in LEGAL_TRANSITIONS.get(current, ())


def validate_transition(current: str, new: str) -> None:
    """Raise :class:`IllegalTransition` unless ``current -> new`` is legal."""
    if current not in ALL_STATES:
        raise IllegalTransition(current, new)  # type: ignore[arg-type]
    if not transition_allowed(current, new):
        raise IllegalTransition(current, new)
