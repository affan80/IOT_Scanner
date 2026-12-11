"""Persistence operations for durable jobs (Project 3, issue #17).

Bridges the pure state machine (:mod:`job_lifecycle`) and the ORM models
(:mod:`job_models`). Every mutation goes through here so that:

- the job is persisted (status ``created``) *before* any dispatch;
- status changes are validated against ``LEGAL_TRANSITIONS`` and audited in
  the same transaction (``job_transitions`` is append-only);
- lookups are always organisation-scoped (deny by default, Project 1 rule);
- ``args`` are structurally safe: JSON object, bounded, no command,
  script, shell or credential-shaped keys — matching the parent issue's
  "do not accept arbitrary commands or credentials in job payloads".

The queue/worker (#18) and the REST surface (#20) are expected to call these
functions rather than mutate rows directly.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from job_lifecycle import (
    IllegalTransition,
    ORCHESTRATION_FAILURE_CODES,
    STATUS_TIMESTAMP_FIELDS,
    TERMINAL_STATES,
    is_terminal,
    validate_transition,
)
from job_models import (
    IDEMPOTENCY_KEY_MAX,
    MAX_ARG_BYTES,
    MAX_JOB_TARGETS,
    JobTransition,
    ScanJob,
)
from security_models import utcnow
from tools.contract import ERROR_CODES

#: Closed vocabulary for ``failure_code`` on failed jobs: adapter-level codes
#: (tools contract v1) plus the orchestration-level codes above.
ALLOWED_FAILURE_CODES = tuple(sorted(set(ERROR_CODES) | set(ORCHESTRATION_FAILURE_CODES)))

# --- Retry policy (issue #19): bounded and retryable-errors-only ----------
#: Failure codes worth retrying: transient resource/environment conditions.
#: Deterministic failures (bad input, out-of-scope targets, denied
#: authorisation, unsafe output, crashes) are never retried.
RETRYABLE_FAILURE_CODES = (
    "spawn-failure",        # transient resource exhaustion at spawn time
    "timeout",              # transient load / slow target
    "tool-version-unknown", # transient version-probe failure
    "worker-lost",          # worker died; a fresh attempt may succeed
)
#: Maximum retries per logical job (chain depth via ``retry_of_id``).
#: Total executions are therefore bounded at MAX_JOB_RETRIES + 1.
MAX_JOB_RETRIES = 2

_ARG_KEY_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")

# Keys that must never appear in a job payload: they smuggle executable
# content or credentials. Reuse the security foundation's sensitive fragments
# plus an explicit deny-list of execution-shaped names.
_ARG_SENSITIVE_FRAGMENTS = (
    "password", "secret", "token", "credential", "authorization",
    "cookie", "apikey", "api_key", "private_key",
)
_ARG_EXECUTION_KEYS = frozenset({
    "command", "cmd", "shell", "argv", "args_string", "script",
    "exec", "execute", "eval", "raw_flags", "extra_flags",
})

_MAX_ARG_DEPTH = 3


class JobError(ValueError):
    """Base error for job persistence problems."""


class JobNotFound(JobError):
    """Job does not exist or belongs to another organisation."""


# --------------------------------------------------------------------------- #
# Argument validation (structural safety for job payloads)
# --------------------------------------------------------------------------- #
def _check_json_value(value, depth: int, errors: list[str], where: str) -> None:
    if depth > _MAX_ARG_DEPTH:
        errors.append(f"{where}: nesting deeper than {_MAX_ARG_DEPTH} levels")
        return
    if value is None or isinstance(value, (bool, int, float, str)):
        return
    if isinstance(value, list):
        if len(value) > 256:
            errors.append(f"{where}: list longer than 256 items")
        for i, item in enumerate(value[:256]):
            _check_json_value(item, depth + 1, errors, f"{where}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not _ARG_KEY_RE.match(key):
                errors.append(f"{where}.{key}: key must match {_ARG_KEY_RE.pattern}")
            _check_json_value(item, depth + 1, errors, f"{where}.{key}")
        return
    errors.append(f"{where}: unsupported type {type(value).__name__} (JSON scalars/lists/objects only)")


def validate_job_args(args) -> dict:
    """Validate a job ``args`` payload and return it unchanged.

    Rules (issue #4 security bullet list):
    - must be a JSON object (dict), keys matching ``^[a-z][a-z0-9_.-]{0,63}$``;
    - values limited to JSON scalars / lists / nested objects (depth <= 3);
    - serialised size <= :data:`job_models.MAX_ARG_BYTES`;
    - keys that look like commands, scripts, shells or credentials are
      rejected outright — adapters take *validated arguments*, not payloads.
    """
    errors: list[str] = []
    if not isinstance(args, dict):
        raise JobError("args: must be a JSON object")
    for key, value in args.items():
        if not isinstance(key, str) or not _ARG_KEY_RE.match(key):
            errors.append(f"args.{key}: key must match {_ARG_KEY_RE.pattern}")
            continue
        lowered = key.lower()
        if any(fragment in lowered for fragment in _ARG_SENSITIVE_FRAGMENTS):
            errors.append(f"args.{key}: credential-shaped keys are not allowed in job payloads")
        if lowered in _ARG_EXECUTION_KEYS:
            errors.append(f"args.{key}: execution-shaped keys are not allowed in job payloads")
        _check_json_value(value, 1, errors, f"args.{key}")
    try:
        size = len(json.dumps(args, separators=(",", ":")).encode())
    except (TypeError, ValueError) as exc:
        raise JobError(f"args: not JSON-serialisable ({exc})") from exc
    if size > MAX_ARG_BYTES:
        errors.append(f"args: serialised size {size} exceeds {MAX_ARG_BYTES} bytes")
    if errors:
        raise JobError("; ".join(errors[:10]))
    return args


# --------------------------------------------------------------------------- #
# Creation
# --------------------------------------------------------------------------- #
def create_job(
    session: Session,
    *,
    organisation_id: int,
    created_by_id: int,
    scope_id: int,
    tool_id: str,
    profile_id: str,
    targets: list[str],
    args: dict | None = None,
    idempotency_key: str | None = None,
    deadline_at=None,
    evidence_refs: list | None = None,
) -> ScanJob:
    """Insert a durable job row with status ``created`` and return it.

    Called *before* any authorisation/queue step: the record exists first,
    then the lifecycle moves it forward through validated transitions.
    """
    if not isinstance(tool_id, str) or not tool_id.strip():
        raise JobError("tool_id: must be a non-empty string")
    if not isinstance(profile_id, str) or not profile_id.strip():
        raise JobError("profile_id: must be a non-empty string")
    if (
        not isinstance(targets, list)
        or not targets
        or len(targets) > MAX_JOB_TARGETS
        or not all(isinstance(t, str) and t.strip() for t in targets)
    ):
        raise JobError(
            f"targets: must be a non-empty list of at most {MAX_JOB_TARGETS} non-empty strings"
        )
    if args is None:
        args = {}
    validate_job_args(args)
    if idempotency_key is not None:
        if not isinstance(idempotency_key, str) or not (1 <= len(idempotency_key) <= IDEMPOTENCY_KEY_MAX):
            raise JobError(f"idempotency_key: must be 1..{IDEMPOTENCY_KEY_MAX} characters")
    if deadline_at is not None and not isinstance(deadline_at, datetime):
        raise JobError("deadline_at: must be a datetime or None")
    if evidence_refs is not None and not isinstance(evidence_refs, list):
        raise JobError("evidence_refs: must be a list or None")

    job = ScanJob(
        organisation_id=organisation_id,
        created_by_id=created_by_id,
        scope_id=scope_id,
        tool_id=tool_id.strip(),
        profile_id=profile_id.strip(),
        targets=list(targets),
        args=dict(args),
        status="created",
        idempotency_key=idempotency_key,
        deadline_at=deadline_at,
        evidence_refs=list(evidence_refs or []),
    )
    session.add(job)
    session.commit()
    return job


# --------------------------------------------------------------------------- #
# Org-scoped lookups (deny by default)
# --------------------------------------------------------------------------- #
def get_job(session: Session, job_id: int, *, organisation_id: int) -> ScanJob | None:
    """Return the job only if it exists *and* belongs to the organisation."""
    if not isinstance(job_id, int) or isinstance(job_id, bool):
        raise JobError("job_id: must be an integer")
    return session.execute(
        select(ScanJob).where(
            ScanJob.id == job_id,
            ScanJob.organisation_id == organisation_id,
        )
    ).scalar_one_or_none()


def job_history(session: Session, job_id: int, *, organisation_id: int) -> list[JobTransition]:
    """Ordered transition audit rows for an org-scoped job (empty if absent)."""
    job = get_job(session, job_id, organisation_id=organisation_id)
    if job is None:
        return []
    return list(
        session.execute(
            select(JobTransition)
            .where(JobTransition.job_id == job.id)
            .order_by(JobTransition.id.asc())
        ).scalars()
    )


# --------------------------------------------------------------------------- #
# Transitions (validated + audited in one transaction)
# --------------------------------------------------------------------------- #
def transition_job(
    session: Session,
    job_id: int,
    *,
    organisation_id: int,
    new_status: str,
    actor_id: int | None = None,
    reason: str = "",
    detail: dict | None = None,
    failure_code: str | None = None,
    failure_reason: str | None = None,
) -> ScanJob:
    """Move an org-scoped job to ``new_status`` after validating the move.

    Writes the ``job_transitions`` audit row in the same transaction. Raises
    :class:`JobNotFound` for foreign/missing jobs and
    :class:`IllegalTransition` for illegal moves (the session is rolled back,
    so a rejected transition never mutates the database).

    Entering ``failed`` requires an explicit ``failure_code`` (closed
    vocabulary) and a non-empty ``failure_reason`` — the engine never records
    a failure without saying why.
    """
    job = get_job(session, job_id, organisation_id=organisation_id)
    if job is None:
        raise JobNotFound(f"job {job_id} not found for organisation {organisation_id}")

    validate_transition(job.status, new_status)  # raises IllegalTransition

    if new_status == "failed":
        if not failure_code or failure_code not in ALLOWED_FAILURE_CODES:
            raise JobError(
                f"failure_code: must be one of the closed vocabulary {ALLOWED_FAILURE_CODES}"
            )
        if not isinstance(failure_reason, str) or not failure_reason.strip():
            raise JobError("failure_reason: a non-empty explicit reason is required for failed jobs")
    elif new_status in TERMINAL_STATES and failure_code is not None:
        # Informative detail on expired/cancelled/rejected is optional but
        # must still come from the closed vocabulary when present.
        if failure_code not in ALLOWED_FAILURE_CODES:
            raise JobError(
                f"failure_code: must be one of the closed vocabulary {ALLOWED_FAILURE_CODES}"
            )

    from_status = job.status
    job.status = new_status
    timestamp_field = STATUS_TIMESTAMP_FIELDS.get(new_status)
    if timestamp_field is not None:
        setattr(job, timestamp_field, utcnow())
    if new_status == "failed":
        job.failure_code = failure_code
        job.failure_reason = failure_reason
    elif new_status in TERMINAL_STATES:
        if failure_code:
            job.failure_code = failure_code
        if failure_reason:
            job.failure_reason = failure_reason

    session.add(
        JobTransition(
            job_id=job.id,
            organisation_id=organisation_id,
            from_status=from_status,
            to_status=new_status,
            actor_id=actor_id,
            reason=reason or "",
            detail=dict(detail or {}),
        )
    )
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return job


def attach_evidence(
    session: Session,
    job_id: int,
    *,
    organisation_id: int,
    refs: list[dict],
) -> ScanJob:
    """Append evidence references to an org-scoped job (append-only).

    Each ref must be a JSON object with a ``kind`` and a ``sha256`` digest —
    the worker (#18) produces these from adapter output (contract v1 requires
    sha256 evidence digests).
    """
    job = get_job(session, job_id, organisation_id=organisation_id)
    if job is None:
        raise JobNotFound(f"job {job_id} not found for organisation {organisation_id}")
    if not isinstance(refs, list) or not refs:
        raise JobError("refs: must be a non-empty list of objects")
    clean: list[dict] = []
    for i, ref in enumerate(refs):
        if not isinstance(ref, dict) or not isinstance(ref.get("kind"), str) or not ref.get("kind"):
            raise JobError(f"refs[{i}]: must be an object with a non-empty 'kind'")
        if not isinstance(ref.get("sha256"), str) or len(ref["sha256"]) != 64:
            raise JobError(f"refs[{i}]: 'sha256' must be a 64-hex-char digest")
        clean.append(dict(ref))
    merged = list(job.evidence_refs or []) + clean
    job.evidence_refs = merged
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return job


def store_result(
    session: Session,
    job_id: int,
    *,
    organisation_id: int,
    result_summary: dict,
) -> ScanJob:
    """Persist the normalized ``iot.tool-result/1`` document on a job (#18).

    Called by the worker when the job reaches ``processed``. The summary is
    validated against the result schema before storing so consumers (#20)
    can rely on its shape.
    """
    job = get_job(session, job_id, organisation_id=organisation_id)
    if job is None:
        raise JobNotFound(f"job {job_id} not found for organisation {organisation_id}")
    from tools.results import validate_result_dict

    violations = validate_result_dict(result_summary)
    if violations:
        raise JobError("result_summary: " + "; ".join(violations[:5]))
    job.result = dict(result_summary)
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    return job


# --------------------------------------------------------------------------- #
# Idempotent submission (#19): repeated keys never launch duplicate work
# --------------------------------------------------------------------------- #
def get_or_create_job(session: Session, **kwargs) -> tuple[ScanJob, bool]:
    """Idempotent create: resolve an existing job by ``idempotency_key``.

    Returns ``(job, created)``. When a job with the same idempotency key
    already exists (any status), it is returned unchanged — no duplicate
    execution is scheduled. Requires ``idempotency_key`` in *kwargs*;
    without one, behaves exactly like :func:`create_job`.
    """
    key = kwargs.get("idempotency_key")
    if key is None:
        return create_job(session, **kwargs), True
    existing = session.execute(
        select(ScanJob).where(
            ScanJob.idempotency_key == key,
            ScanJob.organisation_id == kwargs.get("organisation_id"),
        )
    ).scalar_one_or_none()
    if existing is not None:
        return existing, False
    try:
        return create_job(session, **kwargs), True
    except IntegrityError:
        # Lost a race with a concurrent submission — the unique constraint
        # guarantees exactly one durable row for this key.
        session.rollback()
        existing = session.execute(
            select(ScanJob).where(
                ScanJob.idempotency_key == key,
                ScanJob.organisation_id == kwargs.get("organisation_id"),
            )
        ).scalar_one()
        return existing, False


# --------------------------------------------------------------------------- #
# Bounded retries (#19): a retry is a NEW durable job, never a resurrection
# --------------------------------------------------------------------------- #
def _retry_depth(session: Session, job: ScanJob) -> int:
    """Depth of the retry chain ending at *job* (0 = original submission)."""
    depth = 0
    cursor = job
    while cursor.retry_of_id is not None and depth <= MAX_JOB_RETRIES + 1:
        parent = session.get(ScanJob, cursor.retry_of_id)
        if parent is None:
            break
        cursor = parent
        depth += 1
    return depth


def retry_job(session: Session, job_id: int, *, organisation_id: int) -> ScanJob:
    """Create the next bounded retry attempt for a failed, retryable job.

    Rules (documented in docs/JOB_LIFECYCLE.md):
    - the job must be ``failed`` with a code in RETRYABLE_FAILURE_CODES —
      deterministic failures are never retried;
    - the retry chain must be shorter than MAX_JOB_RETRIES;
    - the retry is a NEW ``created`` job copying the validated execution
      contract (same scope/adapter/profile/targets/args, same owner) with
      ``retry_of_id`` pointing at the failed attempt — terminal states stay
      absorbing.
    """
    job = get_job(session, job_id, organisation_id=organisation_id)
    if job is None:
        raise JobNotFound(f"job {job_id} not found for organisation {organisation_id}")
    if job.status != "failed":
        raise JobError(f"retry_job: job {job_id} is {job.status!r}; only failed jobs can be retried")
    if job.failure_code not in RETRYABLE_FAILURE_CODES:
        raise JobError(
            f"retry_job: failure code {job.failure_code!r} is not retryable "
            f"(retryable: {RETRYABLE_FAILURE_CODES})"
        )
    if _retry_depth(session, job) >= MAX_JOB_RETRIES:
        raise JobError(
            f"retry_job: retry bound reached (MAX_JOB_RETRIES={MAX_JOB_RETRIES})"
        )
    retry = ScanJob(
        organisation_id=job.organisation_id,
        created_by_id=job.created_by_id,
        scope_id=job.scope_id,
        tool_id=job.tool_id,
        profile_id=job.profile_id,
        targets=list(job.targets or []),
        args=dict(job.args or {}),
        status="created",
        evidence_refs=list(job.evidence_refs or []),
        retry_of_id=job.id,
        # A spent deadline is never copied; the profile timeout still applies.
        deadline_at=None,
    )
    session.add(retry)
    session.commit()
    return retry


# --------------------------------------------------------------------------- #
# Cancellation (#19): immediate for queued, cooperative for running
# --------------------------------------------------------------------------- #
def request_cancellation(
    session: Session,
    job_id: int,
    *,
    organisation_id: int,
    actor_id: int | None = None,
    reason: str = "",
) -> str:
    """Cancel a job or request the interruption of a running one.

    - ``queued`` (and any pre-dispatch state): transitions to the
      ``cancelled`` terminal state immediately; a pending queue entry
      becomes a no-op because the worker only claims ``queued`` jobs.
    - ``running``: sets ``cancel_requested``; the worker signals the
      adapter's cancel event (``JobWorker.request_cancel``) and the adapter
      returns a ``cancelled`` result which the worker maps to the terminal
      state. Cancellation of a running job is cooperative at the adapter's
      defined granularity.
    - terminal jobs: rejected (absorbing).
    """
    job = get_job(session, job_id, organisation_id=organisation_id)
    if job is None:
        raise JobNotFound(f"job {job_id} not found for organisation {organisation_id}")
    if is_terminal(job.status):
        raise IllegalTransition(job.status, "cancelled")
    if job.status == "running":
        job.cancel_requested = True
        session.commit()
        return "cancel-requested"
    transition_job(
        session,
        job_id,
        organisation_id=organisation_id,
        new_status="cancelled",
        actor_id=actor_id,
        reason=reason or "cancelled before dispatch",
        failure_code="cancelled-by-user",
        failure_reason=reason or "cancelled before dispatch",
    )
    return "cancelled"


def deadline_minutes_from_now(minutes: int):
    """Helper used by callers to set ``deadline_at`` (kept tiny + tested)."""
    if not isinstance(minutes, int) or isinstance(minutes, bool) or minutes <= 0:
        raise JobError("minutes: must be a positive integer")
    return utcnow() + timedelta(minutes=minutes)
