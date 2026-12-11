"""SQLAlchemy 2.0 models for durable scan jobs (Project 3, issue #17).

These models share the security foundation's declarative ``Base`` (and thus
its engine/session factory), so a job is persisted by the same database that
holds organisations, scopes and the audit log. Importing this module registers
``scan_jobs`` / ``job_transitions`` on the shared metadata, which
``security_api.register_security`` already creates at startup.

Design rules (issue #4 / #17):
- A job row is INSERTed with status ``created`` *before* any dispatch can
  happen; the queue/worker (#18) only ever picks up persisted rows, so jobs
  survive API and worker restarts.
- Ownership is explicit: every job carries ``organisation_id`` +
  ``created_by_id`` and is looked up org-scoped (deny by default).
- The job stores the *validated* execution contract only: registered adapter
  id, predefined profile id, contained targets, schema-checked arguments.
  Commands, credentials and caller-supplied flags are structurally absent
  (see ``job_service.validate_job_args``).
- ``job_transitions`` is the append-only audit trail of lifecycle changes;
  code only ever INSERTs transition rows — never updates or deletes them.
- ``idempotency_key`` and ``deadline_at`` are part of the schema from day one
  so #19 can enable deduplication and deadlines without a migration; their
  *behaviour* ships with #19.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from security_models import Base, utcnow

#: maximum serialised size of the validated ``args`` object (bytes).
MAX_ARG_BYTES = 8192
#: maximum number of targets per job (mirrors tools_api.MAX_VALIDATE_TARGETS).
MAX_JOB_TARGETS = 512
#: length cap for idempotency keys (#19 deduplication).
IDEMPOTENCY_KEY_MAX = 128


class ScanJob(Base):
    """A durable, restart-surviving record of one authorised scan job."""

    __tablename__ = "scan_jobs"
    # Idempotency keys (#19) are unique PER ORGANISATION, not globally:
    # two tenants may independently submit with the same client key.
    __table_args__ = (
        UniqueConstraint(
            "organisation_id", "idempotency_key",
            name="uq_scan_jobs_org_idempotency_key",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organisation_id: Mapped[int] = mapped_column(
        ForeignKey("organisations.id"), nullable=False, index=True
    )
    created_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    scope_id: Mapped[int] = mapped_column(
        ForeignKey("approved_scopes.id"), nullable=False
    )

    # --- validated execution contract -------------------------------------
    # Registered adapter id from the Project 2 tool registry (e.g. "nmap").
    tool_id: Mapped[str] = mapped_column(String(64), nullable=False)
    # Predefined profile id from that adapter's manifest (never caller flags).
    profile_id: Mapped[str] = mapped_column(String(64), nullable=False)
    # Targets validated inside the approved scope; stored as JSON list.
    targets: Mapped[list] = mapped_column(JSON, nullable=False)
    # Schema-validated keyword arguments (JSON object, bounded size).
    args: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    # --- lifecycle ---------------------------------------------------------
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="created", index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )
    authorised_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    queued_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    collected_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    processed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    terminal_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # --- terminal detail ----------------------------------------------------
    # Closed-vocabulary failure code (tools ERROR_CODES or orchestration set).
    failure_code: Mapped[str | None] = mapped_column(String(40), nullable=True)
    # Explicit human-readable reason; required when status = failed.
    failure_reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    # --- evidence references ------------------------------------------------
    # JSON list of {"kind": "tool-result", "sha256": ..., "uri": ..., ...}
    # references produced by the worker (#18); append-only via job_service.
    evidence_refs: Mapped[list] = mapped_column(JSON, nullable=False, default=list)

    # --- parsed result (#18) --------------------------------------------------
    # Normalized ``iot.tool-result/1`` document stored by the worker when the
    # job reaches ``processed``. Validated against the result schema by
    # job_service.store_result before persisting.
    result: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # --- idempotency, deadlines, retries, cancellation (#19) ------------------
    # Client-supplied deduplication key: repeated submissions with the same
    # key resolve to THIS row instead of launching duplicate work
    # (job_service.get_or_create_job + the unique constraint below).
    idempotency_key: Mapped[str | None] = mapped_column(
        String(IDEMPOTENCY_KEY_MAX), nullable=True, index=True
    )
    # Absolute deadline; enforced by the worker (expired terminal state).
    deadline_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # Retry chain (#19): points at the failed job this attempt re-runs.
    # Terminal states stay absorbing — a retry is a NEW durable job whose
    # depth is bounded by walking this chain (MAX_JOB_RETRIES).
    retry_of_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_jobs.id"), nullable=True, index=True
    )
    # Set by job_service.request_cancellation while the job is running; the
    # worker's cancel event interrupts the adapter at its defined granularity.
    cancel_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )

    transitions: Mapped[list["JobTransition"]] = relationship(
        back_populates="job",
        order_by="JobTransition.id",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<ScanJob id={self.id} org={self.organisation_id} status={self.status!r}>"


class JobTransition(Base):
    """Append-only audit row for one validated lifecycle transition.

    Written by ``job_service.transition_job`` inside the same transaction as
    the status update, so a job's status and its audit trail can never drift
    apart. Rows are never updated or deleted.
    """

    __tablename__ = "job_transitions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_id: Mapped[int] = mapped_column(
        ForeignKey("scan_jobs.id"), nullable=False, index=True
    )
    organisation_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    from_status: Mapped[str] = mapped_column(String(20), nullable=False)
    to_status: Mapped[str] = mapped_column(String(20), nullable=False)
    actor_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"), nullable=True
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    detail: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    job: Mapped[ScanJob] = relationship(back_populates="transitions")

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"<JobTransition job={self.job_id} {self.from_status} -> "
            f"{self.to_status}>"
        )
