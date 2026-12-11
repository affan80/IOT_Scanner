"""Bounded background queue and single local worker (Project 3, issue #18).

Turns the durable job model (#17) into an executing engine while honouring
the parent issue's security rules:

- **The database is the queue of record.** The in-memory :class:`JobQueue`
  is a bounded wake-up channel of job IDs (ints) only — a crash loses
  nothing because ``recover_orphans`` re-enqueues persisted ``queued`` jobs
  and safely terminates orphaned ``running`` jobs.
- **Bounded resources.** One worker thread, a maxsize-bounded queue, and the
  adapter contract's own resource limits (timeout, output bytes, targets)
  cap concurrency and memory.
- **The worker independently revalidates authorisation at execution time**
  (issue #18 acceptance): organisation, active creator, live approved scope,
  target containment, registered adapter, manifest profile, profile category
  and intrusive-approval gate are all re-checked from the database — central
  (API-side) validation alone is never trusted.
- **No arbitrary command path.** The worker calls ``adapter.execute`` on a
  registry adapter with the job's validated targets/profile/args; argv is
  built by the adapter from predefined profiles only (contract v1).
- **Failures are explicit.** Adapter results map to terminal states with the
  closed-vocabulary failure code + reason; a job is never marked completed
  unless the adapter reported ``completed``.

REST/queueing endpoints stay out of scope here (#20 wires the API surface).
"""

from __future__ import annotations

import ipaddress
import os
import queue
import threading
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select

from job_lifecycle import IllegalTransition
from job_models import ScanJob
from job_service import (
    RETRYABLE_FAILURE_CODES,
    attach_evidence,
    retry_job,
    store_result,
    transition_job,
)
from security_models import (
    ApprovedScope,
    Organisation,
    ScanApproval,
    User,
    utcnow,
)
from tools.registry import ToolRegistry, get_default_registry

#: Maximum pending job IDs in the wake-up channel (bounded resource use).
QUEUE_MAXSIZE = 100
#: How many persisted ``queued`` jobs one recovery pass re-enqueues.
RECOVERY_REQUEUE_LIMIT = 50
#: Default queue poll interval for the worker thread (seconds).
POLL_INTERVAL_S = 0.2


class JobQueue:
    """Bounded FIFO of job IDs. Memory-bounded: ints only, maxsize cap."""

    def __init__(self, maxsize: int = QUEUE_MAXSIZE) -> None:
        if not isinstance(maxsize, int) or isinstance(maxsize, bool) or maxsize <= 0:
            raise ValueError("maxsize: must be a positive integer")
        self._maxsize = maxsize
        self._items: queue.Queue[int] = queue.Queue(maxsize=maxsize)

    def enqueue(self, job_id: int) -> bool:
        """Enqueue one job ID; return False when the queue is full."""
        try:
            self._items.put_nowait(job_id)
            return True
        except queue.Full:
            return False

    def get(self, timeout: float | None = None) -> int | None:
        try:
            return self._items.get(timeout=timeout)
        except queue.Empty:
            return None

    def qsize(self) -> int:
        return self._items.qsize()

    @property
    def maxsize(self) -> int:
        return self._maxsize


@dataclass(frozen=True)
class ClaimedJob:
    """The minimal, revalidated-ready snapshot a worker executes against."""

    job_id: int
    organisation_id: int
    tool_id: str
    profile_id: str
    targets: list[str]
    deadline_at: datetime | None


def _as_aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def targets_contained(targets: list[str], networks: list[str]) -> tuple[bool, str | None]:
    """Worker-side containment check (independent of the API layer).

    Every target must be an IP or CIDR fully inside one of the approved
    scope networks. Returns (ok, failure_message).
    """
    approved = []
    for raw in networks or []:
        try:
            approved.append(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            continue  # malformed scope entries are skipped, never trusted
    for text in targets or []:
        try:
            parsed = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return False, f"target {text[:64]!r} is not a valid IP or CIDR"
        inside = False
        for net in approved:
            if parsed.version != net.version:
                continue
            if parsed.subnet_of(net):
                inside = True
                break
        if not inside:
            return False, f"target {text[:64]!r}: outside the approved scope"
    return True, None


class JobWorker:
    """Single local worker: claims queued jobs, revalidates, executes."""

    def __init__(
        self,
        store: dict,
        *,
        registry: ToolRegistry | None = None,
        queue_maxsize: int = QUEUE_MAXSIZE,
        requeue_limit: int = RECOVERY_REQUEUE_LIMIT,
        poll_interval_s: float = POLL_INTERVAL_S,
    ) -> None:
        self._session_factory = store["session_factory"]
        self._registry = registry if registry is not None else get_default_registry()
        self.queue = JobQueue(maxsize=queue_maxsize)
        self._requeue_limit = requeue_limit
        self._poll_interval_s = poll_interval_s
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        # job_id -> cancel event for executions live in THIS process (#19).
        self._cancel_events: dict[int, threading.Event] = {}
        self._cancel_lock = threading.Lock()

    # ------------------------------------------------------------------ #
    # Enqueue / recovery
    # ------------------------------------------------------------------ #
    def submit(self, job_id: int) -> bool:
        """Hand a durable, already-``queued`` job to the worker channel."""
        return self.queue.enqueue(job_id)

    def recover_orphans(self) -> dict:
        """Restart-time recovery for reliability (issue #18 acceptance).

        - persisted ``queued`` jobs (e.g. after a crash between enqueue and
          execution) are re-enqueued, oldest first, bounded;
        - ``running`` jobs orphaned by a dead worker are moved to ``failed``
          with code ``worker-lost`` — never left running forever.
        """
        with self._session_factory() as session:
            queued_ids = list(
                session.execute(
                    select(ScanJob.id)
                    .where(ScanJob.status == "queued")
                    .order_by(ScanJob.id.asc())
                    .limit(self._requeue_limit)
                ).scalars()
            )
            orphaned = list(
                session.execute(
                    select(ScanJob.id, ScanJob.organisation_id).where(ScanJob.status == "running")
                ).all()
            )
        requeued: list[int] = []
        for job_id in queued_ids:
            if self.queue.enqueue(job_id):
                requeued.append(job_id)
        failed: list[int] = []
        for job_id, org_id in orphaned:
            with self._session_factory() as session:
                try:
                    transition_job(
                        session,
                        job_id,
                        organisation_id=org_id,
                        new_status="failed",
                        reason="worker restart found this job running with no live worker",
                        failure_code="worker-lost",
                        failure_reason="orphaned by worker restart; resubmit a new job",
                    )
                    failed.append(job_id)
                except IllegalTransition:
                    pass  # someone else already resolved it
        return {"requeued": requeued, "failed": failed}

    # ------------------------------------------------------------------ #
    # Claim + execution-time revalidation
    # ------------------------------------------------------------------ #
    def claim(self, job_id: int) -> ClaimedJob | None:
        """Move a durable ``queued`` job to ``running`` (atomic claim).

        Returns None when the job is missing, foreign, or no longer
        claimable (duplicate delivery, cancelled, already running).
        """
        with self._session_factory() as session:
            row = session.execute(
                select(ScanJob.id, ScanJob.organisation_id).where(ScanJob.id == job_id)
            ).first()
            if row is None:
                return None
            org_id = row.organisation_id
        try:
            with self._session_factory() as session:
                transition_job(
                    session,
                    job_id,
                    organisation_id=org_id,
                    new_status="running",
                    reason="claimed by local worker",
                )
        except IllegalTransition:
            return None
        with self._session_factory() as session:
            job = session.execute(
                select(ScanJob).where(ScanJob.id == job_id, ScanJob.organisation_id == org_id)
            ).scalar_one()
            return ClaimedJob(
                job_id=job.id,
                organisation_id=job.organisation_id,
                tool_id=job.tool_id,
                profile_id=job.profile_id,
                targets=list(job.targets or []),
                deadline_at=job.deadline_at,
            )

    def revalidate(self, claimed: ClaimedJob) -> tuple[bool, str | None, str | None, dict]:
        """Execution-time authorisation check (worker-side, independent).

        Returns (ok, failure_code, failure_message, execution_context) where
        the context carries the scope data the adapter needs. Every rule is
        re-read from the database; nothing is trusted from job creation time.
        """
        with self._session_factory() as session:
            org = session.get(Organisation, claimed.organisation_id)
            if org is None:
                return False, "not-authorized", "organisation no longer exists", {}

            job = session.get(ScanJob, claimed.job_id)
            if job is None or job.organisation_id != claimed.organisation_id:
                return False, "not-authorized", "job missing or foreign", {}

            creator = session.get(User, job.created_by_id)
            if creator is None or not creator.is_active:
                return False, "not-authorized", "job creator is inactive or missing", {}

            scope = session.execute(
                select(ApprovedScope).where(
                    ApprovedScope.id == job.scope_id,
                    ApprovedScope.organisation_id == claimed.organisation_id,
                    ApprovedScope.is_active.is_(True),
                )
            ).scalar_one_or_none()
            if scope is None:
                return False, "not-authorized", "approved scope missing or inactive", {}
            networks = list(scope.networks or [])
            contained, message = targets_contained(claimed.targets, networks)
            if not contained:
                code = "invalid-input" if "not a valid IP" in (message or "") else "target-out-of-scope"
                return False, code, message, {}

            adapter = self._registry.get(claimed.tool_id)
            if adapter is None:
                return False, "adapter-unregistered", (
                    f"tool {claimed.tool_id!r} is not in the registry"
                ), {}

            profile = adapter.manifest.profile(claimed.profile_id)
            if profile is None:
                return False, "invalid-input", (
                    f"profile {claimed.profile_id!r} unknown for tool {claimed.tool_id!r}"
                ), {}

            allowed_profiles = set(scope.allowed_profiles or [])
            if profile["category"] not in allowed_profiles:
                return False, "profile-not-allowed", (
                    f"profile {claimed.profile_id!r}: category {profile['category']!r} "
                    "is not allowed by the approved scope"
                ), {}

            approval_granted = False
            if profile["requires_approval"]:
                live = session.execute(
                    select(ScanApproval.id).where(
                        ScanApproval.scope_id == scope.id,
                        ScanApproval.profile == profile["category"],
                        ScanApproval.revoked_at.is_(None),
                        ScanApproval.expires_at > utcnow(),
                    )
                ).first()
                if live is None:
                    return False, "not-authorized", (
                        f"profile {claimed.profile_id!r} requires a live administrator "
                        "approval; none found"
                    ), {}
                approval_granted = True

            context = {
                "scope_networks": networks,
                "allowed_profiles": allowed_profiles,
                "approval_granted": approval_granted,
            }
            return True, None, None, context

    # ------------------------------------------------------------------ #
    # Cancellation bridge (#19)
    # ------------------------------------------------------------------ #
    def request_cancel(self, job_id: int) -> bool:
        """Signal the cancel event of a live execution in this process.

        Returns True when an execution is currently live here and its event
        was set. The durable ``cancel_requested`` flag is set separately by
        ``job_service.request_cancellation`` — this call only bridges the
        signal to the running adapter.
        """
        with self._cancel_lock:
            event = self._cancel_events.get(job_id)
        if event is None:
            return False
        event.set()
        return True

    def _register_cancel_event(self, job_id: int) -> threading.Event:
        event = threading.Event()
        with self._cancel_lock:
            self._cancel_events[job_id] = event
        return event

    def _release_cancel_event(self, job_id: int) -> None:
        """Cleanup after success, failure, timeout or cancellation (#19)."""
        with self._cancel_lock:
            self._cancel_events.pop(job_id, None)

    def cancel_event(self, job_id: int) -> threading.Event | None:
        with self._cancel_lock:
            return self._cancel_events.get(job_id)

    # ------------------------------------------------------------------ #
    # Execution
    # ------------------------------------------------------------------ #
    def process_job(self, job_id: int) -> str:
        """Run one job through claim → revalidate → execute → terminal state.

        Returns one of ``"completed"``, ``"failed"``, ``"failed-with-retry"``,
        ``"cancelled"``, ``"expired"``, ``"skipped"`` (not claimable).
        Adapter results are the source of truth: only ``status ==
        "completed"`` leads to a completed job. Cleanup (cancel-event
        release) happens on every path.
        """
        try:
            return self._process_job_inner(job_id)
        finally:
            self._release_cancel_event(job_id)

    def _process_job_inner(self, job_id: int) -> str:
        claimed = self.claim(job_id)
        if claimed is None:
            return "skipped"
        cancel_event = self._register_cancel_event(job_id)

        # A cancellation requested between enqueue and claim: skip execution.
        with self._session_factory() as session:
            job_row = session.get(ScanJob, job_id)
            pre_cancelled = bool(job_row.cancel_requested)
        if pre_cancelled:
            with self._session_factory() as session:
                transition_job(
                    session,
                    claimed.job_id,
                    organisation_id=claimed.organisation_id,
                    new_status="cancelled",
                    reason="cancelled before execution",
                    failure_code="cancelled-by-user",
                    failure_reason="cancelled before execution",
                )
            return "cancelled"

        ok, code, message, context = self.revalidate(claimed)
        if not ok:
            with self._session_factory() as session:
                transition_job(
                    session,
                    claimed.job_id,
                    organisation_id=claimed.organisation_id,
                    new_status="failed",
                    reason=message or "execution-time revalidation failed",
                    failure_code=code or "not-authorized",
                    failure_reason=message or "execution-time revalidation failed",
                )
            return "failed"

        deadline_s = None
        if claimed.deadline_at is not None:
            remaining = (_as_aware(claimed.deadline_at) - utcnow()).total_seconds()
            if remaining <= 0:
                with self._session_factory() as session:
                    transition_job(
                        session,
                        claimed.job_id,
                        organisation_id=claimed.organisation_id,
                        new_status="expired",
                        reason="deadline passed before execution",
                        failure_code="deadline-exceeded",
                        failure_reason="deadline passed before execution",
                    )
                return "expired"
            deadline_s = remaining

        adapter = self._registry.get(claimed.tool_id)
        assert adapter is not None  # revalidate() just confirmed it
        result = adapter.execute(
            claimed.targets,
            claimed.profile_id,
            scope_networks=context["scope_networks"],
            allowed_profiles=context["allowed_profiles"],
            approval_granted=context["approval_granted"],
            cancel_event=cancel_event,
            deadline_s=deadline_s,
        )

        if result.status == "completed":
            with self._session_factory() as session:
                transition_job(
                    session,
                    claimed.job_id,
                    organisation_id=claimed.organisation_id,
                    new_status="collected",
                    reason=f"adapter completed in {result.duration_ms} ms",
                )
                evidence_digest = (result.evidence or {}).get("digest_sha256")
                if isinstance(evidence_digest, str) and len(evidence_digest) == 64:
                    attach_evidence(
                        session,
                        claimed.job_id,
                        organisation_id=claimed.organisation_id,
                        refs=[{
                            "kind": "tool-result",
                            "sha256": evidence_digest,
                            "size_bytes": (result.evidence or {}).get("size_bytes"),
                            "adapter": result.adapter_id,
                        }],
                    )
                store_result(
                    session,
                    claimed.job_id,
                    organisation_id=claimed.organisation_id,
                    result_summary=result.to_dict(),
                )
                transition_job(
                    session,
                    claimed.job_id,
                    organisation_id=claimed.organisation_id,
                    new_status="processed",
                    reason=f"{len(result.hosts)} host(s) parsed",
                )
                transition_job(
                    session,
                    claimed.job_id,
                    organisation_id=claimed.organisation_id,
                    new_status="completed",
                    reason="execution and collection succeeded",
                )
            return "completed"

        if result.status == "cancelled":
            with self._session_factory() as session:
                transition_job(
                    session,
                    claimed.job_id,
                    organisation_id=claimed.organisation_id,
                    new_status="cancelled",
                    reason=(result.error or {}).get("message", "cancelled by worker"),
                )
            return "cancelled"

        # failed / timeout — explicit, coded, never silent. A timeout that
        # blew the job's absolute deadline is recorded as ``expired`` (the
        # #19 deadline semantics); other timeouts stay failed/timeout.
        error = result.error or {}
        failure_code = error.get("code") or "internal-error"
        failure_reason = error.get("message") or f"adapter reported status {result.status}"

        deadline_blown = (
            result.status == "timeout"
            and claimed.deadline_at is not None
            and _as_aware(claimed.deadline_at) <= utcnow()
        )
        if deadline_blown:
            with self._session_factory() as session:
                transition_job(
                    session,
                    claimed.job_id,
                    organisation_id=claimed.organisation_id,
                    new_status="expired",
                    reason="deadline exceeded during execution",
                    failure_code="deadline-exceeded",
                    failure_reason="deadline exceeded during execution",
                )
            return "expired"

        with self._session_factory() as session:
            transition_job(
                session,
                claimed.job_id,
                organisation_id=claimed.organisation_id,
                new_status="failed",
                reason=failure_reason,
                failure_code=failure_code,
                failure_reason=failure_reason,
            )

        # Bounded auto-retry for retryable failure codes only (#19): the
        # retry is a NEW durable job; the chain bound lives in retry_job.
        if failure_code in RETRYABLE_FAILURE_CODES:
            retry = self._schedule_retry(claimed)
            if retry is not None:
                self.submit(retry.id)
                return "failed-with-retry"
        return "failed"

    def _schedule_retry(self, claimed: ClaimedJob) -> ScanJob | None:
        """Create + queue the next bounded retry attempt, or None if refused."""
        with self._session_factory() as session:
            retry = retry_job(
                session,
                claimed.job_id,
                organisation_id=claimed.organisation_id,
            )
            retry_id = retry.id
            retry_org = retry.organisation_id
        for state in ("authorised", "queued"):
            with self._session_factory() as session:
                transition_job(
                    session,
                    retry_id,
                    organisation_id=retry_org,
                    new_status=state,
                    reason=f"bounded retry of job {claimed.job_id}",
                )
        with self._session_factory() as session:
            return session.get(ScanJob, retry_id)

    # ------------------------------------------------------------------ #
    # Thread lifecycle
    # ------------------------------------------------------------------ #
    def _run_loop(self) -> None:  # pragma: no cover - exercised via start()
        while not self._stop_event.is_set():
            job_id = self.queue.get(timeout=self._poll_interval_s)
            if job_id is None:
                continue
            try:
                self.process_job(job_id)
            except Exception as exc:  # defensive: one bad job must not kill the loop
                print(f"[job-worker] job {job_id} crashed: {type(exc).__name__}: {exc}")
                try:
                    with self._session_factory() as session:
                        row = session.execute(
                            select(ScanJob.id, ScanJob.organisation_id, ScanJob.status)
                            .where(ScanJob.id == job_id)
                        ).first()
                        if row is not None and row.status == "running":
                            transition_job(
                                session,
                                job_id,
                                organisation_id=row.organisation_id,
                                new_status="failed",
                                reason=f"worker loop error: {type(exc).__name__}",
                                failure_code="internal-error",
                                failure_reason=f"worker loop error: {type(exc).__name__}",
                            )
                except Exception:  # pragma: no cover - last-resort guard
                    pass

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="job-worker")
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()


def register_job_worker(app, registry=None) -> JobWorker:
    """Build the local worker and attach it to ``app.extensions``.

    The worker is constructed always (so tests and operators can drive it),
    but its background thread only starts when ``JOBS_WORKER_AUTOSTART=1``
    is set in the environment. On start, ``recover_orphans`` re-enqueues
    anything persisted but pending from a previous process. *registry*
    defaults to the platform registry; tests inject a stub registry.
    """
    store = app.extensions.get("security")
    if store is None:
        raise RuntimeError(
            "register_job_worker requires register_security(app) first "
            "(shares the session factory)"
        )
    worker = JobWorker(store, registry=registry)
    app.extensions["job_worker"] = worker
    if os.getenv("JOBS_WORKER_AUTOSTART", "0") == "1":
        worker.recover_orphans()
        worker.start()
    return worker
