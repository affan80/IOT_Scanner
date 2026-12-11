"""Job status/history APIs and lifecycle audit trail (Project 3, issue #20).

REST surface over the #17 model, #18 worker and #19 policy. All endpoints
sit behind the Project 1 deny-by-default guard and are organisation-scoped
(deny by default — a foreign job is indistinguishable from a missing one).

Endpoints:
- ``POST /api/jobs``                  operator+ — create (+authorise+queue) a
  job; idempotent when ``idempotency_key`` is supplied (replays return the
  same job and never launch duplicate work)
- ``GET  /api/jobs``                  viewer+    — org-scoped, paginated list
- ``GET  /api/jobs/<id>``             viewer+    — full status incl. the
  validated ``iot.tool-result/1`` document and evidence references
- ``GET  /api/jobs/<id>/history``     viewer+    — every lifecycle transition
  (append-only audit trail from ``job_transitions``)
- ``POST /api/jobs/<id>/cancel``      operator+ — immediate for queued,
  cooperative (cancel event) for running
- ``POST /api/jobs/<id>/retry``       operator+ — bounded, retryable-only

Audit: ``job.*`` actions are appended to the Project 1 append-only
``AuditEvent`` trail for API-level actions, while lifecycle transitions live
in ``job_transitions`` (one row per validated state change, written in the
same transaction by ``job_service.transition_job``).

Failed jobs never appear successful: the serializer reports the persisted
``status`` verbatim plus the closed-vocabulary ``failure_code`` and a
bounded, safe ``failure_reason``. Evidence references carry digests/sizes
only — raw tool output is never embedded.

Usage in server/app.py (after register_security / register_job_worker)::

    from jobs_api import register_jobs
    register_jobs(app)
"""

from __future__ import annotations

from sqlalchemy import select

from job_lifecycle import IllegalTransition
from job_models import MAX_JOB_TARGETS, ScanJob
from job_service import (
    JobError,
    JobNotFound,
    get_or_create_job,
    request_cancellation,
    retry_job,
    transition_job,
)
from security_api import _audit, _bad, _iso, _json_body, _require_role

# Audit actions emitted by this module (documented in docs/JOB_LIFECYCLE.md).
JOB_AUDIT_ACTIONS = (
    "job.create", "job.create_rejected", "job.deduplicated",
    "job.cancel", "job.cancel_rejected", "job.retry", "job.retry_rejected",
)

MAX_LIST_LIMIT = 100
_MAX_REASON_LEN = 400
_MAX_DEADLINE_MINUTES = 24 * 60


def _safe_reason(text: str | None) -> str | None:
    if not text:
        return None
    cleaned = str(text).replace("\x00", "").strip()
    return cleaned[:_MAX_REASON_LEN] or None


def _serialize_job(job: ScanJob, *, include_result: bool = False) -> dict:
    """JSON-safe job view. Status is reported verbatim — a failed job can
    never look successful."""
    data = {
        "id": job.id,
        "organisation_id": job.organisation_id,
        "created_by_id": job.created_by_id,
        "scope_id": job.scope_id,
        "tool_id": job.tool_id,
        "profile_id": job.profile_id,
        "targets": list(job.targets or []),
        "args": dict(job.args or {}),
        "status": job.status,
        "idempotency_key": job.idempotency_key,
        "retry_of_id": job.retry_of_id,
        "created_at": _iso(job.created_at),
        "updated_at": _iso(job.updated_at),
        "authorised_at": _iso(job.authorised_at) if job.authorised_at else None,
        "queued_at": _iso(job.queued_at) if job.queued_at else None,
        "started_at": _iso(job.started_at) if job.started_at else None,
        "collected_at": _iso(job.collected_at) if job.collected_at else None,
        "processed_at": _iso(job.processed_at) if job.processed_at else None,
        "completed_at": _iso(job.completed_at) if job.completed_at else None,
        "terminal_at": _iso(job.terminal_at) if job.terminal_at else None,
        "failure_code": job.failure_code,
        "failure_reason": _safe_reason(job.failure_reason),
        "evidence_refs": list(job.evidence_refs or []),
        "cancel_requested": bool(job.cancel_requested),
        "deadline_at": _iso(job.deadline_at) if job.deadline_at else None,
    }
    if include_result:
        # Present even when None so consumers never guess; a failed job's
        # result is either absent or a non-completed failure document.
        data["result"] = job.result
    return data


def register_jobs(app, registry=None) -> None:
    """Register the jobs blueprint on *app*.

    Must be called AFTER ``register_security`` (auth + audit) and after
    ``register_job_worker`` (job submission + cancel signalling). *registry*
    defaults to the platform registry; tests inject the stub registry.
    """
    store = app.extensions.get("security")
    if store is None:
        raise RuntimeError("register_jobs requires register_security(app) first")
    worker = app.extensions.get("job_worker")
    if worker is None:
        raise RuntimeError("register_jobs requires register_job_worker(app) first")
    if registry is None:
        from tools.registry import get_default_registry

        registry = get_default_registry()

    from flask import Blueprint, g, jsonify, request

    bp = Blueprint("jobs", __name__)

    # ------------------------------------------------------------------ #
    # Create (+authorise+queue) — idempotent
    # ------------------------------------------------------------------ #
    @bp.post("/api/jobs")
    def create_job_endpoint():
        deny = _require_role(store, "operator")
        if deny:
            return deny
        user = g.current_user
        payload = _json_body()
        if not payload:
            return _bad("invalid request body", 400)

        scope_id = payload.get("scope_id")
        tool_id = payload.get("tool_id")
        profile_id = payload.get("profile_id")
        targets = payload.get("targets")
        args = payload.get("args") or {}
        idempotency_key = payload.get("idempotency_key")
        deadline_minutes = payload.get("deadline_minutes")

        if not isinstance(scope_id, int) or isinstance(scope_id, bool):
            return _bad("scope_id: must be an integer", 400)
        if not isinstance(tool_id, str) or not tool_id.strip():
            return _bad("tool_id: must be a non-empty string", 400)
        if not isinstance(profile_id, str) or not profile_id.strip():
            return _bad("profile_id: must be a non-empty string", 400)
        if (
            not isinstance(targets, list)
            or not targets
            or len(targets) > MAX_JOB_TARGETS
            or not all(isinstance(t, str) and t.strip() for t in targets)
        ):
            return _bad(
                f"targets: must be a non-empty list of at most {MAX_JOB_TARGETS} strings",
                400,
            )
        if idempotency_key is not None and (
            not isinstance(idempotency_key, str) or not (1 <= len(idempotency_key) <= 128)
        ):
            return _bad("idempotency_key: must be a 1..128 character string", 400)
        if deadline_minutes is not None:
            if not isinstance(deadline_minutes, int) or isinstance(deadline_minutes, bool) \
                    or not (1 <= deadline_minutes <= _MAX_DEADLINE_MINUTES):
                return _bad(
                    f"deadline_minutes: must be an integer in 1..{_MAX_DEADLINE_MINUTES}",
                    400,
                )

        adapter = registry.get(tool_id.strip())
        if adapter is None:
            _audit(store, org_id=user.organisation_id, actor_id=user.id,
                   action="job.create_rejected", target=f"tool:{tool_id}",
                   detail={"reason": "adapter-unregistered"})
            return _bad("tool is not registered", 400)

        from security_models import ApprovedScope, utcnow
        from datetime import timedelta

        with store["session_factory"]() as session:
            scope = session.execute(
                select(ApprovedScope).where(
                    ApprovedScope.id == scope_id,
                    ApprovedScope.organisation_id == user.organisation_id,
                    ApprovedScope.is_active.is_(True),
                )
            ).scalar_one_or_none()
        if scope is None:
            _audit(store, org_id=user.organisation_id, actor_id=user.id,
                   action="job.create_rejected", target=f"tool:{tool_id}",
                   detail={"reason": "scope-not-found", "scope_id": scope_id})
            return _bad("approved scope not found", 404)

        # Dry-run validation at the API boundary (the worker revalidates
        # everything again independently at execution time).
        profile = adapter.manifest.profile(profile_id.strip())
        approval_granted = False
        if profile is not None and profile["requires_approval"]:
            from security_models import ScanApproval

            with store["session_factory"]() as session:
                approval_granted = session.execute(
                    select(ScanApproval.id).where(
                        ScanApproval.scope_id == scope.id,
                        ScanApproval.profile == profile["category"],
                        ScanApproval.revoked_at.is_(None),
                        ScanApproval.expires_at > utcnow(),
                    )
                ).first() is not None
        _, violations = adapter.validate_request(
            targets,
            profile_id.strip(),
            scope_networks=list(scope.networks or []),
            allowed_profiles=set(scope.allowed_profiles or []),
            approval_granted=approval_granted,
        )
        if violations:
            _audit(store, org_id=user.organisation_id, actor_id=user.id,
                   action="job.create_rejected", target=f"tool:{tool_id}",
                   detail={"profile_id": profile_id, "violations": violations[:10],
                           "scope_id": scope_id})
            return jsonify({"error": "job validation failed", "violations": violations[:20]}), 400

        deadline_at = None
        if deadline_minutes is not None:
            deadline_at = utcnow() + timedelta(minutes=deadline_minutes)

        kwargs = dict(
            organisation_id=user.organisation_id,
            created_by_id=user.id,
            scope_id=scope.id,
            tool_id=tool_id.strip(),
            profile_id=profile_id.strip(),
            targets=[t.strip() for t in targets],
            args=args if isinstance(args, dict) else {},
            idempotency_key=idempotency_key,
            deadline_at=deadline_at,
        )
        with store["session_factory"]() as session:
            try:
                job, created = get_or_create_job(session, **kwargs)
            except JobError as exc:
                _audit(store, org_id=user.organisation_id, actor_id=user.id,
                       action="job.create_rejected", target=f"tool:{tool_id}",
                       detail={"reason": str(exc)[:200]})
                return _bad(str(exc), 400)
            job_id = job.id
            job_status = job.status

        if not created:
            # Idempotent replay: same durable job, no duplicate dispatch.
            _audit(store, org_id=user.organisation_id, actor_id=user.id,
                   action="job.deduplicated", target=f"job:{job_id}",
                   detail={"idempotency_key": idempotency_key})
            return jsonify(_serialize_job(_load_job(store, job_id, user.organisation_id))), 200

        # Authorise + queue the freshly persisted job, then hand it to the
        # worker. If the bounded queue is full the durable row simply stays
        # queued (recovery re-enqueues it later).
        with store["session_factory"]() as session:
            transition_job(session, job_id, organisation_id=user.organisation_id,
                           new_status="authorised", actor_id=user.id,
                           reason="org/scope/profile/approval validated at creation")
            transition_job(session, job_id, organisation_id=user.organisation_id,
                           new_status="queued", actor_id=user.id,
                           reason="submitted to local worker queue")
        worker.submit(job_id)
        _audit(store, org_id=user.organisation_id, actor_id=user.id,
               action="job.create", target=f"job:{job_id}",
               detail={"tool_id": tool_id, "profile_id": profile_id,
                       "scope_id": scope.id, "targets": len(targets)})
        return jsonify(_serialize_job(_load_job(store, job_id, user.organisation_id))), 201

    # ------------------------------------------------------------------ #
    # Listing + detail + history
    # ------------------------------------------------------------------ #
    @bp.get("/api/jobs")
    def list_jobs():
        deny = _require_role(store, "viewer")
        if deny:
            return deny
        user = g.current_user
        try:
            limit = min(max(int(request.args.get("limit", 20)), 1), MAX_LIST_LIMIT)
            offset = max(int(request.args.get("offset", 0)), 0)
        except ValueError:
            return _bad("invalid limit/offset", 400)
        status_filter = request.args.get("status")
        with store["session_factory"]() as session:
            query = (
                select(ScanJob)
                .where(ScanJob.organisation_id == user.organisation_id)
                .order_by(ScanJob.id.desc())
            )
            if status_filter:
                query = query.where(ScanJob.status == status_filter)
            rows = session.execute(query.limit(limit).offset(offset)).scalars().all()
            return jsonify({
                "jobs": [_serialize_job(j) for j in rows],
                "limit": limit,
                "offset": offset,
            })

    @bp.get("/api/jobs/<int:job_id>")
    def job_detail(job_id: int):
        deny = _require_role(store, "viewer")
        if deny:
            return deny
        user = g.current_user
        job = _load_job(store, job_id, user.organisation_id)
        if job is None:
            return _bad("job not found", 404)
        return jsonify(_serialize_job(job, include_result=True))

    @bp.get("/api/jobs/<int:job_id>/history")
    def job_history_endpoint(job_id: int):
        deny = _require_role(store, "viewer")
        if deny:
            return deny
        user = g.current_user
        from job_service import job_history

        with store["session_factory"]() as session:
            rows = job_history(session, job_id, organisation_id=user.organisation_id)
            return jsonify({
                "job_id": job_id,
                "transitions": [
                    {
                        "id": t.id,
                        "from_status": t.from_status,
                        "to_status": t.to_status,
                        "actor_id": t.actor_id,
                        "reason": _safe_reason(t.reason),
                        "detail": dict(t.detail or {}),
                        "created_at": _iso(t.created_at),
                    }
                    for t in rows
                ],
            })

    # ------------------------------------------------------------------ #
    # Cancellation + bounded retry
    # ------------------------------------------------------------------ #
    @bp.post("/api/jobs/<int:job_id>/cancel")
    def cancel_job_endpoint(job_id: int):
        deny = _require_role(store, "operator")
        if deny:
            return deny
        user = g.current_user
        with store["session_factory"]() as session:
            try:
                outcome = request_cancellation(
                    session, job_id,
                    organisation_id=user.organisation_id,
                    actor_id=user.id,
                    reason=(request.get_json(silent=True) or {}).get("reason", "")
                    if request.is_json else "",
                )
            except JobNotFound:
                return _bad("job not found", 404)
            except IllegalTransition as exc:
                _audit(store, org_id=user.organisation_id, actor_id=user.id,
                       action="job.cancel_rejected", target=f"job:{job_id}",
                       detail={"reason": str(exc)[:200]})
                return _bad(str(exc), 409)
        if outcome == "cancel-requested":
            worker.request_cancel(job_id)  # cooperative interrupt of live execution
        _audit(store, org_id=user.organisation_id, actor_id=user.id,
               action="job.cancel", target=f"job:{job_id}",
               detail={"outcome": outcome})
        return jsonify({"job_id": job_id, "outcome": outcome,
                        "job": _serialize_job(_load_job(store, job_id, user.organisation_id))})

    @bp.post("/api/jobs/<int:job_id>/retry")
    def retry_job_endpoint(job_id: int):
        deny = _require_role(store, "operator")
        if deny:
            return deny
        user = g.current_user
        with store["session_factory"]() as session:
            try:
                retry = retry_job(session, job_id, organisation_id=user.organisation_id)
            except JobNotFound:
                return _bad("job not found", 404)
            except JobError as exc:
                _audit(store, org_id=user.organisation_id, actor_id=user.id,
                       action="job.retry_rejected", target=f"job:{job_id}",
                       detail={"reason": str(exc)[:200]})
                return _bad(str(exc), 409)
            retry_id = retry.id
        with store["session_factory"]() as session:
            transition_job(session, retry_id, organisation_id=user.organisation_id,
                           new_status="authorised", actor_id=user.id,
                           reason=f"manual retry of job {job_id}")
            transition_job(session, retry_id, organisation_id=user.organisation_id,
                           new_status="queued", actor_id=user.id,
                           reason=f"manual retry of job {job_id}")
        worker.submit(retry_id)
        _audit(store, org_id=user.organisation_id, actor_id=user.id,
               action="job.retry", target=f"job:{retry_id}",
               detail={"retry_of_id": job_id})
        return jsonify(_serialize_job(_load_job(store, retry_id, user.organisation_id))), 201

    app.register_blueprint(bp)
    return app


def _load_job(store, job_id: int, organisation_id: int):
    """Org-scoped load; returns None for missing/foreign jobs."""
    from job_service import get_job

    with store["session_factory"]() as session:
        job = get_job(session, job_id, organisation_id=organisation_id)
        if job is None:
            return None
        session.expunge(job)
        return job
