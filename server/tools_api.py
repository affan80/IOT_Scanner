"""Tool registry API (Project 2 — issues #14/#15/#16, parent #3).

Read-only registry surface plus a dry-run validator. Deliberately NO
execution endpoint: scheduling and running jobs is Project 3 (issue #4);
this phase only makes tools discoverable and their inputs provably safe.

Endpoints (all behind the Project 1 deny-by-default auth guard):
- ``GET  /api/tools``                      viewer+   — registry listing incl. health
- ``GET  /api/tools/<tool_id>``            viewer+   — full manifest detail
- ``POST /api/tools/<tool_id>/validate``   operator+ — dry-run validation of
  (targets, profile) against an approved scope; never executes anything.

Audit: ``tool.validate`` / ``tool.validate_rejected`` are appended to the
Project 1 append-only audit trail.

Usage in server/app.py (after register_security)::

    from tools_api import register_tools
    register_tools(app)
"""

from __future__ import annotations

from flask import Blueprint, g, jsonify, request

from security_api import _audit, _bad, _json_body, _require_role  # module-internal helpers
from tools.registry import get_default_registry

# Audit actions emitted by this module (documented in docs/TOOL_ADAPTERS.md).
TOOL_AUDIT_ACTIONS = ("tool.validate", "tool.validate_rejected")

MAX_VALIDATE_TARGETS = 512


def register_tools(app) -> None:
    """Register the tools blueprint on *app*.

    Must be called AFTER ``register_security(app)`` — the security guard and
    store are prerequisites for auth and auditing.
    """
    store = app.extensions.get("security")
    if store is None:
        raise RuntimeError(
            "register_tools requires register_security(app) to be called first "
            "(auth guard and audit store are shared)"
        )
    registry = get_default_registry()
    bp = Blueprint("tools", __name__)

    # ---- listing -------------------------------------------------------------
    @bp.get("/api/tools")
    def list_tools():
        deny = _require_role(store, "viewer")
        if deny:
            return deny
        include_manifest = request.args.get("detail") == "full"
        summary = registry.summary(refresh_health=True)
        if include_manifest:
            for entry in summary["registered"]:
                adapter = registry.get(entry["id"])
                entry["manifest"] = adapter.manifest.to_api_dict()
        return jsonify(summary)

    @bp.get("/api/tools/<tool_id>")
    def tool_detail(tool_id):
        deny = _require_role(store, "viewer")
        if deny:
            return deny
        adapter = registry.get(tool_id)
        if adapter is None:
            summary = registry.summary(refresh_health=False)
            gated = next((it for it in summary["gated"] if it["id"] == tool_id), None)
            if gated is not None:
                return jsonify({"id": tool_id, "status": "gated", "reason": gated["reason"]})
            return _bad("tool not found", 404)
        manifest = adapter.manifest.to_api_dict()
        health = adapter.check_health().to_dict()
        return jsonify({
            "id": manifest["id"],
            "manifest": manifest,
            "health": health,
            "selectable": adapter.manifest.selectable and health["state"] == "installed",
        })

    # ---- dry-run validation --------------------------------------------------
    @bp.post("/api/tools/<tool_id>/validate")
    def validate_request(tool_id):
        deny = _require_role(store, "operator")
        if deny:
            return deny
        user = g.current_user
        adapter = registry.get(tool_id)
        if adapter is None:
            return _bad("tool not found", 404)

        payload = _json_body()
        if not payload:
            return _bad("invalid request body", 400)
        scope_id = payload.get("scope_id")
        targets = payload.get("targets")
        if not isinstance(scope_id, int) or isinstance(scope_id, bool):
            return _bad("scope_id: must be an integer", 400)
        if (
            not isinstance(targets, list)
            or not targets
            or len(targets) > MAX_VALIDATE_TARGETS
            or not all(isinstance(t, str) for t in targets)
        ):
            return _bad(
                f"targets: must be a non-empty list of at most {MAX_VALIDATE_TARGETS} strings",
                400,
            )

        from sqlalchemy import select

        from security_models import ApprovedScope

        with store["session_factory"]() as session:
            scope = session.execute(
                select(ApprovedScope).where(
                    ApprovedScope.id == scope_id,
                    ApprovedScope.organisation_id == user.organisation_id,
                    ApprovedScope.is_active.is_(True),
                )
            ).scalar_one_or_none()
        if scope is None:
            # Not found OR another organisation's scope — identical answer
            # either way (org isolation, deny by default).
            _audit(store, org_id=user.organisation_id, actor_id=user.id,
                   action="tool.validate_rejected", target=f"tool:{tool_id}",
                   detail={"reason": "scope-not-found", "scope_id": scope_id})
            return _bad("approved scope not found", 404)

        profile_id = payload.get("profile_id")
        profile = adapter.manifest.profile(profile_id) if isinstance(profile_id, str) else None
        approval_granted = (
            _live_approval_for_category(store, scope.id, profile["category"])
            if profile is not None
            else False
        )
        argv_preview, violations = adapter.validate_request(
            targets,
            profile_id,
            scope_networks=list(scope.networks or []),
            allowed_profiles=set(scope.allowed_profiles or []),
            approval_granted=approval_granted,
        )

        if violations:
            _audit(store, org_id=user.organisation_id, actor_id=user.id,
                   action="tool.validate_rejected", target=f"tool:{tool_id}",
                   detail={"profile_id": profile_id, "violations": violations[:10],
                           "scope_id": scope_id})
            return jsonify({"valid": False, "violations": violations[:20]}), 400

        assert profile is not None and argv_preview is not None
        _audit(store, org_id=user.organisation_id, actor_id=user.id,
               action="tool.validate", target=f"tool:{tool_id}",
               detail={"profile_id": profile_id, "scope_id": scope_id,
                       "targets": len(targets), "category": profile["category"]})
        return jsonify({
            "valid": True,
            "tool": {"id": adapter.manifest.id, "version": adapter.manifest.version},
            "profile_id": profile_id,
            "category": profile["category"],
            "argv_preview": argv_preview,
            "effective_timeout_s": profile["timeout_s"],
            "approval_granted": approval_granted,
        }), 200

    app.register_blueprint(bp)
    return app


def _live_approval_for_category(store, scope_id: int, category: str) -> bool:
    """True when a live ScanApproval exists for (scope, profile category).

    Mirrors the Project 1 intrusive-scan gate: approvals are recorded with
    the SCAN_PROFILES category in ``ScanApproval.profile``.
    """
    if not isinstance(category, str) or not category:
        return False
    from sqlalchemy import select

    from security_models import ScanApproval, utcnow

    with store["session_factory"]() as session:
        row = session.execute(
            select(ScanApproval.id).where(
                ScanApproval.scope_id == scope_id,
                ScanApproval.profile == category,
                ScanApproval.revoked_at.is_(None),
                ScanApproval.expires_at > utcnow(),
            )
        ).first()
        return row is not None
