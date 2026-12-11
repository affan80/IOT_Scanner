"""Security foundation API (Project 1 — issues #9-#12).

Adds to the canonical Flask backend:

- Session-cookie authentication with server-side, revocable sessions (#9)
- Roles (admin / operator / viewer) + organisation isolation, deny by default (#10)
- Approved scan scopes, target containment validation, intrusive-scan approval
  gates (#11)
- Rate limits, security headers, safe JSON errors, sensitive-value redaction and
  an append-only audit trail (#12)

Usage in server/app.py::

    from security_api import register_security, current_identity
    register_security(app)          # engine resolved from env (see security_models)

    @socketio.on("connect")
    def handle_connect():
        if current_identity(app) is None:
            return False            # reject unauthenticated socket connections

The blueprint is exercised by server/tests/test_*.py against in-memory SQLite;
app.py wires the production engine from the environment. Audit rows are only
ever INSERTed — no code path updates or deletes them.
"""

from __future__ import annotations

import hashlib
import ipaddress
import threading
import time
from collections import defaultdict, deque
from datetime import timedelta

from flask import Blueprint, Response, current_app, g, jsonify, request
from sqlalchemy import select

from security_models import (
    SCAN_PROFILES,
    SESSION_COOKIE,
    SESSION_TTL_HOURS,
    UTC,
    AuditEvent,
    ApprovedScope,
    AuthSession,
    Organisation,
    ROLES,
    ScanApproval,
    ScanRequest,
    User,
    make_session_factory,
    utcnow,
)

SENSITIVE_KEY_FRAGMENTS = ("password", "secret", "token", "credential", "authorization", "cookie")
PASSWORD_MIN_LENGTH = 10

PUBLIC_API_PATHS = ("/api/health", "/api/auth/login", "/api/auth/bootstrap")

# Full set of audit actions this phase emits (docs/RBAC.md mirrors this list).
AUDIT_ACTIONS = (
    "auth.bootstrap", "auth.login", "auth.login_failed", "auth.logout",
    "auth.rate_limited", "authz.denied", "user.created", "scope.created",
    "scope.updated", "scope.deleted", "scope.rejected", "scope.approval_granted",
    "scan.request_accepted", "scan.request_denied",
)

ROLE_HIERARCHY = {"viewer": 0, "operator": 1, "admin": 2}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def redact(value):
    """Return a copy of *value* with sensitive keys stripped. Never mutates."""
    if isinstance(value, dict):
        clean = {}
        for key, val in value.items():
            if any(fragment in str(key).lower() for fragment in SENSITIVE_KEY_FRAGMENTS):
                clean[key] = "[REDACTED]"
            else:
                clean[key] = redact(val)
        return clean
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


class RateLimiter:
    """Thread-safe, in-process sliding-window rate limiter.

    Suitable for the single-node deployment this phase targets; a distributed
    backend (Redis) is the documented upgrade path.
    """

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window_s: float) -> bool:
        """Record one hit; return True if allowed within limit/window."""
        now = time.monotonic()
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= now - window_s:
                bucket.popleft()
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            return True


def _client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return forwarded or request.remote_addr or "unknown"


def _bad(error: str, status: int):
    return jsonify({"error": error}), status


def _json_body():
    if not request.is_json:
        return None
    payload = request.get_json(silent=True)
    return payload if isinstance(payload, dict) else None


def _valid_username(name) -> bool:
    if not isinstance(name, str) or not 3 <= len(name) <= 80:
        return False
    return all(ch.isalnum() or ch in "_.-" for ch in name)


def _valid_password(pw) -> bool:
    return isinstance(pw, str) and len(pw) >= PASSWORD_MIN_LENGTH


def _parse_networks(raw) -> list[str]:
    """Normalise a list of CIDR/IP strings; raise ValueError on anything
    ambiguous (hostnames are rejected — targets must be explicit)."""
    if not isinstance(raw, list) or not raw:
        raise ValueError("networks must be a non-empty list of CIDR or IP strings")
    normalised = []
    for item in raw:
        if not isinstance(item, str):
            raise ValueError("each network entry must be a string")
        normalised.append(str(ipaddress.ip_network(item.strip(), strict=False)))
    return normalised


def _validate_profiles(raw) -> list[str]:
    if not isinstance(raw, list) or not raw:
        raise ValueError("allowed_profiles must be a non-empty list")
    unknown = [p for p in raw if p not in SCAN_PROFILES]
    if unknown:
        raise ValueError(f"unknown profiles: {unknown}")
    return list(dict.fromkeys(raw))


def _iso(dt) -> str:
    return dt.isoformat() if dt.tzinfo else dt.replace(tzinfo=UTC).isoformat()


# --------------------------------------------------------------------------- #
# Identity helpers
# --------------------------------------------------------------------------- #
def current_identity(app):
    """Return (user, session) for the request cookie, or (None, None).

    Works from any handler with request context — e.g. the Socket.IO connect
    handler in app.py.
    """
    store = app.extensions.get("security")
    raw_token = request.cookies.get(SESSION_COOKIE)
    if not store or not raw_token:
        return None, None
    digest = hashlib.sha256(raw_token.encode()).hexdigest()
    with store["session_factory"]() as session:
        row = session.execute(
            select(AuthSession, User)
            .join(User, User.id == AuthSession.user_id)
            .where(AuthSession.token_hash == digest)
        ).first()
        if row is None:
            return None, None
        auth_row, user = row
        if not auth_row.is_live or not user.is_active:
            return None, None
        return user, auth_row


def _issue_session(store, user_id: int, ip: str) -> str:
    raw, digest = AuthSession.new_token()
    with store["session_factory"]() as session:
        session.add(
            AuthSession(
                user_id=user_id,
                token_hash=digest,
                created_ip=ip,
                expires_at=utcnow() + timedelta(hours=SESSION_TTL_HOURS),
            )
        )
        session.commit()
    return raw


def _audit(store, *, org_id, actor_id, action, target="", detail=None):
    """Insert one append-only audit event in its own committed transaction."""
    with store["session_factory"]() as session:
        session.add(
            AuditEvent(
                organisation_id=org_id,
                actor_id=actor_id,
                action=action,
                target=target,
                detail=redact(detail or {}),
                source_ip=_client_ip(),
            )
        )
        session.commit()


def _require_role(store, minimum: str):
    """Return None when the identity holds *minimum*, else the error response."""
    user, _ = current_identity(store["app"])
    if user is None:
        return _bad("authentication required", 401)
    g.current_user = user
    if ROLE_HIERARCHY.get(user.role, -1) < ROLE_HIERARCHY[minimum]:
        _audit(store, org_id=user.organisation_id, actor_id=user.id,
               action="authz.denied", target=request.path,
               detail={"required": minimum, "role": user.role})
        return _bad("insufficient role", 403)
    return None


def _set_session_cookie(resp: Response, raw_token: str) -> None:
    resp.set_cookie(
        SESSION_COOKIE,
        raw_token,
        httponly=True,
        samesite="Lax",
        secure=bool(current_app.config.get("SECURITY_COOKIE_SECURE", False)),
        max_age=SESSION_TTL_HOURS * 3600,
        path="/",
    )


# --------------------------------------------------------------------------- #
# Blueprint
# --------------------------------------------------------------------------- #
def create_security_blueprint(engine, store) -> Blueprint:
    bp = Blueprint("security", __name__)

    def audit(**kwargs):
        _audit(store, **kwargs)

    # ---- authentication (#9) -------------------------------------------------
    @bp.post("/api/auth/bootstrap")
    def bootstrap():
        """One-time setup: creates the first organisation + admin account.
        Rejected once any organisation exists. Deliberately does NOT open a
        session — the operator must log in explicitly afterwards."""
        if not store["limiter"].hit(f"bootstrap:{_client_ip()}", limit=5, window_s=300):
            return _bad("rate limited", 429)
        with store["session_factory"]() as session:
            if session.execute(select(Organisation.id).limit(1)).first() is not None:
                return _bad("setup already completed", 409)
        payload = _json_body()
        if not payload:
            return _bad("invalid request body", 400)
        org_name = str(payload.get("org_name", "")).strip()
        username = payload.get("username")
        password = payload.get("password")
        if not 1 <= len(org_name) <= 120 or not _valid_username(username) or not _valid_password(password):
            return _bad("invalid setup payload", 400)
        with store["session_factory"]() as session:
            org = Organisation(name=org_name)
            session.add(org)
            session.flush()
            admin = User(organisation_id=org.id, username=username, role="admin")
            admin.set_password(password)
            session.add(admin)
            session.commit()
            org_id, admin_id = org.id, admin.id
        audit(org_id=org_id, actor_id=admin_id, action="auth.bootstrap",
              target=f"org:{org_name}", detail={"username": username})
        return jsonify({"status": "ok", "org_id": org_id,
                        "next": "log in with the bootstrap admin account"}), 201

    @bp.post("/api/auth/login")
    def login():
        ip = _client_ip()
        payload = _json_body()
        username = str((payload or {}).get("username", ""))
        if not store["limiter"].hit(f"login:{ip}:{username}", limit=5, window_s=300):
            audit(org_id=None, actor_id=None, action="auth.rate_limited",
                  target=f"login:{username}", detail={"ip": ip})
            return _bad("rate limited", 429)
        if not payload:
            return _bad("invalid request body", 400)
        password = payload.get("password", "")
        with store["session_factory"]() as session:
            user = session.execute(
                select(User).where(User.username == username)
            ).scalar_one_or_none()
            if user is None or not user.is_active or not user.check_password(password):
                audit(org_id=user.organisation_id if user else None, actor_id=None,
                      action="auth.login_failed", target=username, detail={"ip": ip})
                return _bad("invalid credentials", 401)
            user_id, org_id, role = user.id, user.organisation_id, user.role
        audit(org_id=org_id, actor_id=user_id, action="auth.login",
              target=username, detail={"ip": ip})
        raw = _issue_session(store, user_id, ip)
        resp = jsonify({"status": "ok", "role": role})
        _set_session_cookie(resp, raw)
        return resp

    @bp.post("/api/auth/logout")
    def logout():
        user, auth_row = current_identity(store["app"])
        if user is None:
            return _bad("authentication required", 401)
        with store["session_factory"]() as session:
            row = session.get(AuthSession, auth_row.id)
            if row is not None:
                row.revoked_at = utcnow()
                session.commit()
        audit(org_id=user.organisation_id, actor_id=user.id,
              action="auth.logout", target=user.username)
        resp = jsonify({"status": "ok"})
        resp.delete_cookie(SESSION_COOKIE)
        return resp

    @bp.get("/api/auth/me")
    def me():
        deny = _require_role(store, "viewer")
        if deny:
            return deny
        user = g.current_user
        return jsonify({
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "org_id": user.organisation_id,
        })

    # ---- users (admin, #10) --------------------------------------------------
    @bp.post("/api/admin/users")
    def create_user():
        deny = _require_role(store, "admin")
        if deny:
            return deny
        admin = g.current_user
        payload = _json_body()
        if not payload:
            return _bad("invalid request body", 400)
        username, role, password = payload.get("username"), payload.get("role"), payload.get("password")
        if not _valid_username(username) or role not in ROLES or not _valid_password(password):
            return _bad("invalid user payload", 400)
        with store["session_factory"]() as session:
            if session.execute(select(User.id).where(User.username == username)).first():
                return _bad("username exists", 409)
            new_user = User(organisation_id=admin.organisation_id, username=username, role=role)
            new_user.set_password(password)
            session.add(new_user)
            session.commit()
            new_id = new_user.id
        audit(org_id=admin.organisation_id, actor_id=admin.id, action="user.created",
              target=username, detail={"role": role})
        return jsonify({"status": "ok", "id": new_id, "role": role}), 201

    @bp.get("/api/admin/users")
    def list_users():
        deny = _require_role(store, "admin")
        if deny:
            return deny
        admin = g.current_user
        with store["session_factory"]() as session:
            rows = session.execute(
                select(User).where(User.organisation_id == admin.organisation_id)
            ).scalars().all()
            return jsonify([
                {"id": u.id, "username": u.username, "role": u.role, "is_active": u.is_active}
                for u in rows
            ])

    # ---- scopes (#11) ----------------------------------------------------------
    @bp.get("/api/scopes")
    def list_scopes():
        deny = _require_role(store, "viewer")
        if deny:
            return deny
        user = g.current_user
        with store["session_factory"]() as session:
            rows = session.execute(
                select(ApprovedScope).where(
                    ApprovedScope.organisation_id == user.organisation_id,
                    ApprovedScope.is_active.is_(True),
                )
            ).scalars().all()
            return jsonify([
                {"id": s.id, "name": s.name, "networks": s.networks,
                 "allowed_profiles": s.allowed_profiles}
                for s in rows
            ])

    @bp.post("/api/scopes")
    def create_scope():
        deny = _require_role(store, "admin")
        if deny:
            return deny
        admin = g.current_user
        payload = _json_body()
        if not payload:
            return _bad("invalid request body", 400)
        try:
            networks = _parse_networks(payload.get("networks"))
            profiles = _validate_profiles(payload.get("allowed_profiles"))
        except ValueError as exc:
            audit(org_id=admin.organisation_id, actor_id=admin.id,
                  action="scope.rejected", target=str(payload.get("name", "")),
                  detail={"reason": str(exc)})
            return _bad("invalid scope payload", 400)
        name = str(payload.get("name", "")).strip()
        if not 1 <= len(name) <= 120:
            return _bad("invalid scope name", 400)
        with store["session_factory"]() as session:
            scope = ApprovedScope(
                organisation_id=admin.organisation_id,
                name=name,
                networks=networks,
                allowed_profiles=profiles,
                created_by_id=admin.id,
            )
            session.add(scope)
            session.commit()
            scope_id = scope.id
        audit(org_id=admin.organisation_id, actor_id=admin.id, action="scope.created",
              target=f"scope:{name}", detail={"networks": networks, "profiles": profiles})
        return jsonify({"status": "ok", "id": scope_id}), 201

    @bp.put("/api/scopes/<int:scope_id>")
    def update_scope(scope_id: int):
        deny = _require_role(store, "admin")
        if deny:
            return deny
        admin = g.current_user
        payload = _json_body()
        if not payload:
            return _bad("invalid request body", 400)
        with store["session_factory"]() as session:
            scope = session.execute(
                select(ApprovedScope).where(
                    ApprovedScope.id == scope_id,
                    ApprovedScope.organisation_id == admin.organisation_id,
                )
            ).scalar_one_or_none()
            if scope is None:  # cross-org lookups are indistinguishable 404s
                return _bad("not found", 404)
            before = {"networks": list(scope.networks), "profiles": list(scope.allowed_profiles)}
            try:
                if "networks" in payload:
                    scope.networks = _parse_networks(payload["networks"])
                if "allowed_profiles" in payload:
                    scope.allowed_profiles = _validate_profiles(payload["allowed_profiles"])
                if "name" in payload:
                    name = str(payload["name"]).strip()
                    if not 1 <= len(name) <= 120:
                        return _bad("invalid scope name", 400)
                    scope.name = name
            except ValueError as exc:
                audit(org_id=admin.organisation_id, actor_id=admin.id,
                      action="scope.rejected", target=f"scope:{scope_id}",
                      detail={"reason": str(exc)})
                return _bad("invalid scope payload", 400)
            after = {"networks": list(scope.networks), "profiles": list(scope.allowed_profiles)}
            session.commit()
        audit(org_id=admin.organisation_id, actor_id=admin.id, action="scope.updated",
              target=f"scope:{scope_id}", detail={"before": before, "after": after})
        return jsonify({"status": "ok"})

    @bp.delete("/api/scopes/<int:scope_id>")
    def delete_scope(scope_id: int):
        deny = _require_role(store, "admin")
        if deny:
            return deny
        admin = g.current_user
        with store["session_factory"]() as session:
            scope = session.execute(
                select(ApprovedScope).where(
                    ApprovedScope.id == scope_id,
                    ApprovedScope.organisation_id == admin.organisation_id,
                )
            ).scalar_one_or_none()
            if scope is None:
                return _bad("not found", 404)
            scope.is_active = False
            session.commit()
        audit(org_id=admin.organisation_id, actor_id=admin.id,
              action="scope.deleted", target=f"scope:{scope_id}")
        return jsonify({"status": "ok"})

    # ---- approvals (#11) ---------------------------------------------------------
    @bp.post("/api/scopes/<int:scope_id>/approvals")
    def grant_approval(scope_id: int):
        deny = _require_role(store, "admin")
        if deny:
            return deny
        admin = g.current_user
        payload = _json_body()
        if not payload:
            return _bad("invalid request body", 400)
        profile = payload.get("profile")
        if profile not in SCAN_PROFILES:
            return _bad("invalid profile", 400)
        ttl_hours = payload.get("ttl_hours", 24)
        if not isinstance(ttl_hours, int) or not 1 <= ttl_hours <= 168:
            return _bad("ttl_hours must be 1..168", 400)
        justification = payload.get("justification", "")
        with store["session_factory"]() as session:
            scope = session.execute(
                select(ApprovedScope).where(
                    ApprovedScope.id == scope_id,
                    ApprovedScope.organisation_id == admin.organisation_id,
                    ApprovedScope.is_active.is_(True),
                )
            ).scalar_one_or_none()
            if scope is None or profile not in scope.allowed_profiles:
                return _bad("not found", 404)
            approval = ScanApproval(
                scope_id=scope_id,
                profile=profile,
                approved_by_id=admin.id,
                justification=str(justification)[:500] if isinstance(justification, str) else "",
                expires_at=utcnow() + timedelta(hours=ttl_hours),
            )
            session.add(approval)
            session.commit()
            approval_id = approval.id
            expires_iso = _iso(approval.expires_at)
        audit(org_id=admin.organisation_id, actor_id=admin.id,
              action="scope.approval_granted", target=f"scope:{scope_id}",
              detail={"profile": profile, "ttl_hours": ttl_hours, "approval_id": approval_id})
        return jsonify({"status": "ok", "approval_id": approval_id,
                        "expires_at": expires_iso}), 201

    # ---- scan requests (#11) -------------------------------------------------------
    @bp.post("/api/scans/requests")
    def request_scan():
        deny = _require_role(store, "operator")
        if deny:
            return deny
        user = g.current_user
        payload = _json_body()
        if not payload:
            return _bad("invalid request body", 400)
        target = payload.get("target")
        profile = payload.get("profile")
        if not isinstance(target, str) or profile not in SCAN_PROFILES:
            return _bad("invalid scan request", 400)
        try:
            wanted = ipaddress.ip_network(target.strip(), strict=False)
        except ValueError:
            # Malformed/ambiguous target: fail closed, audit the attempt.
            audit(org_id=user.organisation_id, actor_id=user.id,
                  action="scan.request_denied", target="<unparsable>",
                  detail={"profile": profile, "reason": "unparsable target"})
            return _bad("target must be an explicit IP or CIDR", 400)

        with store["session_factory"]() as session:
            scopes = session.execute(
                select(ApprovedScope).where(
                    ApprovedScope.organisation_id == user.organisation_id,
                    ApprovedScope.is_active.is_(True),
                )
            ).scalars().all()
            matched = None
            for scope in scopes:
                if profile not in scope.allowed_profiles:
                    continue
                for network in scope.networks:
                    try:
                        if wanted.subnet_of(ipaddress.ip_network(network)):
                            matched = scope
                            break
                    except TypeError:  # v4 target against v6 scope network
                        continue
                if matched is not None:
                    break
            if matched is None:
                audit(org_id=user.organisation_id, actor_id=user.id,
                      action="scan.request_denied", target=str(wanted),
                      detail={"profile": profile, "reason": "outside approved scope"})
                return _bad("target outside approved scope", 403)

            approval_id = None
            if profile == "intrusive":
                approval = session.execute(
                    select(ScanApproval).where(
                        ScanApproval.scope_id == matched.id,
                        ScanApproval.profile == profile,
                        ScanApproval.revoked_at.is_(None),
                        ScanApproval.expires_at > utcnow(),
                    )
                ).scalar_one_or_none()
                if approval is None:
                    audit(org_id=user.organisation_id, actor_id=user.id,
                          action="scan.request_denied", target=str(wanted),
                          detail={"profile": profile, "reason": "intrusive without approval"})
                    return _bad("intrusive profile requires an active approval", 403)
                approval_id = approval.id

            scan_request = ScanRequest(
                organisation_id=user.organisation_id,
                scope_id=matched.id,
                profile=profile,
                target_network=str(wanted),
                status="accepted",
                requested_by_id=user.id,
                approval_id=approval_id,
            )
            session.add(scan_request)
            session.commit()
            request_id = scan_request.id

        audit(org_id=user.organisation_id, actor_id=user.id,
              action="scan.request_accepted", target=str(wanted),
              detail={"profile": profile, "scope_id": matched.id, "request_id": request_id})
        return jsonify({"status": "accepted", "request_id": request_id,
                        "scope_id": matched.id, "profile": profile}), 202

    # ---- audit (admin read-only, #12) -----------------------------------------------
    @bp.get("/api/audit")
    def list_audit():
        deny = _require_role(store, "admin")
        if deny:
            return deny
        admin = g.current_user
        try:
            limit = min(max(int(request.args.get("limit", 100)), 1), 500)
        except ValueError:
            return _bad("invalid limit", 400)
        with store["session_factory"]() as session:
            rows = session.execute(
                select(AuditEvent)
                .where(AuditEvent.organisation_id == admin.organisation_id)
                .order_by(AuditEvent.id.desc())
                .limit(limit)
            ).scalars().all()
            return jsonify([
                {"id": ev.id, "action": ev.action, "target": ev.target,
                 "actor_id": ev.actor_id, "detail": ev.detail,
                 "source_ip": ev.source_ip, "created_at": _iso(ev.created_at)}
                for ev in rows
            ])

    return bp


# --------------------------------------------------------------------------- #
# App-level wiring
# --------------------------------------------------------------------------- #
def register_security(app, engine=None):
    """Wire the security layer into *app* (guards, headers, errors, routes)."""
    if engine is None:
        from security_models import Base, make_engine, resolve_security_database_url

        url, is_prod = resolve_security_database_url()
        engine = None
        try:
            engine = make_engine(url)
            Base.metadata.create_all(engine)
        except Exception as exc:
            if is_prod:
                raise
            # Local dev: keep the dashboard bootable even when the security
            # database URL is bad or unreachable; guarded endpoints fail shut.
            print(f"[security] security database unavailable ({type(exc).__name__}: "
                  f"{exc}); falling back to local sqlite")
            engine = make_engine("sqlite:///./security_dev.db")
            Base.metadata.create_all(engine)

    store = {
        "engine": engine,
        "session_factory": make_session_factory(engine),
        "limiter": RateLimiter(),
        "cors_origins": set(),
        "app": app,
    }
    try:
        store["cors_origins"] = set(app.config.get("SECURITY_CORS_ORIGINS") or [])
    except Exception:  # pragma: no cover
        store["cors_origins"] = set()
    bp = create_security_blueprint(engine, store)
    app.register_blueprint(bp)
    app.extensions["security"] = store

    # ---- deny-by-default guard for every /api/* path -------------------------
    @app.before_request
    def _security_guard():
        path = request.path
        if not path.startswith("/api/"):
            return None
        # Per-IP rate limit for all API traffic (public and protected).
        if not store["limiter"].hit(f"ip:{_client_ip()}", limit=300, window_s=60):
            return _bad("rate limited", 429)
        # Origin check for state-changing requests (CSRF defence).
        origin = request.headers.get("Origin")
        if request.method in ("POST", "PUT", "DELETE", "PATCH") and origin:
            allowed = store.get("cors_origins") or set()
            if allowed and origin not in allowed:
                return _bad("origin not allowed", 403)
        if path in PUBLIC_API_PATHS:
            return None
        user, _ = current_identity(app)
        if user is None:
            return _bad("authentication required", 401)
        g.current_user = user
        return None

    # ---- security headers -------------------------------------------------------
    @app.after_request
    def _security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    # ---- safe JSON errors (no internals leak) -------------------------------------
    def _json_error(message, status):
        def handler(_error):
            return jsonify({"error": message}), status
        return handler

    for status, message in (
        (400, "bad request"), (401, "authentication required"),
        (403, "forbidden"), (404, "not found"), (405, "method not allowed"),
        (413, "payload too large"), (415, "unsupported media type"),
        (429, "rate limited"), (500, "internal server error"),
    ):
        app.register_error_handler(status, _json_error(message, status))

    return app
