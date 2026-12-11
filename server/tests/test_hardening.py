"""Issue #12 — hardening: rate limits, headers, safe errors, audit, redaction."""

import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from security_api import redact, register_security
from security_models import Base
from security_testbed import (  # noqa: F401
    ADMIN,
    bootstrap_admin,
    client,
    login,
    login_as,
    security_app,
)


def _sqlite_engine():
    engine = create_engine("sqlite://", poolclass=StaticPool,
                           connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return engine


def test_login_rate_limited_after_repeated_failures(client):  # noqa: F811
    bootstrap_admin(client)
    statuses = []
    for _ in range(7):
        statuses.append(login(client, ADMIN, "wrong-password-attempt").status_code)
    assert 429 in statuses, statuses
    assert statuses[-1] == 429


def test_security_headers_on_api_responses(client):  # noqa: F811
    resp = client.get("/api/health")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert resp.headers["Cache-Control"] == "no-store"


def test_errors_return_safe_json_without_internals(client):  # noqa: F811
    bootstrap_admin(client)
    login_as(client, ADMIN, "correct horse battery")
    missing = client.get("/api/definitely-not-a-route")
    assert missing.status_code == 404
    body = missing.get_json()
    assert body == {"error": "not found"}
    assert "Traceback" not in missing.get_data(as_text=True)


def test_uncaught_errors_return_generic_500_json():
    app = Flask(__name__)
    register_security(app, _sqlite_engine())

    @app.get("/api/boom")
    def boom():
        raise RuntimeError("secret internal detail")

    c = app.test_client()
    c.post("/api/auth/bootstrap", json={
        "org_name": "BoomOrg", "username": "boom-admin", "password": "long-boom-password",
    })
    c.post("/api/auth/login", json={
        "username": "boom-admin", "password": "long-boom-password",
    })
    resp = c.get("/api/boom")
    assert resp.status_code == 500
    assert resp.get_json() == {"error": "internal server error"}
    assert "secret internal detail" not in resp.get_data(as_text=True)


def test_cross_origin_post_is_rejected(client):  # noqa: F811
    bootstrap_admin(client)
    evil = client.post("/api/auth/login", json={
        "username": ADMIN, "password": "correct horse battery",
    }, headers={"Origin": "http://evil.example"})
    assert evil.status_code == 403


def test_redaction_strips_sensitive_keys():
    payload = {
        "username": "ops",
        "password": "hunter2",
        "nested": {"api_token": "abc123", "note": "safe"},
        "list": [{"SECRET_KEY": "burned"}],
    }
    cleaned = redact(payload)
    assert cleaned["password"] == "[REDACTED]"
    assert cleaned["nested"]["api_token"] == "[REDACTED]"
    assert cleaned["nested"]["note"] == "safe"
    assert cleaned["list"][0]["SECRET_KEY"] == "[REDACTED]"
    # original untouched
    assert payload["password"] == "hunter2"


def test_audit_redacts_sensitive_payload_values(client):  # noqa: F811
    bootstrap_admin(client)
    # A failed login whose username field embeds secret-looking text; the audit
    # store must never reflect raw secret material in JSON detail fields.
    login(client, ADMIN, "correct horse battery")
    client.post("/api/admin/users", json={
        "username": "audited-user", "role": "viewer",
        "password": "long-password-audited",
    })
    events = client.get("/api/audit").get_json()
    for event in events:
        blob = str(event["detail"]).lower()
        assert "long-password" not in blob
        assert "correct horse" not in blob


def test_audit_is_append_only_and_attributable(client):  # noqa: F811
    bootstrap_admin(client)
    login_as(client, ADMIN, "correct horse battery")
    client.post("/api/admin/users", json={
        "username": "tracked-user", "role": "operator",
        "password": "long-password-tracked",
    })
    events = client.get("/api/audit").get_json()
    created = [ev for ev in events if ev["action"] == "user.created"]
    assert created, "user creation must be audited"
    ev = created[0]
    assert ev["actor_id"] is not None
    assert ev["target"] == "tracked-user"
    assert ev["detail"]["role"] == "operator"
    assert ev["source_ip"]
    assert ev["created_at"]
    # No API exists to mutate audit rows: only GET /api/audit is exposed.
    assert client.delete("/api/audit").status_code in (404, 405)


def test_production_mode_sets_secure_cookie_flag():
    app = Flask(__name__)
    app.config["SECURITY_COOKIE_SECURE"] = True
    register_security(app, _sqlite_engine())
    c = app.test_client()
    c.post("/api/auth/bootstrap", json={
        "org_name": "SecureOrg", "username": "prod-admin",
        "password": "long-production-password",
    })
    resp = c.post("/api/auth/login", json={
        "username": "prod-admin", "password": "long-production-password",
    })
    set_cookie = resp.headers.get("Set-Cookie", "")
    assert "Secure" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie
