"""Issue #9 — authenticated API access and secure session handling."""

from security_models import AuthSession, make_session_factory
from security_testbed import ADMIN, bootstrap_admin, client, login, login_as, security_app  # noqa: F401


def test_protected_endpoint_rejects_unauthenticated(client):  # noqa: F811
    bootstrap_admin(client)
    resp = client.get("/api/scopes")
    assert resp.status_code == 401
    body = resp.get_json()
    assert body["error"] == "authentication required"


def test_health_endpoint_stays_public(client):  # noqa: F811
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "healthy"


def test_bootstrap_is_one_time(client):  # noqa: F811
    bootstrap_admin(client)
    second = client.post("/api/auth/bootstrap", json={
        "org_name": "Other", "username": "other-admin", "password": "another-long-password",
    })
    assert second.status_code == 409


def test_login_rejects_invalid_credentials(client):  # noqa: F811
    bootstrap_admin(client)
    wrong = login(client, ADMIN, "definitely-wrong-password")
    assert wrong.status_code == 401
    assert "error" in wrong.get_json()


def test_login_rejects_unknown_user(client):  # noqa: F811
    bootstrap_admin(client)
    ghost = login(client, "no-such-user", "whatever-long-password")
    assert ghost.status_code == 401


def test_session_lifecycle_login_me_logout(client):  # noqa: F811
    bootstrap_admin(client)

    me_anon = client.get("/api/auth/me")
    assert me_anon.status_code == 401

    logged = login_as(client, ADMIN, "correct horse battery")
    assert logged.get_json()["role"] == "admin"

    me = client.get("/api/auth/me")
    assert me.status_code == 200
    body = me.get_json()
    assert body["role"] == "admin"
    # No password material may ever appear in the identity payload.
    assert "password" not in body and "password_hash" not in body

    out = client.post("/api/auth/logout")
    assert out.status_code == 200

    # The same cookie must now be dead (server-side revocation).
    me_after = client.get("/api/auth/me")
    assert me_after.status_code == 401


def test_expired_session_is_rejected(client):  # noqa: F811
    security_app  # ensure fixture initialised
    bootstrap_admin(client)
    login_as(client, ADMIN, "correct horse battery")

    # Force-expire every live session in the store.
    store = client.application.extensions["security"]
    with make_session_factory(store["engine"])() as session:
        for row in session.query(AuthSession).all():
            row.expires_at = row.expires_at.replace(year=1999)
        session.commit()

    assert client.get("/api/auth/me").status_code == 401


def test_failed_and_successful_logins_are_audited(client):  # noqa: F811
    bootstrap_admin(client)
    login(client, ADMIN, "wrong-password-again")
    login_as(client, ADMIN, "correct horse battery")

    actions = {ev["action"] for ev in client.get("/api/audit").get_json()}
    assert "auth.login_failed" in actions
    assert "auth.login" in actions
