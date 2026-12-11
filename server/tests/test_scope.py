"""Issue #11 — approved assets, network scope, and scan authorisation."""

from security_models import ScanApproval, make_session_factory
from security_testbed import (  # noqa: F401
    ADMIN,
    bootstrap_admin,
    client,
    create_scope,
    login_as,
    security_app,
)


def _admin_with_scope(client, networks=("192.168.1.0/24",),
                      profiles=("passive", "active", "intrusive")):
    bootstrap_admin(client)
    login_as(client, ADMIN, "correct horse battery")
    created = create_scope(client, list(networks), list(profiles))
    assert created.status_code == 201, created.get_data(as_text=True)
    return created.get_json()["id"]


def test_target_inside_approved_scope_is_accepted(client):  # noqa: F811
    _admin_with_scope(client)
    resp = client.post("/api/scans/requests", json={
        "target": "192.168.1.55", "profile": "passive",
    })
    assert resp.status_code == 202
    body = resp.get_json()
    assert body["status"] == "accepted"


def test_cidr_target_within_scope_is_accepted(client):  # noqa: F811
    _admin_with_scope(client, networks=("10.0.0.0/8",))
    resp = client.post("/api/scans/requests", json={
        "target": "10.42.0.0/16", "profile": "active",
    })
    assert resp.status_code == 202


def test_target_outside_scope_is_rejected(client):  # noqa: F811
    _admin_with_scope(client)
    resp = client.post("/api/scans/requests", json={
        "target": "8.8.8.8", "profile": "passive",
    })
    assert resp.status_code == 403


def test_malformed_and_ambiguous_targets_fail_closed(client):  # noqa: F811
    _admin_with_scope(client)
    for bad_target in ("example.com", "192.168.1.999", "10.0.0.0/99",
                       "not-an-ip", "192.168.1.5/24 or 10.0.0.1", ""):
        resp = client.post("/api/scans/requests", json={
            "target": bad_target, "profile": "passive",
        })
        assert resp.status_code in (400, 403), (bad_target, resp.status_code)


def test_profile_must_be_permitted_by_the_scope(client):  # noqa: F811
    _admin_with_scope(client, profiles=("passive",))
    resp = client.post("/api/scans/requests", json={
        "target": "192.168.1.10", "profile": "intrusive",
    })
    assert resp.status_code == 403


def test_intrusive_requires_explicit_approval(client):  # noqa: F811
    scope_id = _admin_with_scope(client)

    denied = client.post("/api/scans/requests", json={
        "target": "192.168.1.20", "profile": "intrusive",
    })
    assert denied.status_code == 403

    granted = client.post(f"/api/scopes/{scope_id}/approvals", json={
        "profile": "intrusive", "ttl_hours": 2, "justification": "pentest window",
    })
    assert granted.status_code == 201

    accepted = client.post("/api/scans/requests", json={
        "target": "192.168.1.20", "profile": "intrusive",
    })
    assert accepted.status_code == 202


def test_expired_approval_no_longer_authorises(client):  # noqa: F811
    app_ref = client.application
    scope_id = _admin_with_scope(client)
    granted = client.post(f"/api/scopes/{scope_id}/approvals", json={
        "profile": "intrusive", "ttl_hours": 1,
    })
    approval_id = granted.get_json()["approval_id"]

    # Force-expire the approval directly in the store.
    store = app_ref.extensions["security"]
    with make_session_factory(store["engine"])() as session:
        row = session.get(ScanApproval, approval_id)
        row.expires_at = row.expires_at.replace(year=1999)
        session.commit()

    denied = client.post("/api/scans/requests", json={
        "target": "192.168.1.30", "profile": "intrusive",
    })
    assert denied.status_code == 403


def test_scope_changes_are_auditable(client):  # noqa: F811
    scope_id = _admin_with_scope(client)
    client.put(f"/api/scopes/{scope_id}", json={"networks": ["192.168.2.0/24"]})
    client.delete(f"/api/scopes/{scope_id}")

    audit = client.get("/api/audit?limit=200").get_json()
    actions = [ev["action"] for ev in audit]
    assert "scope.created" in actions
    assert "scope.updated" in actions
    assert "scope.deleted" in actions

    updated = next(ev for ev in audit if ev["action"] == "scope.updated")
    assert updated["detail"]["before"]["networks"] == ["192.168.1.0/24"]
    assert updated["detail"]["after"]["networks"] == ["192.168.2.0/24"]
    assert updated["actor_id"] is not None


def test_invalid_scope_payload_is_rejected_and_audited(client):  # noqa: F811
    _admin_with_scope(client)
    bad_networks = client.post("/api/scopes", json={
        "name": "bad-net", "networks": ["definitely not a cidr"],
        "allowed_profiles": ["passive"],
    })
    assert bad_networks.status_code == 400
    bad_profiles = client.post("/api/scopes", json={
        "name": "bad-profile", "networks": ["10.0.0.0/8"],
        "allowed_profiles": ["teleport"],
    })
    assert bad_profiles.status_code == 400

    actions = [ev["action"] for ev in client.get("/api/audit").get_json()]
    assert "scope.rejected" in actions
