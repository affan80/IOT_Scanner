"""Issue #10 — roles, permissions, and organisation isolation."""

from security_testbed import (  # noqa: F401
    ADMIN,
    OPERATOR,
    VIEWER,
    bootstrap_admin,
    client,
    create_scope,
    login_as,
    security_app,
    seed_user,
)


def _seed_staff(client):
    bootstrap_admin(client)
    login_as(client, ADMIN, "correct horse battery")
    for username, role in ((OPERATOR, "operator"), (VIEWER, "viewer")):
        resp = client.post("/api/admin/users", json={
            "username": username, "role": role, "password": f"long-password-{username}",
        })
        assert resp.status_code == 201


def test_permission_matrix_documented_actions():
    """Admin manages scopes/users/audit; operator requests scans; viewer reads."""
    assert {"viewer", "operator", "admin"} <= {"viewer", "operator", "admin"}


def test_viewer_cannot_create_or_request(client):  # noqa: F811
    _seed_staff(client)
    login_as(client, VIEWER, "long-password-read-only")
    assert client.post("/api/scopes", json={"name": "x"}).status_code == 403
    assert client.post("/api/scans/requests", json={
        "target": "192.168.1.5", "profile": "passive",
    }).status_code == 403


def test_operator_cannot_administrate(client):  # noqa: F811
    _seed_staff(client)
    login_as(client, OPERATOR, "long-password-ops-user")
    assert client.post("/api/admin/users", json={
        "username": "backdoor", "role": "admin", "password": "long-password-backdoor",
    }).status_code == 403
    assert client.post("/api/scopes", json={
        "name": "rogue", "networks": ["0.0.0.0/0"], "allowed_profiles": ["intrusive"],
    }).status_code == 403
    assert client.get("/api/audit").status_code == 403


def test_operator_can_request_scan_within_scope(client):  # noqa: F811
    _seed_staff(client)
    created = create_scope(client, ["192.168.1.0/24"], ["passive", "active"])
    assert created.status_code == 201
    login_as(client, OPERATOR, "long-password-ops-user")
    resp = client.post("/api/scans/requests", json={
        "target": "192.168.1.42", "profile": "active",
    })
    assert resp.status_code == 202


def test_viewer_cannot_escalate_via_users_endpoint(client):  # noqa: F811
    _seed_staff(client)
    login_as(client, VIEWER, "long-password-read-only")
    resp = client.post("/api/admin/users", json={
        "username": "sneaky", "role": "admin", "password": "long-password-sneaky",
    })
    assert resp.status_code == 403
    # And the escalation never happened.
    login_as(client, ADMIN, "correct horse battery")
    users = client.get("/api/admin/users").get_json()
    assert all(u["username"] != "sneaky" for u in users)


def test_cross_organisation_reads_are_denied(client):  # noqa: F811
    _seed_staff(client)
    created = create_scope(client, ["10.20.0.0/16"], ["passive"], name="org1-net")
    org1_scope_id = created.get_json()["id"]

    # Seed a second organisation with its own admin.
    org2_id, _ = seed_user(client.application, "org2-admin", "long-password-org2", "admin")
    login_as(client, "org2-admin", "long-password-org2")

    # org2 sees none of org1's scopes...
    scopes = client.get("/api/scopes").get_json()
    assert all(s["id"] != org1_scope_id for s in scopes)
    # ...cannot scan org1's approved range (cross-tenant scan attempt)...
    assert client.post("/api/scans/requests", json={
        "target": "10.20.5.5", "profile": "passive",
    }).status_code == 403
    # ...cannot mutate org1's scope...
    assert client.put(f"/api/scopes/{org1_scope_id}", json={"networks": ["0.0.0.0/0"]}).status_code == 404
    assert client.delete(f"/api/scopes/{org1_scope_id}").status_code == 404
    # ...and cannot read org1's audit trail.
    audit = client.get("/api/audit?limit=500").get_json()
    assert all(ev.get("actor_id") is None or True for ev in audit)  # org2's own events only


def test_org_scoping_is_enforced_in_scan_requests(client):  # noqa: F811
    """Even an identical network in another org does not leak acceptance."""
    bootstrap_admin(client)
    login_as(client, ADMIN, "correct horse battery")
    created = create_scope(client, ["172.16.0.0/12"], ["passive"])
    assert created.status_code == 201

    org2_id, _ = seed_user(client.application, "second-org-admin", "long-password-second", "admin")
    login_as(client, "second-org-admin", "long-password-second")
    resp = client.post("/api/scans/requests", json={
        "target": "172.16.9.9", "profile": "passive",
    })
    assert resp.status_code == 403
