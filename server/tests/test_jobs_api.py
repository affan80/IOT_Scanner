"""Issue #20 — job status/history APIs and lifecycle audit trail.

Exercises the REST surface end-to-end through the Flask test client with the
stub nmap binary: creation (idempotent), listing, detail with the validated
result document, the append-only transition history, cancellation, bounded
retry, org isolation, and the parent issue #4 acceptance run: an authorised
discovery job completing against a controlled lab target.
"""

import sys
import time
from pathlib import Path

import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from job_models import ScanJob  # noqa: E402
from job_queue import register_job_worker  # noqa: E402
from job_service import transition_job  # noqa: E402
from jobs_api import register_jobs  # noqa: E402
from security_api import register_security  # noqa: E402
from security_models import (  # noqa: E402
    ApprovedScope,
    Base,
    make_session_factory,
)
from tools.nmap_adapter import NmapAdapter  # noqa: E402
from tools.registry import ToolRegistry  # noqa: E402
from tools_stubs import GOOD_XML, make_stub_tool, write_fixture  # noqa: E402

from security_testbed import (  # noqa: E402,F401  (fixtures + helpers)
    ADMIN,
    bootstrap_admin,
    login_as,
)

LAB_TARGET = "192.0.2.10"  # TEST-NET-1: the controlled lab target


@pytest.fixture()
def jobs_app(tmp_path, monkeypatch):
    """App with the security guard, a stub-registry worker and the jobs API."""
    stub = make_stub_tool(tmp_path)
    monkeypatch.setenv("FAKE_NMAP_XML", str(write_fixture(tmp_path, "good-api.xml", GOOD_XML)))
    monkeypatch.setenv("FAKE_EXIT_CODE", "0")
    monkeypatch.delenv("FAKE_DELAY", raising=False)
    monkeypatch.delenv("JOBS_WORKER_AUTOSTART", raising=False)

    # FILE-backed SQLite: the worker thread runs concurrently with the test
    # client, so each connection needs its own handle (in-memory StaticPool
    # shares one connection across threads and is only safe single-threaded).
    engine = create_engine(
        f"sqlite:///{tmp_path}/jobs-api.db",
        connect_args={"timeout": 15},
    )
    Base.metadata.create_all(engine)
    registry = ToolRegistry()
    registry.register(NmapAdapter(binary_path=str(stub)))

    app = Flask(__name__)
    app.config["TESTING"] = False
    app.config["SECURITY_CORS_ORIGINS"] = ["http://localhost:3000"]
    register_security(app, engine)
    register_job_worker(app, registry=registry)
    register_jobs(app, registry=registry)

    @app.get("/api/health")
    def health():
        return {"status": "healthy"}

    worker = app.extensions["job_worker"]
    worker.start()  # E2E: the dashboard polls status while the worker executes
    yield app, make_session_factory(engine)
    worker.stop(timeout=5)
    engine.dispose()


@pytest.fixture()
def client(jobs_app):
    app, _ = jobs_app
    return app.test_client()


@pytest.fixture()
def lab_scope(client):
    bootstrap_admin(client)
    login_as(client, ADMIN, "correct horse battery")
    resp = client.post("/api/scopes", json={
        "name": "lab-targets",
        "networks": ["192.0.2.0/24"],
        "allowed_profiles": ["passive", "active"],
    })
    assert resp.status_code == 201, resp.get_data(as_text=True)
    return resp.get_json()["id"]


def _create_job(client, scope_id, *, key=None, profile_id="discovery.ping",
                targets=None, tool_id="nmap", **extra):
    payload = {
        "scope_id": scope_id,
        "tool_id": tool_id,
        "profile_id": profile_id,
        "targets": targets or [LAB_TARGET],
        **extra,
    }
    if key is not None:
        payload["idempotency_key"] = key
    return client.post("/api/jobs", json=payload)


def _get_job(client, job_id):
    return client.get(f"/api/jobs/{job_id}")


def _wait_status(client, job_id, statuses, timeout_s=10.0):
    deadline = time.monotonic() + timeout_s
    body = None
    while time.monotonic() < deadline:
        resp = _get_job(client, job_id)
        assert resp.status_code == 200
        body = resp.get_json()
        if body["status"] in statuses:
            return body
        time.sleep(0.05)
    return body


# --------------------------------------------------------------------------- #
# Auth + roles
# --------------------------------------------------------------------------- #
def test_jobs_endpoints_require_authentication(client):
    assert client.get("/api/jobs").status_code == 401
    assert client.post("/api/jobs", json={}).status_code == 401


def test_viewer_can_read_but_not_mutate(client, lab_scope):
    # lab_scope already bootstrapped the admin and logged them in.
    made = client.post("/api/admin/users", json={
        "username": "read-only-1", "role": "viewer", "password": "another-long-password",
    })
    assert made.status_code == 201, made.get_data(as_text=True)
    client.post("/api/auth/logout")
    assert client.post("/api/auth/login", json={
        "username": "read-only-1", "password": "another-long-password",
    }).status_code == 200
    assert client.get("/api/jobs").status_code == 200
    assert client.post("/api/jobs", json={"scope_id": 1}).status_code == 403
    assert client.post("/api/jobs/1/cancel").status_code == 403
    assert client.post("/api/jobs/1/retry").status_code == 403


# --------------------------------------------------------------------------- #
# End-to-end: authorised discovery against the controlled lab target (#4)
# --------------------------------------------------------------------------- #
def test_end_to_end_authorised_discovery_on_lab_target(client, jobs_app, lab_scope):
    """Parent #4 acceptance: create → authorised → queued → worker completes."""
    _, factory = jobs_app
    created = _create_job(client, lab_scope)
    assert created.status_code == 201, created.get_data(as_text=True)
    body = created.get_json()
    job_id = body["id"]
    assert body["status"] == "queued"

    final = _wait_status(client, job_id, {"completed"})
    assert final is not None and final["status"] == "completed"

    # Failed jobs never appear successful — and this one is a real success.
    assert final["failure_code"] is None and final["failure_reason"] is None
    assert final["completed_at"] is not None

    # The validated iot.tool-result/1 document rides on the detail view.
    result = final["result"]
    assert result["schema"] == "iot.tool-result/1"
    assert result["adapter"]["id"] == "nmap"
    assert result["status"] == "completed"

    # Safe evidence references only (digest + size — never raw output).
    assert final["evidence_refs"] and len(final["evidence_refs"][0]["sha256"]) == 64
    assert "raw" not in final["evidence_refs"][0]

    # Every transition is auditable via the history endpoint.
    history = client.get(f"/api/jobs/{job_id}/history")
    assert history.status_code == 200
    chain = [(t["from_status"], t["to_status"]) for t in history.get_json()["transitions"]]
    assert chain == [
        ("created", "authorised"), ("authorised", "queued"), ("queued", "running"),
        ("running", "collected"), ("collected", "processed"), ("processed", "completed"),
    ]
    for t in history.get_json()["transitions"]:
        assert t["created_at"] and t["reason"] is not None


# --------------------------------------------------------------------------- #
# Idempotent creation
# --------------------------------------------------------------------------- #
def test_repeated_idempotency_key_returns_same_job(client, lab_scope):
    first = _create_job(client, lab_scope, key="submit-42")
    assert first.status_code == 201
    second = _create_job(client, lab_scope, key="submit-42")
    assert second.status_code == 200  # replay, not a new job
    assert first.get_json()["id"] == second.get_json()["id"]
    assert second.get_json()["idempotency_key"] == "submit-42"


# --------------------------------------------------------------------------- #
# Validation + rejection
# --------------------------------------------------------------------------- #
def test_out_of_scope_target_rejected_at_creation(client, lab_scope):
    resp = _create_job(client, lab_scope, targets=["203.0.113.9"])
    assert resp.status_code == 400
    body = resp.get_json()
    assert body["error"] == "job validation failed"
    assert any("outside the approved scope" in v for v in body["violations"])


def test_unknown_tool_or_scope_rejected(client, lab_scope):
    assert _create_job(client, lab_scope, tool_id="ghost").status_code == 400
    assert _create_job(client, 99999).status_code == 404
    bad = client.post("/api/jobs", json={"scope_id": lab_scope, "tool_id": "nmap"})
    assert bad.status_code == 400


# --------------------------------------------------------------------------- #
# Listing + org isolation
# --------------------------------------------------------------------------- #
def test_list_is_org_scoped_and_paginated(client, jobs_app, lab_scope):
    _, factory = jobs_app
    ids = []
    for i in range(3):
        resp = _create_job(client, lab_scope, key=f"list-{i}")
        ids.append(resp.get_json()["id"])
    listing = client.get("/api/jobs?limit=2")
    body = listing.get_json()
    assert listing.status_code == 200
    assert len(body["jobs"]) == 2
    assert body["limit"] == 2
    listed_ids = {j["id"] for j in body["jobs"]}
    assert listed_ids <= set(ids)
    # status filter
    filtered = client.get("/api/jobs?status=queued")
    assert all(j["status"] == "queued" for j in filtered.get_json()["jobs"])


def test_foreign_organisation_cannot_read_jobs(client, jobs_app, lab_scope):
    app, factory = jobs_app
    resp = _create_job(client, lab_scope, key="iso-1")
    job_id = resp.get_json()["id"]

    # A second organisation with its own admin.
    from security_models import Organisation, User

    with factory() as session:
        org = Organisation(name="Isolated Corp")
        session.add(org)
        session.flush()
        user = User(organisation_id=org.id, username="foreign-admin", role="admin")
        user.set_password("another-long-password")
        session.add(user)
        session.commit()

    client.post("/api/auth/logout")
    login = client.post("/api/auth/login", json={
        "username": "foreign-admin", "password": "another-long-password",
    })
    assert login.status_code == 200
    assert _get_job(client, job_id).status_code == 404        # deny by default
    history = client.get(f"/api/jobs/{job_id}/history")
    assert history.status_code == 200
    assert history.get_json()["transitions"] == []            # foreign = empty
    listing = client.get("/api/jobs")
    assert all(j["id"] != job_id for j in listing.get_json()["jobs"])


# --------------------------------------------------------------------------- #
# Failure reporting — never a false success
# --------------------------------------------------------------------------- #
def test_failed_job_exposes_safe_failure_reason(client, jobs_app, lab_scope, monkeypatch):
    monkeypatch.setenv("FAKE_EXIT_CODE", "1")
    resp = _create_job(client, lab_scope, key="failing-1")
    job_id = resp.get_json()["id"]
    body = _wait_status(client, job_id, {"failed"})
    assert body["status"] == "failed"
    assert body["failure_code"] == "tool-crashed"
    assert body["failure_reason"]          # explicit, bounded reason
    assert body["completed_at"] is None    # never successful
    assert body["result"] is None or body["result"].get("status") != "completed"


# --------------------------------------------------------------------------- #
# Cancellation + bounded retry endpoints
# --------------------------------------------------------------------------- #
def test_cancel_endpoint_cancels_queued_job(client, lab_scope):
    resp = _create_job(client, lab_scope, key="cancel-me")
    job_id = resp.get_json()["id"]
    out = client.post(f"/api/jobs/{job_id}/cancel", json={"reason": "operator abort"})
    assert out.status_code == 200
    assert out.get_json()["outcome"] == "cancelled"
    body = _get_job(client, job_id).get_json()
    assert body["status"] == "cancelled"
    assert body["terminal_at"] is not None


def test_cancel_endpoint_rejects_terminal_jobs(client, jobs_app, lab_scope):
    _, factory = jobs_app
    resp = _create_job(client, lab_scope, key="done-1")
    job_id = resp.get_json()["id"]
    _wait_status(client, job_id, {"completed"})
    out = client.post(f"/api/jobs/{job_id}/cancel", json={})
    assert out.status_code == 409


def test_retry_endpoint_happy_and_bounded(client, jobs_app, lab_scope):
    _, factory = jobs_app
    # A completed job is not failed: the endpoint must refuse.
    resp = _create_job(client, lab_scope, key="retry-src")
    completed_id = resp.get_json()["id"]
    _wait_status(client, completed_id, {"completed"})
    out = client.post(f"/api/jobs/{completed_id}/retry")
    assert out.status_code == 409

    # Build failed jobs directly through the service layer (deterministic).
    failed_ok = _build_failed_job(client, factory, lab_scope, "spawn-failure", "transient spawn problem")
    out = client.post(f"/api/jobs/{failed_ok}/retry")
    assert out.status_code == 201, out.get_data(as_text=True)
    body = out.get_json()
    assert body["retry_of_id"] == failed_ok
    assert body["status"] == "queued"

    failed_bad = _build_failed_job(client, factory, lab_scope, "tool-crashed", "deterministic crash")
    out2 = client.post(f"/api/jobs/{failed_bad}/retry")
    assert out2.status_code == 409
    assert "not retryable" in out2.get_json()["error"]


def _build_failed_job(client, factory, scope_id, code, reason):
    """Walk a job to failed via the service layer, then verify via the API."""
    from job_service import create_job

    from security_testbed import ADMIN

    me = client.get("/api/auth/me").get_json()
    user_id = me["id"]
    org_id = me["org_id"]
    with factory() as session:
        job = create_job(
            session,
            organisation_id=org_id, created_by_id=user_id, scope_id=scope_id,
            tool_id="nmap", profile_id="discovery.ping", targets=[LAB_TARGET],
        )
        job_id = job.id
        for state in ("authorised", "queued", "running"):
            transition_job(session, job_id, organisation_id=org_id, new_status=state)
        transition_job(session, job_id, organisation_id=org_id, new_status="failed",
                       failure_code=code, failure_reason=reason)
    return job_id
