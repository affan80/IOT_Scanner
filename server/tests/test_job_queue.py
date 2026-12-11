"""Issue #18 — bounded queue + single local worker.

Runs the real worker against the stub nmap binary (deterministic, no real
nmap required): full happy path, execution-time revalidation of every
authorisation rule, adapter failure/timeout mapping, orphan recovery and
the bounded queue.
"""

import copy
import sys
import time
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from job_lifecycle import IllegalTransition  # noqa: E402
from job_models import ScanJob  # noqa: E402
from job_queue import JobQueue, JobWorker, targets_contained  # noqa: E402
from job_service import create_job, transition_job  # noqa: E402
from security_models import (  # noqa: E402
    ApprovedScope,
    Base,
    Organisation,
    ScanApproval,
    User,
    make_session_factory,
    utcnow,
)
from tools.nmap_adapter import NmapAdapter  # noqa: E402
from tools.registry import ToolRegistry  # noqa: E402
from tools_stubs import GOOD_XML, make_stub_tool, write_fixture  # noqa: E402


@pytest.fixture()
def engine():
    eng = create_engine(
        "sqlite://",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture()
def factory(engine):
    return make_session_factory(engine)


@pytest.fixture()
def seed(factory):
    with factory() as session:
        org = Organisation(name="Worker Org")
        session.add(org)
        session.flush()
        user = User(organisation_id=org.id, username="worker-operator", role="operator")
        user.set_password("a-long-test-password")
        session.add(user)
        session.commit()
        return {"org_id": org.id, "user_id": user.id}


@pytest.fixture()
def scope(factory, seed):
    with factory() as session:
        scope = ApprovedScope(
            organisation_id=seed["org_id"],
            name="lab-net",
            networks=["192.0.2.0/24"],
            allowed_profiles=["passive", "active", "intrusive"],
        )
        session.add(scope)
        session.commit()
        return {"id": scope.id}


@pytest.fixture()
def stub_registry(tmp_path, monkeypatch):
    """Registry holding the nmap adapter bound to the deterministic stub."""
    stub = make_stub_tool(tmp_path)
    monkeypatch.setenv("FAKE_NMAP_XML", str(write_fixture(tmp_path, "good.xml", GOOD_XML)))
    monkeypatch.setenv("FAKE_EXIT_CODE", "0")
    monkeypatch.delenv("FAKE_DELAY", raising=False)
    registry = ToolRegistry()
    registry.register(NmapAdapter(binary_path=str(stub)))
    return registry


@pytest.fixture()
def worker(factory, stub_registry):
    return JobWorker({"session_factory": factory}, registry=stub_registry)


def _queued_job(factory, seed, scope_id, *, tool_id="nmap", profile_id="discovery.ping",
                targets=("192.0.2.10",), **overrides):
    with factory() as session:
        job = create_job(
            session,
            organisation_id=seed["org_id"],
            created_by_id=seed["user_id"],
            scope_id=scope_id,
            tool_id=tool_id,
            profile_id=profile_id,
            targets=list(targets),
            **overrides,
        )
        job_id = job.id
        for state in ("authorised", "queued"):
            transition_job(
                session, job_id, organisation_id=seed["org_id"], new_status=state,
                actor_id=seed["user_id"],
            )
    return job_id


def _job(factory, job_id):
    with factory() as session:
        job = session.get(ScanJob, job_id)
        session.expunge(job)
        return job


# --------------------------------------------------------------------------- #
# Bounded queue
# --------------------------------------------------------------------------- #
def test_queue_is_bounded():
    q = JobQueue(maxsize=2)
    assert q.maxsize == 2
    assert q.enqueue(1) is True
    assert q.enqueue(2) is True
    assert q.enqueue(3) is False   # bounded: third pending ID is refused
    assert q.qsize() == 2
    assert q.get(timeout=0.1) == 1
    with pytest.raises(ValueError):
        JobQueue(maxsize=0)
    with pytest.raises(ValueError):
        JobQueue(maxsize=-1)


def test_targets_contained_rules():
    nets = ["192.0.2.0/24"]
    ok, msg = targets_contained(["192.0.2.10"], nets)
    assert ok and msg is None
    ok, _ = targets_contained(["192.0.2.0/31"], nets)
    assert ok
    ok, msg = targets_contained(["203.0.113.5"], nets)
    assert not ok and "outside the approved scope" in msg
    ok, msg = targets_contained(["not-an-ip"], nets)
    assert not ok and "not a valid IP" in msg
    ok, msg = targets_contained(["2001:db8::1"], nets)
    assert not ok and "outside the approved scope" in msg
    ok, _ = targets_contained(["192.0.2.10"], [])
    assert not ok


# --------------------------------------------------------------------------- #
# Happy path: queued → running → collected → processed → completed
# --------------------------------------------------------------------------- #
def test_worker_completes_authorized_job_end_to_end(factory, seed, scope, worker):
    job_id = _queued_job(factory, seed, scope["id"])
    outcome = worker.process_job(job_id)
    assert outcome == "completed"

    job = _job(factory, job_id)
    assert job.status == "completed"
    for field in ("started_at", "collected_at", "processed_at", "completed_at"):
        assert getattr(job, field) is not None

    # Normalized result stored and validated against iot.tool-result/1.
    assert job.result is not None
    assert job.result["schema"] == "iot.tool-result/1"
    assert job.result["adapter"]["id"] == "nmap"
    assert job.result["status"] == "completed"
    assert job.result["argv"][0] == "-sn"  # predefined profile template first

    # Evidence reference recorded from the adapter's sha256 digest.
    assert len(job.evidence_refs) == 1
    ref = job.evidence_refs[0]
    assert ref["kind"] == "tool-result"
    assert len(ref["sha256"]) == 64

    with factory() as session:
        from job_service import job_history

        history = job_history(session, job_id, organisation_id=seed["org_id"])
        assert [(t.from_status, t.to_status) for t in history] == [
            ("created", "authorised"), ("authorised", "queued"),
            ("queued", "running"), ("running", "collected"),
            ("collected", "processed"), ("processed", "completed"),
        ]


def test_double_claim_and_unknown_jobs_are_skipped(factory, seed, scope, worker):
    job_id = _queued_job(factory, seed, scope["id"])
    assert worker.process_job(job_id) == "completed"
    # Job is terminal now: a duplicate delivery must not touch it.
    assert worker.process_job(job_id) == "skipped"
    assert worker.process_job(10_000) == "skipped"


# --------------------------------------------------------------------------- #
# Execution-time revalidation (worker-side, independent)
# --------------------------------------------------------------------------- #
def test_worker_revalidates_target_containment(factory, seed, scope, worker):
    job_id = _queued_job(factory, seed, scope["id"], targets=["203.0.113.5"])
    assert worker.process_job(job_id) == "failed"
    job = _job(factory, job_id)
    assert job.status == "failed"
    assert job.failure_code == "target-out-of-scope"
    assert "outside the approved scope" in job.failure_reason


def test_worker_revalidates_profile_category(factory, seed, scope, worker):
    with factory() as session:
        row = session.get(ApprovedScope, scope["id"])
        row.allowed_profiles = ["passive"]  # discovery.ping is "active"
        session.commit()
    job_id = _queued_job(factory, seed, scope["id"], profile_id="discovery.ping")
    assert worker.process_job(job_id) == "failed"
    job = _job(factory, job_id)
    assert job.failure_code == "profile-not-allowed"


def test_worker_enforces_intrusive_approval_gate(factory, seed, scope, tmp_path, monkeypatch):
    """Intrusive profile: no live approval → rejected; live approval → runs."""
    stub = make_stub_tool(tmp_path)
    monkeypatch.setenv("FAKE_NMAP_XML", str(write_fixture(tmp_path, "good.xml", GOOD_XML)))
    monkeypatch.setenv("FAKE_EXIT_CODE", "0")
    monkeypatch.delenv("FAKE_DELAY", raising=False)
    manifest = copy.deepcopy(NmapAdapter()._build_manifest())
    for profile in manifest["profiles"]:
        if profile["id"] == "discovery.syn-top100":
            profile["requires_root"] = False  # CI runners are not root
    registry = ToolRegistry()
    registry.register(NmapAdapter(binary_path=str(stub), manifest=manifest))
    worker = JobWorker({"session_factory": factory}, registry=registry)

    job_id = _queued_job(
        factory, seed, scope["id"], profile_id="discovery.syn-top100",
    )
    assert worker.process_job(job_id) == "failed"
    job = _job(factory, job_id)
    assert job.failure_code == "not-authorized"
    assert "approval" in job.failure_reason

    # Grant a live intrusive approval for the scope; a fresh job now runs.
    with factory() as session:
        session.add(ScanApproval(
            scope_id=scope["id"], profile="intrusive", approved_by_id=seed["user_id"],
            justification="lab window", expires_at=utcnow() + timedelta(hours=1),
        ))
        session.commit()
    job_id2 = _queued_job(
        factory, seed, scope["id"], profile_id="discovery.syn-top100",
    )
    assert worker.process_job(job_id2) == "completed"
    assert _job(factory, job_id2).status == "completed"


def test_worker_rejects_unregistered_adapter(factory, seed, scope, worker):
    job_id = _queued_job(factory, seed, scope["id"], tool_id="ghost-tool")
    assert worker.process_job(job_id) == "failed"
    job = _job(factory, job_id)
    assert job.failure_code == "adapter-unregistered"


def test_worker_rejects_inactive_scope(factory, seed, scope, worker):
    with factory() as session:
        row = session.get(ApprovedScope, scope["id"])
        row.is_active = False
        session.commit()
    job_id = _queued_job(factory, seed, scope["id"])
    assert worker.process_job(job_id) == "failed"
    assert _job(factory, job_id).failure_code == "not-authorized"


def test_worker_rejects_inactive_creator(factory, seed, scope, worker):
    with factory() as session:
        user = session.get(User, seed["user_id"])
        user.is_active = False
        session.commit()
    job_id = _queued_job(factory, seed, scope["id"])
    assert worker.process_job(job_id) == "failed"
    assert _job(factory, job_id).failure_code == "not-authorized"


# --------------------------------------------------------------------------- #
# Adapter failure and timeout mapping — never a false success
# --------------------------------------------------------------------------- #
def test_adapter_crash_maps_to_failed_job(factory, seed, scope, worker, monkeypatch):
    monkeypatch.setenv("FAKE_EXIT_CODE", "1")
    job_id = _queued_job(factory, seed, scope["id"])
    assert worker.process_job(job_id) == "failed"
    job = _job(factory, job_id)
    assert job.status == "failed"
    assert job.failure_code == "tool-crashed"
    assert job.failure_reason  # explicit reason recorded
    assert job.completed_at is None  # never falsely completed
    assert job.terminal_at is not None


def test_deadline_blown_during_execution_ends_expired(factory, seed, scope, worker, monkeypatch):
    """A timeout that blew the job's absolute deadline records ``expired`` (#19)."""
    monkeypatch.setenv("FAKE_DELAY", "3")
    job_id = _queued_job(
        factory, seed, scope["id"],
        deadline_at=utcnow() + timedelta(seconds=1),
    )
    assert worker.process_job(job_id) == "expired"
    job = _job(factory, job_id)
    assert job.status == "expired"
    assert job.failure_code == "deadline-exceeded"
    assert job.terminal_at is not None


def test_already_expired_deadline_ends_expired_before_execution(factory, seed, scope, worker):
    job_id = _queued_job(
        factory, seed, scope["id"], deadline_at=utcnow() - timedelta(seconds=1),
    )
    assert worker.process_job(job_id) == "expired"
    job = _job(factory, job_id)
    assert job.status == "expired"
    assert job.failure_code == "deadline-exceeded"


# --------------------------------------------------------------------------- #
# Restart reliability: orphan recovery
# --------------------------------------------------------------------------- #
def test_recovery_requeues_queued_and_fails_orphaned_running(factory, seed, scope, worker):
    queued_id = _queued_job(factory, seed, scope["id"])  # persisted, never enqueued
    stuck_id = _queued_job(factory, seed, scope["id"])
    with factory() as session:
        transition_job(
            session, stuck_id, organisation_id=seed["org_id"], new_status="running",
        )  # worker died mid-execution

    report = worker.recover_orphans()
    assert report["requeued"] == [queued_id]
    assert report["failed"] == [stuck_id]

    stuck = _job(factory, stuck_id)
    assert stuck.status == "failed"
    assert stuck.failure_code == "worker-lost"

    # The re-enqueued job flows through the worker to completion.
    assert worker.process_job(queued_id) == "completed"
    assert _job(factory, queued_id).status == "completed"


def test_claim_rejects_illegal_duplicate_claim(factory, seed, scope, worker):
    job_id = _queued_job(factory, seed, scope["id"])
    claimed = worker.claim(job_id)
    assert claimed is not None
    assert claimed.targets == ["192.0.2.10"]
    # Second claim attempt on the now-running job must not double-transition.
    assert worker.claim(job_id) is None
    with factory() as session:
        job = session.get(ScanJob, job_id)
        assert job.status == "running"
    # Illegal direct transition running → queued stays rejected everywhere.
    with factory() as session, pytest.raises(IllegalTransition):
        transition_job(session, job_id, organisation_id=seed["org_id"], new_status="queued")


# --------------------------------------------------------------------------- #
# Worker thread lifecycle
# --------------------------------------------------------------------------- #
def test_worker_thread_drains_queue_and_stops(tmp_path):
    """Threaded end-to-end run on a FILE-backed database.

    The in-memory StaticPool shares one sqlite connection between threads,
    which is safe only for single-threaded tests; a real concurrent worker
    needs per-connection handles, so this test uses a file database with a
    busy timeout (mirrors production behaviour).
    """
    from tools.nmap_adapter import NmapAdapter as _NA
    from tools.registry import ToolRegistry as _TR
    from tools_stubs import make_stub_tool as _stub, write_fixture as _fx

    engine = create_engine(
        f"sqlite:///{tmp_path}/worker-thread.db",
        connect_args={"timeout": 15},
    )
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    worker = None
    try:
        with factory() as session:
            org = Organisation(name="Thread Org")
            session.add(org)
            session.flush()
            user = User(organisation_id=org.id, username="thread-operator", role="operator")
            user.set_password("a-long-test-password")
            session.add(user)
            session.flush()
            scope_row = ApprovedScope(
                organisation_id=org.id, name="lab-net",
                networks=["192.0.2.0/24"], allowed_profiles=["passive", "active"],
            )
            session.add(scope_row)
            session.commit()
            org_id, user_id, scope_id = org.id, user.id, scope_row.id

        stub = _stub(tmp_path)
        import os as _os

        _os.environ["FAKE_NMAP_XML"] = str(_fx(tmp_path, "good-thread.xml", GOOD_XML))
        _os.environ["FAKE_EXIT_CODE"] = "0"
        _os.environ.pop("FAKE_DELAY", None)
        registry = _TR()
        registry.register(_NA(binary_path=str(stub)))
        worker = JobWorker({"session_factory": factory}, registry=registry)

        job_id = _queued_job(factory, {"org_id": org_id, "user_id": user_id}, scope_id)

        assert worker.is_running is False
        worker.start()
        assert worker.is_running is True
        worker.start()  # idempotent: no second thread
        assert worker.submit(job_id) is True

        deadline = time.monotonic() + 15
        status = None
        while time.monotonic() < deadline:
            try:
                status = _job(factory, job_id).status
            except Exception:
                status = None  # transient sqlite lock — retry
            if status == "completed":
                break
            time.sleep(0.05)
        assert status == "completed"

        worker.stop(timeout=5)
        assert worker.is_running is False
        worker.stop(timeout=1)  # double stop is safe
    finally:
        if worker is not None:
            worker.stop(timeout=1)
        engine.dispose()
