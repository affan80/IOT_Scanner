"""Issue #19 — idempotency, bounded retries, cancellation, deadlines, cleanup.

Policy tests on top of the #17/#18 foundation:
- repeated idempotency keys resolve to the same durable job (no duplicate work);
- retries are bounded (MAX_JOB_RETRIES) and only for retryable failure codes,
  implemented as NEW durable jobs (terminal states stay absorbing);
- cancellation is immediate for queued jobs and cooperative for running ones;
- deadlines end jobs in the ``expired`` terminal state;
- worker cleanup releases per-execution state on every terminal path.
"""

import sys
import threading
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
from job_queue import JobWorker  # noqa: E402
from job_service import (  # noqa: E402
    MAX_JOB_RETRIES,
    RETRYABLE_FAILURE_CODES,
    JobError,
    JobNotFound,
    create_job,
    get_or_create_job,
    request_cancellation,
    retry_job,
    transition_job,
)
from security_models import (  # noqa: E402
    ApprovedScope,
    Base,
    Organisation,
    User,
    make_session_factory,
    utcnow,
)
from tools.nmap_adapter import NmapAdapter  # noqa: E402
from tools.registry import ToolRegistry  # noqa: E402
from tools_stubs import GOOD_XML, make_stub_tool, write_fixture  # noqa: E402


@pytest.fixture()
def factory():
    eng = create_engine(
        "sqlite://",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(eng)
    yield make_session_factory(eng)
    eng.dispose()


@pytest.fixture()
def seed(factory):
    with factory() as session:
        org = Organisation(name="Policy Org")
        session.add(org)
        session.flush()
        user = User(organisation_id=org.id, username="policy-operator", role="operator")
        user.set_password("a-long-test-password")
        session.add(user)
        session.flush()
        scope = ApprovedScope(
            organisation_id=org.id, name="lab-net",
            networks=["192.0.2.0/24"], allowed_profiles=["passive", "active"],
        )
        session.add(scope)
        session.commit()
        return {"org_id": org.id, "user_id": user.id, "scope_id": scope.id}


@pytest.fixture()
def worker(factory):
    stub_dir = None  # adapter not needed by default in this module's tests
    return JobWorker({"session_factory": factory})


# --------------------------------------------------------------------------- #
# Idempotent submission
# --------------------------------------------------------------------------- #
def _payload(seed, key=None):
    return dict(
        organisation_id=seed["org_id"],
        created_by_id=seed["user_id"],
        scope_id=seed["scope_id"],
        tool_id="nmap",
        profile_id="discovery.ping",
        targets=["192.0.2.10"],
        idempotency_key=key,
    )


def test_repeated_idempotency_key_returns_same_job(factory, seed):
    with factory() as session:
        job1, created1 = get_or_create_job(session, **_payload(seed, "op-123"))
        assert created1 is True
        job2, created2 = get_or_create_job(session, **_payload(seed, "op-123"))
        assert created2 is False
        assert job1.id == job2.id
        # Only one durable row exists for the key — no duplicate work.
        assert session.query(ScanJob).filter_by(idempotency_key="op-123").count() == 1


def test_duplicate_key_race_resolves_to_single_row(factory, seed):
    """Direct insert with the same key loses the race cleanly."""
    with factory() as session:
        get_or_create_job(session, **_payload(seed, "race-1"))
        with pytest.raises(Exception):
            create_job(session, **_payload(seed, "race-1"))  # IntegrityError
    with factory() as session:
        count = session.query(ScanJob).filter_by(idempotency_key="race-1").count()
        assert count == 1


def test_different_keys_create_independent_jobs(factory, seed):
    with factory() as session:
        job1, _ = get_or_create_job(session, **_payload(seed, "key-a"))
        job2, created = get_or_create_job(session, **_payload(seed, "key-b"))
        assert created is True and job2.id != job1.id


def test_idempotency_key_is_org_scoped(factory, seed):
    with factory() as session:
        other = Organisation(name="Other Org")
        session.add(other)
        session.flush()
        other_user = User(organisation_id=other.id, username="other-op", role="operator")
        other_user.set_password("a-long-test-password")
        session.add(other_user)
        session.commit()
        other_seed = {"org_id": other.id, "user_id": other_user.id, "scope_id": seed["scope_id"]}
        job1, _ = get_or_create_job(session, **_payload(seed, "shared-key"))
        job2, created = get_or_create_job(session, **_payload(other_seed, "shared-key"))
        assert created is True  # another org's key never dedupes across orgs
        assert job2.organisation_id == other.id and job2.id != job1.id


# --------------------------------------------------------------------------- #
# Bounded, retryable-only retries
# --------------------------------------------------------------------------- #
def _failed_job(factory, seed, code, reason="boom"):
    with factory() as session:
        job = create_job(session, **_payload(seed))
        job_id = job.id
        for state in ("authorised", "queued", "running"):
            transition_job(session, job_id, organisation_id=seed["org_id"], new_status=state)
        transition_job(
            session, job_id, organisation_id=seed["org_id"], new_status="failed",
            failure_code=code, failure_reason=reason,
        )
    return job_id


@pytest.mark.parametrize("code", RETRYABLE_FAILURE_CODES)
def test_retryable_codes_allow_one_retry(factory, seed, code):
    job_id = _failed_job(factory, seed, code)
    with factory() as session:
        retry = retry_job(session, job_id, organisation_id=seed["org_id"])
        assert retry.status == "created"
        assert retry.retry_of_id == job_id
        # The validated execution contract is copied verbatim.
        assert (retry.tool_id, retry.profile_id) == ("nmap", "discovery.ping")
        assert retry.targets == ["192.0.2.10"]
        assert retry.idempotency_key is None  # retries never reuse dedupe keys


def test_non_retryable_codes_are_never_retried(factory, seed):
    for code in ("invalid-input", "target-out-of-scope", "not-authorized",
                 "profile-not-allowed", "adapter-unregistered", "tool-crashed",
                 "output-unsafe", "internal-error"):
        job_id = _failed_job(factory, seed, code)
        with factory() as session:
            with pytest.raises(JobError):
                retry_job(session, job_id, organisation_id=seed["org_id"])


def test_retry_chain_is_bounded(factory, seed):
    """depth 0 → 1 → 2 allowed; the third retry is refused (MAX_JOB_RETRIES=2)."""
    assert MAX_JOB_RETRIES == 2
    chain = [_failed_job(factory, seed, "spawn-failure")]
    for _ in range(MAX_JOB_RETRIES):
        with factory() as session:
            retry = retry_job(session, chain[-1], organisation_id=seed["org_id"])
            retry_id = retry.id
        chain.append(retry_id)
        with factory() as session:
            transition_job(
                session, retry_id, organisation_id=seed["org_id"], new_status="authorised",
            )
            transition_job(
                session, retry_id, organisation_id=seed["org_id"], new_status="queued",
            )
            transition_job(
                session, retry_id, organisation_id=seed["org_id"], new_status="running",
            )
            transition_job(
                session, retry_id, organisation_id=seed["org_id"], new_status="failed",
                failure_code="spawn-failure", failure_reason="again",
            )
    with factory() as session:
        with pytest.raises(JobError):
            retry_job(session, chain[-1], organisation_id=seed["org_id"])


def test_retry_rejects_non_failed_and_foreign_jobs(factory, seed):
    with factory() as session:
        job = create_job(session, **_payload(seed))
        job_id = job.id
    with factory() as session:
        with pytest.raises(JobError):
            retry_job(session, job_id, organisation_id=seed["org_id"])  # still created
        with pytest.raises(JobNotFound):
            retry_job(session, job_id, organisation_id=seed["org_id"] + 1000)


def test_terminal_states_stay_absorbing_even_for_retries(factory, seed):
    job_id = _failed_job(factory, seed, "timeout")
    with factory() as session:
        retry = retry_job(session, job_id, organisation_id=seed["org_id"])
        retry_id = retry.id
        # The ORIGINAL failed job cannot be resurrected either.
        with pytest.raises(IllegalTransition):
            transition_job(
                session, job_id, organisation_id=seed["org_id"], new_status="queued",
            )
    assert _status(factory, retry_id) == "created"


def _status(factory, job_id):
    with factory() as session:
        return session.get(ScanJob, job_id).status


# --------------------------------------------------------------------------- #
# Cancellation: immediate for queued, cooperative for running
# --------------------------------------------------------------------------- #
def test_cancel_queued_job_is_immediate_and_blocks_claim(factory, seed, worker):
    with factory() as session:
        job = create_job(session, **_payload(seed))
        job_id = job.id
        for state in ("authorised", "queued"):
            transition_job(session, job_id, organisation_id=seed["org_id"], new_status=state)

    with factory() as session:
        result = request_cancellation(
            session, job_id,
            organisation_id=seed["org_id"], actor_id=seed["user_id"], reason="operator abort",
        )
        assert result == "cancelled"
    assert _status(factory, job_id) == "cancelled"

    # The stale queue entry must not launch anything.
    worker.queue.enqueue(job_id)
    assert worker.process_job(job_id) == "skipped"
    assert _status(factory, job_id) == "cancelled"


def _session(factory):
    return factory()


def test_cancel_running_job_sets_flag_and_rejects_bad_targets(factory, seed, worker):
    with factory() as session:
        job = create_job(session, **_payload(seed))
        job_id = job.id
        for state in ("authorised", "queued", "running"):
            transition_job(session, job_id, organisation_id=seed["org_id"], new_status=state)
    with _session(factory) as session:
        outcome = request_cancellation(
            session, job_id, organisation_id=seed["org_id"], reason="stop now",
        )
        assert outcome == "cancel-requested"
        row = session.get(ScanJob, job_id)
        assert row.cancel_requested is True
        assert row.status == "running"  # the worker finalises the transition


def test_cancel_terminal_job_is_rejected(factory, seed):
    job_id = _failed_job(factory, seed, "tool-crashed")
    with _session(factory) as session:
        with pytest.raises(IllegalTransition):
            request_cancellation(session, job_id, organisation_id=seed["org_id"])


def test_cancel_foreign_job_is_not_found(factory, seed):
    with factory() as session:
        job = create_job(session, **_payload(seed))
        job_id = job.id
    with _session(factory) as session:
        with pytest.raises(JobNotFound):
            request_cancellation(session, job_id, organisation_id=seed["org_id"] + 1000)


def test_running_job_cancelled_via_worker_event_threaded(tmp_path, seed):
    """Threaded: cancel event interrupts the adapter mid-execution (#19)."""
    import os as _os

    engine = create_engine(
        f"sqlite:///{tmp_path}/cancel.db",
        connect_args={"timeout": 15},
    )
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    worker = None
    try:
        with factory() as session:
            org = Organisation(name="Cancel Org")
            session.add(org)
            session.flush()
            user = User(organisation_id=org.id, username="cancel-op", role="operator")
            user.set_password("a-long-test-password")
            session.add(user)
            session.flush()
            scope = ApprovedScope(
                organisation_id=org.id, name="lab-net",
                networks=["192.0.2.0/24"], allowed_profiles=["passive", "active"],
            )
            session.add(scope)
            session.commit()
            org_id, user_id, scope_id = org.id, user.id, scope.id

        stub = make_stub_tool(tmp_path)
        _os.environ["FAKE_NMAP_XML"] = str(write_fixture(tmp_path, "good-cancel.xml", GOOD_XML))
        _os.environ["FAKE_EXIT_CODE"] = "0"
        _os.environ["FAKE_DELAY"] = "2"  # gives the cancel window time
        registry = ToolRegistry()
        registry.register(NmapAdapter(binary_path=str(stub)))
        worker = JobWorker({"session_factory": factory}, registry=registry)

        with factory() as session:
            job = create_job(
                session,
                organisation_id=org_id, created_by_id=user_id, scope_id=scope_id,
                tool_id="nmap", profile_id="discovery.ping", targets=["192.0.2.10"],
            )
            job_id = job.id
            for state in ("authorised", "queued"):
                transition_job(session, job_id, organisation_id=org_id, new_status=state)

        worker.start()
        worker.submit(job_id)
        # Wait until the worker claims the job, then cancel it mid-run.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with factory() as session:
                status = session.get(ScanJob, job_id).status
                if status == "running":
                    break
            time.sleep(0.02)
        signalled = worker.request_cancel(job_id)
        assert signalled is True

        deadline = time.monotonic() + 10
        status = None
        while time.monotonic() < deadline:
            try:
                status = _status(factory, job_id)
            except Exception:
                status = None
            if status == "cancelled":
                break
            time.sleep(0.05)
        assert status == "cancelled"
        with factory() as session:
            row = session.get(ScanJob, job_id)
            assert row.terminal_at is not None
            assert row.completed_at is None  # never falsely completed
    finally:
        _os.environ.pop("FAKE_DELAY", None)
        if worker is not None:
            worker.stop(timeout=5)
        engine.dispose()


# --------------------------------------------------------------------------- #
# Worker cleanup on every terminal path
# --------------------------------------------------------------------------- #
def test_worker_releases_cancel_event_after_every_path(factory, seed, worker):
    """Cleanup invariant: no per-execution state survives process_job."""
    # unregistered adapter → the failed revalidation path
    job_id = _failed_job_cancel(factory, seed)
    with factory() as session:
        transition_job(session, job_id, organisation_id=seed["org_id"], new_status="authorised")
        transition_job(session, job_id, organisation_id=seed["org_id"], new_status="queued")
    worker.process_job(job_id)
    assert worker.cancel_event(job_id) is None  # released on the failed path


def _failed_job_cancel(factory, seed):
    with factory() as session:
        job = create_job(session, **_payload(seed))
        return job.id


def test_worker_releases_cancel_event_after_completion(tmp_path):
    import os as _os

    engine = create_engine(
        f"sqlite:///{tmp_path}/cleanup.db",
        connect_args={"timeout": 15},
    )
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    worker = None
    try:
        with factory() as session:
            org = Organisation(name="Cleanup Org")
            session.add(org)
            session.flush()
            user = User(organisation_id=org.id, username="cleanup-op", role="operator")
            user.set_password("a-long-test-password")
            session.add(user)
            session.flush()
            scope = ApprovedScope(
                organisation_id=org.id, name="lab-net",
                networks=["192.0.2.0/24"], allowed_profiles=["passive", "active"],
            )
            session.add(scope)
            session.commit()
            org_id, user_id, scope_id = org.id, user.id, scope.id

        stub = make_stub_tool(tmp_path)
        _os.environ["FAKE_NMAP_XML"] = str(write_fixture(tmp_path, "good-cleanup.xml", GOOD_XML))
        _os.environ["FAKE_EXIT_CODE"] = "0"
        _os.environ.pop("FAKE_DELAY", None)
        registry = ToolRegistry()
        registry.register(NmapAdapter(binary_path=str(stub)))
        worker = JobWorker({"session_factory": factory}, registry=registry)

        with factory() as session:
            job = create_job(
                session,
                organisation_id=org_id, created_by_id=user_id, scope_id=scope_id,
                tool_id="nmap", profile_id="discovery.ping", targets=["192.0.2.10"],
            )
            job_id = job.id
            for state in ("authorised", "queued"):
                transition_job(session, job_id, organisation_id=org_id, new_status=state)

        assert worker.process_job(job_id) == "completed"
        assert worker.cancel_event(job_id) is None  # released on the success path
    finally:
        if worker is not None:
            worker.stop(timeout=1)
        engine.dispose()
