"""Issue #17 — durable job persistence, validated transitions, restart survival.

Database-backed acceptance tests:
- a job is persisted (status ``created``) *before* dispatch;
- legal transitions update status + timestamps and append audit rows in one
  transaction; illegal transitions mutate nothing;
- lookups are organisation-scoped (deny by default);
- a job and its audit trail survive an engine "restart" (file-backed SQLite
  re-opened from disk);
- evidence references and the #19-ready schema (idempotency key, deadline)
  behave as documented.
"""

import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.pool import StaticPool

SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from job_lifecycle import IllegalTransition  # noqa: E402
from job_models import JobTransition, ScanJob  # noqa: E402
from job_service import (  # noqa: E402
    ALLOWED_FAILURE_CODES,
    JobError,
    JobNotFound,
    attach_evidence,
    create_job,
    deadline_minutes_from_now,
    get_job,
    job_history,
    transition_job,
    validate_job_args,
)
from security_models import (  # noqa: E402
    Base,
    Organisation,
    User,
    make_session_factory,
)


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
def session_factory(engine):
    return make_session_factory(engine)


@pytest.fixture()
def seed(session_factory):
    """One organisation with one operator user."""
    with session_factory() as session:
        org = Organisation(name="Acme Jobs")
        session.add(org)
        session.flush()
        user = User(organisation_id=org.id, username="job-operator", role="operator")
        user.set_password("a-long-test-password")
        session.add(user)
        session.commit()
        return {"org_id": org.id, "user_id": user.id}


def _create(session_factory, seed, **overrides):
    kwargs = dict(
        organisation_id=seed["org_id"],
        created_by_id=seed["user_id"],
        scope_id=1,
        tool_id="nmap",
        profile_id="discovery.ping",
        targets=["192.168.1.0/24"],
        args={"timing": "T3"},
    )
    kwargs.update(overrides)
    with session_factory() as session:
        return create_job(session, **kwargs)


def _walk(session_factory, seed, job_id, states, **extra):
    with session_factory() as session:
        job = session.get(ScanJob, job_id)
        for state in states:
            job = transition_job(
                session,
                job_id,
                organisation_id=seed["org_id"],
                new_status=state,
                actor_id=seed["user_id"],
                **extra,
            )
        return job


# --------------------------------------------------------------------------- #
# Persistence before dispatch
# --------------------------------------------------------------------------- #
def test_job_is_persisted_before_dispatch(session_factory, seed):
    job = _create(session_factory, seed)
    assert job.id is not None
    assert job.status == "created"
    assert job.created_at is not None
    # No lifecycle timestamp may be set before any transition happened.
    for field in ("authorised_at", "queued_at", "started_at", "collected_at",
                  "processed_at", "completed_at", "terminal_at"):
        assert getattr(job, field) is None
    assert job.targets == ["192.168.1.0/24"]
    assert job.args == {"timing": "T3"}
    assert job.evidence_refs == []
    assert job.tool_id == "nmap" and job.profile_id == "discovery.ping"


def test_job_row_survives_new_session_objects(session_factory, seed):
    job = _create(session_factory, seed)
    with session_factory() as fresh:
        loaded = fresh.get(ScanJob, job.id)
        assert loaded is not None
        assert loaded.status == "created"
        assert loaded.organisation_id == seed["org_id"]


# --------------------------------------------------------------------------- #
# Validated transitions + audit trail
# --------------------------------------------------------------------------- #
def test_happy_path_records_status_timestamps_and_audit(session_factory, seed):
    job = _create(session_factory, seed)
    chain = ["authorised", "queued", "running", "collected", "processed", "completed"]
    for state in chain:
        _walk(session_factory, seed, job.id, [state])

    with session_factory() as session:
        loaded = session.get(ScanJob, job.id)
        assert loaded.status == "completed"
        for field in ("authorised_at", "queued_at", "started_at", "collected_at",
                      "processed_at", "completed_at"):
            assert getattr(loaded, field) is not None
        assert loaded.terminal_at is None
        history = job_history(session, job.id, organisation_id=seed["org_id"])
        assert len(history) == len(chain)
        assert [(t.from_status, t.to_status) for t in history] == [
            ("created", "authorised"), ("authorised", "queued"),
            ("queued", "running"), ("running", "collected"),
            ("collected", "processed"), ("processed", "completed"),
        ]
        assert all(t.organisation_id == seed["org_id"] for t in history)
        assert all(t.actor_id == seed["user_id"] for t in history)


def test_illegal_transition_rejected_and_database_unchanged(session_factory, seed):
    job = _create(session_factory, seed)
    with session_factory() as session:
        with pytest.raises(IllegalTransition):
            transition_job(
                session, job.id, organisation_id=seed["org_id"], new_status="running",
            )
    with session_factory() as session:
        loaded = session.get(ScanJob, job.id)
        assert loaded.status == "created"           # untouched
        assert loaded.started_at is None            # no timestamp leaked
        assert job_history(session, job.id, organisation_id=seed["org_id"]) == []


def test_terminal_jobs_cannot_be_resurrected(session_factory, seed):
    job = _create(session_factory, seed)
    _walk(session_factory, seed, job.id, ["authorised", "queued", "cancelled"])
    with session_factory() as session:
        with pytest.raises(IllegalTransition):
            transition_job(
                session, job.id, organisation_id=seed["org_id"], new_status="queued",
            )
        loaded = session.get(ScanJob, job.id)
        assert loaded.status == "cancelled"
        assert loaded.terminal_at is not None


def test_unknown_target_status_is_rejected(session_factory, seed):
    job = _create(session_factory, seed)
    with session_factory() as session:
        with pytest.raises(IllegalTransition):
            transition_job(
                session, job.id, organisation_id=seed["org_id"], new_status="flying",
            )


# --------------------------------------------------------------------------- #
# Explicit failure semantics
# --------------------------------------------------------------------------- #
def test_failed_requires_closed_vocabulary_code_and_reason(session_factory, seed):
    job = _create(session_factory, seed)
    _walk(session_factory, seed, job.id, ["authorised", "queued"])
    with session_factory() as session:
        with pytest.raises(JobError):
            transition_job(
                session, job.id, organisation_id=seed["org_id"], new_status="failed",
            )
        with pytest.raises(JobError):
            transition_job(
                session, job.id, organisation_id=seed["org_id"], new_status="failed",
                failure_code="made-up-code", failure_reason="boom",
            )
        failed = transition_job(
            session, job.id, organisation_id=seed["org_id"], new_status="failed",
            failure_code="spawn-failure", failure_reason="nmap binary vanished from PATH",
            detail={"attempts": 1},
        )
        assert failed.status == "failed"
        assert failed.failure_code == "spawn-failure"
        assert failed.failure_reason == "nmap binary vanished from PATH"
        assert failed.terminal_at is not None
        history = job_history(session, job.id, organisation_id=seed["org_id"])
        assert history[-1].detail == {"attempts": 1}


def test_failure_vocabulary_merges_adapter_and_orchestration_codes():
    assert "internal-error" in ALLOWED_FAILURE_CODES        # adapter contract
    assert "timeout" in ALLOWED_FAILURE_CODES               # adapter contract
    assert "deadline-exceeded" in ALLOWED_FAILURE_CODES     # orchestration (#19)
    assert "authorisation-rejected" in ALLOWED_FAILURE_CODES
    assert "cancelled-by-user" in ALLOWED_FAILURE_CODES


# --------------------------------------------------------------------------- #
# Organisation isolation (deny by default)
# --------------------------------------------------------------------------- #
def test_other_organisation_cannot_see_or_move_jobs(session_factory, seed):
    job = _create(session_factory, seed)
    with session_factory() as session:
        other_org = Organisation(name="Competitor Corp")
        session.add(other_org)
        session.commit()
        other_id = other_org.id

        assert get_job(session, job.id, organisation_id=other_id) is None
        assert get_job(session, 10_000, organisation_id=seed["org_id"]) is None
        with pytest.raises(JobNotFound):
            transition_job(
                session, job.id, organisation_id=other_id, new_status="authorised",
            )
        assert job_history(session, job.id, organisation_id=other_id) == []


# --------------------------------------------------------------------------- #
# Restart survival (file-backed database re-opened from disk)
# --------------------------------------------------------------------------- #
def test_restart_does_not_lose_job_state(tmp_path, seed):
    url = f"sqlite:///{tmp_path}/jobs.db"

    engine1 = create_engine(url)
    Base.metadata.create_all(engine1)
    factory1 = make_session_factory(engine1)
    with factory1() as session:
        job = create_job(
            session,
            organisation_id=seed["org_id"],
            created_by_id=seed["user_id"],
            scope_id=1,
            tool_id="nmap",
            profile_id="discovery.tcp-top100",
            targets=["10.0.0.5/32"],
        )
    job_id = job.id
    with factory1() as session:
        transition_job(
            session, job_id, organisation_id=seed["org_id"], new_status="authorised",
            actor_id=seed["user_id"],
        )
        transition_job(
            session, job_id, organisation_id=seed["org_id"], new_status="queued",
            actor_id=seed["user_id"],
        )
    engine1.dispose()  # simulate the API/worker process dying

    engine2 = create_engine(url)  # a fresh process opens the same database
    try:
        factory2 = make_session_factory(engine2)
        with factory2() as session:
            loaded = get_job(session, job_id, organisation_id=seed["org_id"])
            assert loaded is not None
            assert loaded.status == "queued"          # state survived
            assert loaded.queued_at is not None
            history = job_history(session, job_id, organisation_id=seed["org_id"])
            assert [(t.from_status, t.to_status) for t in history] == [
                ("created", "authorised"), ("authorised", "queued"),
            ]
            # The recovered job continues its lifecycle from persisted state.
            resumed = transition_job(
                session, job_id, organisation_id=seed["org_id"], new_status="running",
                actor_id=seed["user_id"],
            )
            assert resumed.status == "running"
    finally:
        engine2.dispose()


# --------------------------------------------------------------------------- #
# Evidence references
# --------------------------------------------------------------------------- #
def test_evidence_refs_append_only_and_validated(session_factory, seed):
    job = _create(session_factory, seed)
    ref1 = {"kind": "tool-result", "sha256": "a" * 64, "uri": "s3://lab/1.xml"}
    with session_factory() as session:
        attach_evidence(session, job.id, organisation_id=seed["org_id"], refs=[ref1])
        attach_evidence(
            session, job.id, organisation_id=seed["org_id"],
            refs=[{"kind": "tool-result", "sha256": "b" * 64}],
        )
        loaded = get_job(session, job.id, organisation_id=seed["org_id"])
        assert loaded.evidence_refs == [ref1, {"kind": "tool-result", "sha256": "b" * 64}]

    with session_factory() as session:
        with pytest.raises(JobError):
            attach_evidence(
                session, job.id, organisation_id=seed["org_id"],
                refs=[{"kind": "tool-result", "sha256": "short"}],
            )
        with pytest.raises(JobError):
            attach_evidence(
                session, job.id, organisation_id=seed["org_id"],
                refs=[{"sha256": "c" * 64}],
            )
        with pytest.raises(JobNotFound):
            attach_evidence(session, 10_000, organisation_id=seed["org_id"], refs=[ref1])


# --------------------------------------------------------------------------- #
# Validated arguments — no commands, no credentials
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "bad_args",
    [
        "nmap -sV",                                  # not an object
        ["-sV"],                                     # not an object
        {"command": "cat /etc/passwd"},              # execution-shaped key
        {"cmd": "whoami"},
        {"argv": ["-oG", "/tmp/x"]},
        {"script": "print(1)"},
        {"extra_flags": "-A"},                       # caller-supplied flags
        {"password": "hunter2000"},                  # credential-shaped key
        {"api_key": "abcd"},
        {"credentials": {"user": "x", "pass": "y"}},
        {"Timing": "T3"},                            # keys must be lowercase slugs
        {"timing template": "T3"},
        {"timing": {"a": {"b": {"c": 1}}}},          # deeper than 3 levels
        {"timing": 3 + 4j},                          # not JSON-serialisable
    ],
)
def test_validate_job_args_rejects_unsafe_payloads(bad_args):
    with pytest.raises(JobError):
        validate_job_args(bad_args)


def test_validate_job_args_accepts_safe_payloads():
    safe = {
        "timing": "T3",
        "max_retries": 2,
        "rate": 0.5,
        "resolve": True,
        "exclude": None,
        "notes": {"tier": "lab", "tags": ["a", "b"]},
    }
    assert validate_job_args(safe) == safe
    assert validate_job_args({}) == {}


def test_create_job_rejects_oversized_args(session_factory, seed):
    big = {"blob": "x" * 20_000}
    with session_factory() as session:
        with pytest.raises(JobError):
            create_job(
                session,
                organisation_id=seed["org_id"],
                created_by_id=seed["user_id"],
                scope_id=1,
                tool_id="nmap",
                profile_id="discovery.ping",
                targets=["192.168.1.0/24"],
                args=big,
            )


# --------------------------------------------------------------------------- #
# Creation input validation
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "overrides",
    [
        {"tool_id": ""},
        {"tool_id": None},
        {"profile_id": "  "},
        {"targets": []},
        {"targets": "192.168.1.1"},
        {"targets": [123]},
        {"targets": [""]},
        {"args": "-sV"},
        {"idempotency_key": ""},
        {"idempotency_key": "k" * 200},
        {"deadline_at": "tomorrow"},
        {"evidence_refs": "nope"},
    ],
)
def test_create_job_rejects_invalid_inputs(session_factory, seed, overrides):
    with pytest.raises(JobError):
        _create(session_factory, seed, **overrides)


# --------------------------------------------------------------------------- #
# #19-ready schema: idempotency key + deadline
# --------------------------------------------------------------------------- #
def test_idempotency_key_is_unique_at_the_database_level(session_factory, seed):
    _create(session_factory, seed, idempotency_key="dedupe-1")
    with pytest.raises(IntegrityError):
        _create(session_factory, seed, idempotency_key="dedupe-1")


def test_deadline_helper_and_schema_roundtrip(session_factory, seed):
    deadline = deadline_minutes_from_now(15)
    job = _create(session_factory, seed, deadline_at=deadline)
    with session_factory() as session:
        loaded = get_job(session, job.id, organisation_id=seed["org_id"])
        assert loaded.deadline_at is not None
        assert loaded.deadline_at > loaded.created_at
    with pytest.raises(JobError):
        deadline_minutes_from_now(0)
    with pytest.raises(JobError):
        deadline_minutes_from_now(-5)
