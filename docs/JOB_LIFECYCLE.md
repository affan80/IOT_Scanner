# Durable Job Lifecycle (Project 3, issue #17)

This document specifies the persistent job model and the validated state
machine that the orchestration engine (parent issue #4) enforces for every
scan job. It is the authoritative reference for the transition table that
`server/job_lifecycle.py` implements; keep the two in sync.

## Why jobs are durable

A `ScanJob` row is INSERTed with status `created` **before** any
authorisation check, queueing or dispatch happens. The queue and worker
(#18) only ever pick up persisted rows, so:

- an API restart loses nothing — the job state lives in the database;
- a worker crash is recoverable — the job resumes from its persisted status
  (or is moved to a terminal state with an explicit reason by #19);
- the lifecycle audit trail (`job_transitions`) is complete from the moment
  the job exists.

## States

### Progression (happy path)

```mermaid
stateDiagram-v2
    [*] --> created
    created --> authorised
    authorised --> queued
    queued --> running
    running --> collected
    collected --> processed
    processed --> completed
    completed --> [*]
```

| State | Meaning |
| --- | --- |
| `created` | Job record persisted with validated execution contract (adapter, profile, targets, args). Nothing has been authorised yet. |
| `authorised` | Permission, organisation, approved scope, profile category and (for intrusive profiles) the live approval were re-validated. |
| `queued` | Job is durably enqueued and waiting for a worker slot. |
| `running` | A worker is executing the registered adapter with the validated arguments. |
| `collected` | Adapter finished; raw output has been captured and digested (evidence). |
| `processed` | Output parsed into the result schema and stored/referenced. |
| `completed` | Everything succeeded. This is the *only* state that means success. |

### Terminal states (absorbing)

| State | Meaning | Typical trigger |
| --- | --- | --- |
| `failed` | Execution, collection or processing failed. Requires `failure_code` + `failure_reason`; evidence collected so far is retained. | adapter error, dispatch failure |
| `cancelled` | Aborted by an authorised user or worker policy before/during execution. | user request, worker policy |
| `expired` | Deadline passed while queued or running. | deadline enforcement (#19) |
| `rejected` | Authorisation refused before dispatch (org/scope/profile/approval gate). | authorisation gate |

Terminal states have **no outgoing transitions**. A finished job can never be
re-queued, re-run or resurrected — submit a new job instead.

## Transition table

Anything not listed here is rejected by `validate_transition` with
`IllegalTransition` and mutates nothing (the service rolls back before
raising).

| From | Legal next states |
| --- | --- |
| `created` | `authorised`, `rejected`, `cancelled`, `expired` |
| `authorised` | `queued`, `rejected`, `cancelled`, `expired` |
| `queued` | `running`, `failed`, `cancelled`, `expired` |
| `running` | `collected`, `failed`, `cancelled`, `expired` |
| `collected` | `processed`, `failed`, `cancelled`, `expired` |
| `processed` | `completed`, `failed`, `cancelled`, `expired` |
| any terminal | *(none — absorbing)* |

Design notes:

- `queued → failed` covers dispatch-time failures (adapter unregistered,
  worker cannot spawn the tool); `running/collected/processed → failed`
  cover execution/collection/processing failures. The engine never reports
  success when execution or collection failed.
- `cancelled` is legal from every non-terminal state: a user may abort a
  queued job, and a running job may observe cancellation between phases
  (worker cooperation lands with #18/#19).
- `expired` is legal from `created`/`authorised` too: a job whose deadline
  lapses before dispatch is expired, not silently run later.

## What a job record persists

`server/job_models.ScanJob` (table `scan_jobs`, shared security database):

| Field group | Columns |
| --- | --- |
| Ownership | `organisation_id`, `created_by_id` — every lookup is org-scoped, deny by default |
| Authorisation anchor | `scope_id` (approved scope the targets were validated against) |
| Execution contract | `tool_id` (registered adapter), `profile_id` (predefined profile), `targets` (JSON list, contained in scope), `args` (validated JSON object, ≤ 8 KiB) |
| Lifecycle | `status` + one timestamp per entered state (`authorised_at`, `queued_at`, `started_at`, `collected_at`, `processed_at`, `completed_at`, `terminal_at`) and `created_at`/`updated_at` |
| Terminal detail | `failure_code` (closed vocabulary), `failure_reason` (explicit, required for `failed`) |
| Evidence | `evidence_refs` — append-only JSON list of `{kind, sha256, uri?, ...}` references |
| #19-ready schema | `idempotency_key` (unique), `deadline_at` — columns exist now so #19 enables the behaviour without a migration |

`JobTransition` (table `job_transitions`) is the append-only audit trail:
one row per validated transition with `from_status`, `to_status`, `actor_id`,
`reason`, redacted `detail`, and `created_at`, written in the same
transaction as the status change. No code path updates or deletes rows.

## Failure vocabulary

`failure_code` must come from the merged closed vocabulary
(`job_service.ALLOWED_FAILURE_CODES`):

- adapter-level codes from the tool contract v1 (`tools.contract.ERROR_CODES`):
  `invalid-input`, `target-out-of-scope`, `profile-not-allowed`,
  `not-authorized`, `tool-missing`, `tool-version-unknown`, `spawn-failure`,
  `timeout`, `cancelled`, `tool-crashed`, `output-unsafe`,
  `output-unparseable`, `internal-error`;
- orchestration-level codes: `deadline-exceeded`, `cancelled-by-user`,
  `authorisation-rejected`, `adapter-unregistered`, `worker-lost`.

Entering `failed` without a vocabulary code or a non-empty explicit reason
is rejected — a failed job always says why.

## Job payload safety

`job_service.validate_job_args` enforces the parent issue's rule "do not
accept arbitrary commands or credentials in job payloads":

- `args` must be a JSON object with keys matching `^[a-z][a-z0-9_.-]{0,63}$`;
- values are JSON scalars/lists/objects only, nesting ≤ 3 levels, total
  serialised size ≤ 8 KiB;
- execution-shaped keys (`command`, `cmd`, `shell`, `argv`, `script`,
  `exec`, `raw_flags`, `extra_flags`, …) are rejected outright;
- credential-shaped keys (`password`, `secret`, `token`, `credential`,
  `api_key`, `private_key`, …) are rejected outright.

Adapters execute *predefined profiles with validated arguments* (Project 2
contract v1) — the job payload can never smuggle commands or credentials.

## Module map

| Module | Role |
| --- | --- |
| `server/job_lifecycle.py` | Pure state machine: states, `LEGAL_TRANSITIONS`, `validate_transition`, failure-code vocabulary |
| `server/job_models.py` | ORM models `ScanJob` + `JobTransition` on the shared security `Base` |
| `server/job_service.py` | `create_job`, `transition_job`, `get_job`, `job_history`, `attach_evidence`, `store_result`, `validate_job_args` |
| `server/tests/test_job_lifecycle.py` | Exhaustive state-machine unit tests (no DB) |
| `server/tests/test_job_models.py` | Persistence, audit, org-isolation, restart-survival |
| `server/job_queue.py` | `JobQueue` (bounded) + `JobWorker` (claim, revalidate, execute, recover) |
| `server/tests/test_jobs_api.py` | REST API suites incl. the parent-issue end-to-end lab discovery |
| `server/tests/test_job_queue.py` | Queue bounds, end-to-end stub execution, per-rule revalidation, recovery, thread lifecycle |
| `server/tests/test_job_policy.py` | Idempotency, retry bounds/codes, cancellation (queued + threaded running), expiry, cleanup |
| `server/jobs_api.py` | `/api/jobs` create/list/detail/history/cancel/retry (org-isolated, audited) |

## Background queue and local worker (#18)

`server/job_queue.py` integrates the model with the consolidated stack:

- **The database is the queue of record.** The in-memory `JobQueue` is only a
  bounded wake-up channel of job IDs (`maxsize=100`; a full channel refuses
  new IDs and the durable row simply stays `queued`). Nothing durable can be
  lost by a crash.
- **`JobWorker.claim`** atomically moves one persisted `queued` job to
  `running` (a duplicate delivery loses the race and is skipped).
- **Execution-time revalidation (independent, worker-side).** Before any
  execution the worker re-reads the database and enforces, in order:
  organisation exists → creator active → approved scope live and owned by
  the job's organisation → every target contained in the scope networks →
  adapter registered → profile exists in the manifest → profile category
  allowed by the scope → live administrator approval for intrusive profiles.
  Any failure moves the job to `failed` with a closed-vocabulary code
  (`target-out-of-scope`, `profile-not-allowed`, `not-authorized`,
  `adapter-unregistered`, `invalid-input`).
- **No arbitrary command path.** The worker calls `adapter.execute(targets,
  profile_id, scope_networks=..., allowed_profiles=..., approval_granted=...)`
  on a registry adapter; argv comes from predefined profile templates only
  (contract v1).
- **Results and evidence.** A `completed` adapter result drives
  `running → collected` (evidence reference with the sha256 digest),
  `collected → processed` (normalized `iot.tool-result/1` document stored on
  `ScanJob.result`, schema-validated), `processed → completed`. Adapter
  `failed`/`timeout` results map to `failed` with the adapter's error code;
  `cancelled` results map to the `cancelled` terminal state. A job is never
  marked completed unless the adapter reported success.
- **Restart reliability.** `recover_orphans()` re-enqueues persisted
  `queued` jobs (bounded, oldest first) and moves `running` jobs orphaned by
  a dead worker to `failed` with code `worker-lost`.
- **Bounded resources.** One worker thread, bounded queue, and the adapter
  contract's own limits (timeout, output bytes, target count). The app wires
  the worker via `register_job_worker(app)`; its background thread starts
  only with `JOBS_WORKER_AUTOSTART=1` (see `server/.env.example`).

## Idempotency, retries, cancellation, deadlines, cleanup (#19)

### Idempotent submission
`job_service.get_or_create_job` resolves repeated submissions with the same
client `idempotency_key` to the *same* durable row — a repeated submission
never launches duplicate work. Keys are unique **per organisation**
(`uq_scan_jobs_org_idempotency_key`), so two tenants may independently use
the same key; a race between concurrent submissions is resolved by the
unique constraint (the loser re-reads the winner's row).

### Bounded retry policy
A retry is a **new durable job** (`retry_of_id` → the failed attempt);
terminal states stay absorbing — nothing is ever resurrected.

| Rule | Value |
| --- | --- |
| Retryable codes only | `spawn-failure`, `timeout`, `tool-version-unknown`, `worker-lost` |
| Never retried | `invalid-input`, `target-out-of-scope`, `profile-not-allowed`, `not-authorized`, `adapter-unregistered`, `tool-missing`, `tool-crashed`, `output-unsafe`, `output-unparseable`, `internal-error`, `cancelled` |
| Bound | `MAX_JOB_RETRIES = 2` per logical job (chain depth via `retry_of_id`) ⇒ at most 3 executions |
| Deadline | never copied to the retry; the adapter profile timeout still applies |
| Audit | the retry job's `job_transitions` history records `bounded retry of job <id>` |

`JobWorker` schedules the bounded retry automatically after a retryable
failure (`failed-with-retry`); `retry_job` is also callable directly.

### Cancellation
- `queued` (and any pre-dispatch state): `request_cancellation` transitions
  to `cancelled` immediately; stale queue entries become no-ops because the
  worker only claims `queued` jobs.
- `running`: sets `cancel_requested` (durable) and the caller signals
  `JobWorker.request_cancel(job_id)`, which sets the execution's cancel
  event; the adapter terminates its process group and returns a
  `cancelled` result which the worker maps to the terminal state.
  Cancellation of a running job is cooperative at the adapter's defined
  granularity — if the adapter finishes first, the job completes honestly.
- terminal jobs: rejected (absorbing).

### Deadlines and expiry
`deadline_at` is enforced twice by the worker: a deadline already passed
before execution ends the job `expired` (code `deadline-exceeded`); a
timeout that blows the absolute deadline during execution also ends it
`expired`. Timeouts from the adapter's own profile limit (deadline still in
the future) remain `failed`/`timeout` and are retryable.

### Cleanup
After **every** terminal path (completed, failed, expired, cancelled) the
worker releases the job's cancel event (`_release_cancel_event`), so no
per-execution state survives; adapter-level process groups and temp evidence
files are terminated/removed by the adapter contract (covered by the #15
suite). Orphaned `running` jobs from a dead worker are failed with
`worker-lost` at recovery time.

## Job APIs and audit trail (#20)

`server/jobs_api.py` (registered by `register_jobs(app)`, after the worker)
exposes the orchestration engine to the dashboard — org-isolated, behind the
Project 1 deny-by-default guard:

| Endpoint | Role | Purpose |
| --- | --- | --- |
| `POST /api/jobs` | operator+ | Validate (dry-run), persist, authorise, queue, submit — idempotent via `idempotency_key` (replays return the same job, HTTP 200, no duplicate dispatch) |
| `GET /api/jobs` | viewer+ | Org-scoped, newest-first list; `limit`/`offset`/`status` filters |
| `GET /api/jobs/<id>` | viewer+ | Full status incl. the validated `iot.tool-result/1` document and evidence references |
| `GET /api/jobs/<id>/history` | viewer+ | The append-only `job_transitions` audit trail — every lifecycle change with actor, reason and detail |
| `POST /api/jobs/<id>/cancel` | operator+ | Immediate for queued, cooperative cancel-event interrupt for running |
| `POST /api/jobs/<id>/retry` | operator+ | Bounded, retryable-only retry (409 otherwise) |

Audit split: **lifecycle transitions** live in `job_transitions` (written in
the same transaction as each status change, #17); **API-level actions**
(`job.create`, `job.deduplicated`, `job.create_rejected`, `job.cancel`,
`job.cancel_rejected`, `job.retry`, `job.retry_rejected`) are appended to the
Project 1 `AuditEvent` trail.

Failure reporting invariants: status is serialized verbatim (a failed job
can never look successful), `failure_code` comes from the closed vocabulary,
`failure_reason` is bounded and control-character-free, and evidence
references carry digests/sizes only — raw tool output is never embedded.

The parent-issue end-to-end acceptance (authorised discovery against a
controlled lab target) is exercised by
`tests/test_jobs_api.py::test_end_to_end_authorised_discovery_on_lab_target`
through the real API surface with the stub nmap binary.

## What comes next

Sensor milestone (next project phase): secure remote sensor registration,
mTLS communication, and remote job dispatch — deliberately out of scope for
Project 3, which delivers the orchestration engine foundation and a single
local worker.
