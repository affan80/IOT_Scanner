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
| `server/job_service.py` | `create_job`, `transition_job`, `get_job`, `job_history`, `attach_evidence`, `validate_job_args` |
| `server/tests/test_job_lifecycle.py` | Exhaustive state-machine unit tests (no DB) |
| `server/tests/test_job_models.py` | Persistence, audit, org isolation, restart-survival tests |

## What comes next

- **#18** — background queue + single local worker: consumes persisted
  `queued` jobs, revalidates authorisation at execution time, runs registered
  adapters, appends evidence references.
- **#19** — idempotency/deduplication via `idempotency_key`, bounded retries
  for retryable failure codes, deadlines via `deadline_at`, cancellation and
  safe cleanup.
- **#20** — job status/history REST APIs over `get_job`/`job_history` and the
  lifecycle audit trail.
