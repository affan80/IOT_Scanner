# ADR 0001 — Canonical backend, frontend, and database

- **Status:** Accepted (Project 0, sub-issue #6; parent #1)
- **Date:** 2026-12-11
- **Context source:** file-backed inventory in [`docs/INVENTORY.md`](../INVENTORY.md)

## Context

The repository contains **two parallel Flask backends** and one frontend:

1. `server/` — Flask + Flask-SocketIO (eventlet) + prisma-client-py → MySQL. Realtime
   Socket.IO contract matches the Next.js client exactly (`new_log`, `traffic_data`,
   `scan_complete`, `new_device_discovered`, `tools_update` events; `/api/*` REST).
2. `Flask_server/` — older self-contained Flask app (11 modules incl. redundant scanner
   variants, URL scanner, vulnerability assessor). No canonical-path file imports it; its
   REST surface differs from what the client calls.

The frontend (`client/`, Next.js App Router) talks **only** to the `server/` contract.
Target architecture (issue #1) is a central management platform with distributed local
security sensors — one clear application path must exist before that work starts.

Additional constraints observed in the code:

- prisma-client-py is **discontinued upstream** (RobertCraigie/prisma-client-py #1073:
  "This project has been discontinued…" as of November 2025). Long-term ORM viability is
  therefore time-boxed.
- `eventlet` (the current Socket.IO async mode) is deprecated upstream; Flask-SocketIO's
  current docs recommend gevent or plain threading for new deployments.
- `WirelessScanner`, `BluetoothScanner`, and `FirewallManager` are macOS-only
  (`airport`, `system_profiler`, `pfctl`) yet are branded as Kismet/BlueHydra/ufw-style
  features in UI copy — a truthfulness problem independent of stack choice.

## Decision

| Layer | Decision | Rationale |
| --- | --- | --- |
| **Backend** | **`server/` is canonical.** `Flask_server/` is frozen now and retired after a capability audit (see Migration map). | Only `server/` implements the realtime contract the client depends on; `Flask_server/` duplicates ~70% of its concerns at lower quality; maintaining two backends doubles security surface and violates issue #1's "one clear application path". |
| **Frontend** | **`client/` (Next.js 16, App Router) is canonical** — no alternative implementation exists. | Single implementation; already wired to Socket.IO; Tailwind 4 + React 19 stack is current. |
| **Database** | **MySQL 8.x stays the persistence engine** (schema in `server/prisma/schema.prisma`). | Only persistence ever wired to real data; schema is small (3 models); zero data migration needed. |
| **ORM / data access** | **Short term:** keep prisma-client-py, pinned. **Next phase:** migrate `server/database.py` call sites to **SQLAlchemy 2.0** (async engine) against the same MySQL schema. | prisma-client-py is discontinued → cannot be a long-term dependency; SQLAlchemy 2.0 is the maintained, typed, async-capable standard for Flask+Python; MySQL engine unchanged so migration is code-only (no data migration). |
| **Async mode** | **Short term:** keep eventlet (pinned) to avoid behavioral change in Phase 0. **Next phase:** move to `threading` or `gevent` mode and delete the monkey-patch + background-loop bridge in `database.py`. | Eventlet is deprecated and complicates test processes (`monkey_patch()` at import time). Changing it mid-cleanup would risk realtime regressions without tests — defer to a dedicated, tested change. |
| **Runtime entrypoints** | Backend: `sudo bash server/start_realtime.sh` (root needed for Scapy/Nmap) or `python app.py` inside `server/venv`. Frontend: `cd client && npm run dev/build/start`. Repo root: `bash start.sh` (bootstrap only). | Verified working paths; everything else (root `Procfile`, `.railpack`, Railpack docs) is deployment-era residue, disposition below. |

### Rejected alternatives

1. **Make `Flask_server/` canonical, retire `server/`.** Rejected: it lacks the Socket.IO
   contract the client already uses; migration cost would be a frontend rewrite; its
   extra capabilities (URL scanner, vulnerability assessor) can be ported selectively.
2. **Keep both backends permanently** ("different tools"). Rejected: issue #1 explicitly
   forbids an undocumented parallel source of truth; both write device data with
   different schemas → split-brain state.
3. **Swap MySQL for PostgreSQL now.** Rejected: zero functional pressure, adds a data
   migration to a cleanup phase; MySQL 8.4 LTS is fully supported. Revisit only if the
   Defense Grid control plane needs features MySQL lacks.
4. **Migrate prisma-client-py → SQLModel / raw asyncmy.** Rejected: SQLAlchemy 2.0 has
   the strongest maintenance signal, typing, and Flask ecosystem integration of the
   candidates.
5. **Docker-first monorepo restructure in Phase 0.** Rejected: broad file moves without a
   verified migration plan are an explicit non-goal of issue #1.

## Data ownership and migration risks

| Risk | Assessment | Mitigation |
| --- | --- | --- |
| Two backends writing divergent device data | Real but historical — `Flask_server/` used a different DB config path; canonical DB is `iot_defense` per `server/.env` convention | After freeze, point any new work exclusively at `server/`; verify `Flask_server/` is not running anywhere before retirement |
| prisma-client-py engine download breaks fresh installs | Medium — upstream discontinued; binaries still downloadable | Pin `prisma==0.15.0` now; SQLAlchemy migration is the permanent fix (tracked as follow-up) |
| ORM swap touching every DB call site | Medium — `run_async(db.<model>.<op>())` appears throughout `app.py` | SQLAlchemy models mirror the 3 Prisma models 1:1; keep the thin `run_async` bridge signature so call sites change mechanically |
| Eventlet → gevent/threading switch | Medium — monkey-patch order and socket behavior change | Dedicated change with Socket.IO integration test before merge; not part of Phase 0 |
| macOS-only scanner modules retired | Low — they are silent no-ops on Linux | Honest labeling now (INVENTORY §4, README); Linux-native wireless/BT discovery is Phase-2 sensor work |

## Migration / deprecation map (executed after this PR)

| Item | Disposition | When |
| --- | --- | --- |
| `server/.env` (tracked) | Untracked now; history purge by owner (see `docs/SECURITY_AUDIT.md`) | This PR + owner action |
| `server/scanner_old.py`, `server/advanced_monitoring.py` | Delete (dead code, zero imports) | Phase 0 cleanup PR |
| `client/tailwind-animation-fragment.txt`, `client/app/middleware.ts` | Delete (stray/no-op) | Phase 0 cleanup PR |
| Root narrative docs (10 files listed in INVENTORY §3.4) | Fold unique content into `docs/`, then delete | Phase 0 cleanup PR |
| `Procfile`, `.railpack`, `runtime.txt` (root) | Remove once a documented deploy path (Docker Compose or PaaS) replaces Railpack | Phase 2 |
| `Flask_server/` (whole tree) | Freeze now → capability audit of `url_scanner.py`, `vulnerability_assessor.py`, `device_fingerprint.py` → port wanted features → `git rm -r Flask_server/` | Phase 2 (dedicated issue) |
| prisma-client-py → SQLAlchemy 2.0 | Code-only migration, same MySQL schema | Phase 1 (before sensor work) |
| eventlet → threading/gevent async mode | Tested switch, delete `EVENT_LOOP_FIX.md` afterwards | Phase 1 |

## Consequences

**Positive:** one application path; a truthful capability story; a maintained ORM path;
unblocked Defense Grid phases (the gate workflow's Phase 1+ chains).

**Negative / follow-ups created:** SQLAlchemy + async-mode migrations are real work
(tracked as follow-up issues via the ADR's migration map); short-term we still carry the
deprecated prisma-client-py and eventlet dependencies, now pinned and time-boxed.

## Acceptance criteria check (sub-issue #6)

- [x] Decision record documents chosen stack and rejected alternatives — this document
- [x] Data ownership and migration risks are documented — §Data ownership
- [x] No parallel backend remains an undocumented source of truth — `Flask_server/` disposition is explicit (freeze → audit → port → retire)
