# Contributing to IOT_Scanner

Thanks for helping build the IoT Defense Grid. These rules keep one canonical
application path, a truthful README, and a secrets-clean history. They are not
optional.

## 0. Ground rules

1. **Canonical path only.** Backend work goes in `server/` (Flask + Flask-SocketIO +
   prisma-client-py → MySQL today; migration targets in
   [ADR 0001](docs/adr/0001-canonical-stack.md)). Frontend work goes in `client/`
   (Next.js App Router). `Flask_server/` is **frozen** — read-only reference, no new
   commits except deletion when the retirement plan executes.
2. **Respect the sequential issue gates.** The
   [`sequential-issue-gates`](.github/workflows/sequential-issue-gates.yml) workflow
   labels issues `blocked` / `ready`. Never start an issue labeled `blocked`; child
   issues unlock in order. Parent phases close only after all their children close.
3. **Truthful documentation.** The README separates *implemented*, *simulated*, and
   *planned* capabilities. Never describe simulated behavior as production-ready. If
   you add, move, or retire files, update [docs/INVENTORY.md](docs/INVENTORY.md).

## 1. Branches and commits

- One concern per branch. Prefix by type: `feat/`, `fix/`, `docs/`, `test/`,
  `ci/`, `security/`.
- Branch from the current `main`; keep the diff minimal and reviewable.
- Commit subjects use the same prefixes, imperative mood, ≤ 72 chars, e.g.:
  `fix(server): env-driven config, entrypoint order, graceful scanners`.
- Body lines should explain *why*, not restate the diff.

## 2. Pull requests

- **Small and single-purpose.** A PR that mixes security changes with unrelated
  refactors will be split.
- The body must state: what changed, why, and how it was verified (commands +
  results).
- Use closing keywords so the issue lifecycle stays automatic:
  `Closes #9` / `Closes #10` — one line per issue. Sub-issues first, parent last.
- **CI must be green** before merge. Required jobs from
  [ci.yml](.github/workflows/ci.yml):
  - `server-tests` — `pytest tests/ -v` (after `prisma generate`)
  - `client-build` — `npm ci`, `npm run lint` (0 errors), `npm run build`
- Merge method: merge commit (keeps per-concern history).
- Delete the branch after merge.

## 3. Local development and tests

```bash
# Backend (canonical)
python3 -m venv .venv && source .venv/bin/activate
pip install -r server/requirements.txt -r server/requirements-dev.txt
cp server/.env.example server/.env          # then fill in local values
cd server && prisma generate && python -m pytest tests/ -v

# Frontend
cd client && npm ci && npm run lint && npm run build
```

New backend behavior needs a test in `server/tests/`. The hygiene test
(`test_repo_hygiene.py`) scans the tree for leaked credentials and unsafe
defaults — if it fails, the leak is real; fix the source, never the assertion.

## 4. Security rules (hard)

1. **Never commit secrets.** Real credentials live only in `server/.env`
   (gitignored). `.env.example` carries `CHANGE_ME` placeholders, never values.
2. **A leaked secret is burned the moment it is pushed.** Rotation happens
   *before* any cleanup, because deleting a file does not remove it from history.
   Procedure: [docs/SECURITY_AUDIT.md §3](docs/SECURITY_AUDIT.md).
3. No new `debug=True`, `CORS *` wildcard, or `shell=True` in canonical code.
   Configuration comes from environment variables with safe production defaults.
4. Report vulnerabilities privately to the repository owner first; do not open a
   public issue until a fix is merged or the owner agrees.

## 5. Definition of done

- [ ] Tests pass locally and in CI (backend + frontend jobs).
- [ ] README/docs updated; implemented vs simulated is still truthful.
- [ ] `docs/INVENTORY.md` reflects any file additions/moves.
- [ ] No secrets in the diff; no unsafe defaults introduced.
- [ ] Closing keywords link every addressed issue; children close before parents.
