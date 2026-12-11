# Security & Configuration Audit — Project 0 (sub-issue #7)

> Parent: #1 · Sub-issue: #7 · Audit date: 2026-12-11
>
> Principle applied (from issue #7 and parent #1): *rotate any real exposed credentials;
> do not assume deleting a file removes leaked secrets.* Removing `server/.env` from git
> only stops **future** commits — the credential below remains recoverable from every
> historical commit that contains it.

## 1. Secrets / configuration inventory

| # | Finding | Location | Severity | Disposition in this PR |
| --- | --- | --- | --- | --- |
| 1 | **Live-looking MySQL credentials committed to git**: `DATABASE_URL="mysql://<user>:<redacted-password>@localhost:3306/iot_defense"` — real username + real-format password in plaintext | `server/.env` (tracked file) | **Critical** | File untracked (`git rm --cached`), `.gitignore` now blocks `.env*`; **rotation required by owner** (§3) |
| 2 | **Weak default secret key** `SECRET_KEY=<committed weak literal, redacted here>` burned into history | `server/.env` | High | Value is burned → rotation required; app now **fails fast in production** if `SECRET_KEY` is unset |
| 3 | Fallback secret literal `"secret!"` in code | `server/app.py` (config) | High | Replaced: env-only in production, clearly-labelled dev-only fallback otherwise |
| 4 | CORS wide open: `origins: "*"` + `supports_credentials=True` on all routes (HTTP **and** Socket.IO) | `server/app.py` | High | Now driven by `CORS_ORIGINS` env var, default `http://localhost:3000` (credentials + wildcard origins is an unsafe browser combination) |
| 5 | Debug mode always on: `socketio.run(app, debug=True, ...)` | `server/app.py` | High (prod) | Gated behind `FLASK_DEBUG=1` **and** disabled outright when `FLASK_ENV=production` |
| 6 | Server binds `0.0.0.0:5001` unconditionally | `server/app.py` | Medium | Kept (container/realtime deployments need it) but documented; note: it is the Socket.IO origin contract for the client |
| 7 | Hardcoded backend URL `http://localhost:5001` in 3 client pages | `client/app/page.tsx`, `logs/page.tsx`, `firewall/page.tsx` | Low (portability) | Documented; follow-up: `NEXT_PUBLIC_API_BASE` wiring (out of Phase-0 scope, behavior-preserving) |
| 8 | `sudo pfctl` / `sudo`-dependent scanner paths | `firewall_manager.py`, `start_realtime.sh` | Accepted by design (local security tool) | Documented honestly in INVENTORY §4; not a web-facing exposure |
| 9 | No secret-scanning / hygiene test | — | Medium | Added regression test `server/tests/test_repo_hygiene.py` that fails CI if the leaked strings reappear in any tracked file |

## 2. What was changed in this PR

1. `server/.env` removed from the git index (file remains on disk locally).
2. Root `.gitignore` extended: `.env` / `.env.*` ignored, `!.env.example` un-ignored.
3. `server/.env.example` added — documented, placeholder-only template (placeholders are
   enforced by a hygiene test so real values can never sneak into the example file).
4. `server/app.py` configuration hardened (env-driven `SECRET_KEY`, `CORS_ORIGINS`,
   `FLASK_DEBUG`, fail-fast in production).
5. Baseline CI (`.github/workflows/ci.yml`) runs the hygiene tests on every push/PR.

## 3. Required owner actions (cannot be done from a PR)

### 3.1 Rotate the exposed MySQL credential — do this first

The password inside the old `server/.env` must be treated as **public**. Rotate it on
every MySQL instance it may ever have been used against:

```sql
-- As MySQL root, on each MySQL 8.x server that had this account:
ALTER USER 'affan'@'localhost' IDENTIFIED BY '<NEW-STRONG-PASSWORD>';
FLUSH PRIVILEGES;
```

Then update the new `DATABASE_URL` **only** in your local `server/.env` (URL-encode
special characters, e.g. `@` → `%40`). If this DB is reachable beyond localhost, treat
device/log data as potentially exposed and review access logs.

Also rotate anything else that shared the value (the weak committed `SECRET_KEY`
literal is burned — generate a new one: `python3 -c "import secrets; print(secrets.token_hex(32))"`).

### 3.2 Purge the secret from git history

> **STATUS — EXECUTED 2026-12-12.** `server/.env` was purged from the entire
> history of `main` and `docs/defense-grid-distributed-architecture` with
> `git filter-repo` and force-pushed. Verification on a fresh clone:
> `git log --all --oneline -- server/.env` → **0 commits**. All commit SHAs
> changed — every existing clone must be re-cloned. GitHub may still serve
> orphaned pre-rewrite commits by direct SHA for some time (§3.3); treat the
> old values as burned regardless. Credential rotation (§3.1) remains an
> owner action.

`git rm --cached` does **not** rewrite history. The credential stays recoverable from
history unless the owner rewrites it. Preferred modern tool (`git filter-repo`), run from
a **fresh clone** after all branches are merged and collaborators are notified:

```bash
# 1. Install the tool
pip install git-filter-repo

# 2. Fresh mirror clone
git clone --mirror https://github.com/affan80/IOT_Scanner.git IOT_Scanner_history.git
cd IOT_Scanner_history.git

# 3. Remove server/.env from ALL history
git filter-repo --path server/.env --invert-paths

# 4. Force-push the rewritten history
git push --force --all
git push --force --tags

# 5. Notify collaborators: every clone must be re-cloned (old clones resurrect the secret)
```

Alternative: BFG Repo-Cleaner (`bfg --delete-files server.env IOT_Scanner_history.git` —
note BFG matches `server/.env` as `server.env`). After the rewrite, verify with:

```bash
git log --all --oneline -- server/.env          # must return nothing
```

### 3.3 GitHub-side follow-ups

- Contact GitHub Support to purge cached PR/fork views only if the repo was ever public
  with the secret (it was — history is public).
- Confirm secret-scanning is enabled for the repo (Settings → Code security).

## 4. Production configuration checklist (goes live with the app)

| Setting | Required production value |
| --- | --- |
| `FLASK_ENV` | `production` (makes missing `SECRET_KEY` fatal, debug off) |
| `SECRET_KEY` | long random value, injected via secret manager — never a file in git |
| `CORS_ORIGINS` | explicit dashboard origin(s), comma-separated; never `*` with credentials |
| `FLASK_DEBUG` | unset / `0` |
| `DATABASE_URL` | rotated credential (§3.1), least-privilege MySQL user |

## 5. Acceptance criteria check (sub-issue #7)

- [x] Secret/configuration inventory completed — §1
- [ ] Real exposed credentials rotated — **owner action required** (§3.1); PR-side work is complete
- [x] History purge of `server/.env` — **done 2026-12-12** (§3.2 status note); re-clone required for all existing clones
- [x] Safe example environment file and configuration validation added — `server/.env.example` + `tests/test_repo_hygiene.py`
- [x] Debug and permissive defaults are not used in production — §2.4, §4
