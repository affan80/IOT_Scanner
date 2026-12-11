# RBAC and Security Foundation (Project 1 — issues #9–#12)

Server-side security controls added to the canonical `server/` backend. All
enforcement happens server-side; the client is never trusted.

## Components

| File | Responsibility |
| --- | --- |
| `server/security_models.py` | SQLAlchemy 2.0 models: organisations, users, sessions, approved scopes, approvals, scan requests, append-only audit events |
| `server/security_api.py` | Auth endpoints, deny-by-default guard, role checks, scope validation, approval gates, rate limits, security headers, safe JSON errors, redaction |
| `server/tests/test_auth.py` | #9 acceptance: protected endpoints, session lifecycle, secret hygiene |
| `server/tests/test_rbac.py` | #10 acceptance: permission matrix, cross-org/IDOR denial |
| `server/tests/test_scope.py` | #11 acceptance: scope containment, fail-closed targets, approval gate |
| `server/tests/test_hardening.py` | #12 acceptance: rate limits, headers, safe errors, redaction, append-only audit |

## Roles and permission matrix

| Action | viewer | operator | admin |
| --- | --- | --- | --- |
| Read devices / logs / stats via API | yes | yes | yes |
| List approved scopes | yes | yes | yes |
| Request a scan (scope-validated) | no | yes | yes |
| Create / update / delete scopes | no | no | yes |
| Grant intrusive-scan approvals | no | no | yes |
| Create users / list users | no | no | yes |
| Read audit trail (`GET /api/audit`) | no | no | yes |

Anything not listed is denied. Role checks happen in server code
(`_require_role`); attempts are themselves audited (`authz.denied`).

## Authentication and sessions (#9)

- Passwords: werkzeug scrypt hashes (never plaintext, never logged).
- Sessions are **server-side and revocable**: the cookie holds a random token;
  only its SHA-256 hash is stored; logout revokes immediately; sessions expire
  after 12 h.
- Cookie: `iot_session`, `HttpOnly`, `SameSite=Lax`, `Secure` in production.
- Bootstrap: `POST /api/auth/bootstrap` creates the first organisation + admin
  **once** (409 afterwards) and does not open a session — log in explicitly.
- Rate limits: login 5 attempts / 5 min per IP+username (429 + audit); all API
  traffic 300 req / min per IP.

## Organisation isolation (#10)

Every org-scoped row carries `organisation_id` and every query filters by the
caller's org. Cross-org reads return the same "not found" as missing rows
(no existence leak) and cross-org writes are rejected. Deny by default: if
identity, org, scope, or permission cannot be established, the request fails.

## Approved scopes and scan authorisation (#11)

- Scopes store normalised CIDR/IP networks and the profiles they permit
  (`passive`, `active`, `intrusive`). Hostnames are rejected — targets must be
  explicit IPs/CIDRs.
- `POST /api/scans/requests` validates the target with `ipaddress.subnet_of()`
  against an active scope that permits the profile. Anything malformed,
  ambiguous, or outside every approved scope fails closed (400/403) and is
  audited (`scan.request_denied`).
- `intrusive` requests additionally require a live, unexpired `ScanApproval`
  granted by an admin (max TTL 168 h, justification recorded).

## Audit trail (#12)

Append-only: rows are only ever inserted — there is no update/delete path.
Actions emitted (also in `security_api.AUDIT_ACTIONS`):
`auth.bootstrap`, `auth.login`, `auth.login_failed`, `auth.logout`,
`auth.rate_limited`, `authz.denied`, `user.created`, `scope.created`,
`scope.updated`, `scope.deleted`, `scope.rejected`, `scope.approval_granted`,
`scan.request_accepted`, `scan.request_denied`.

Every record carries actor, organisation, action, target, redacted JSON detail,
source IP, UTC timestamp. Sensitive keys (`password`, `secret`, `token`,
`credential`, `authorization`, `cookie`) are stripped by `redact()` before
storage and before any API response.

## Error handling and headers (#12)

- All API errors return generic JSON (`{"error": "..."}`) — no stack traces or
  internals (verified by test with an intentionally raising route).
- Headers on API responses: `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store`.
- Cross-origin state-changing requests require an `Origin` on the allowlist
  (CSRF defence on top of `SameSite=Lax`).

## Production configuration

- `SECURITY_DATABASE_URL` (falls back to `DATABASE_URL`; `mysql://` is
  translated to `mysql+pymysql://`) — required in production, fatal otherwise.
- `FLASK_ENV=production` disables debug, forces `Secure` cookies, restricts
  CORS to explicit origins (see `docs/SECURITY_AUDIT.md §4`).

## Known limitations (truthful)

- The dashboard client (`client/`) does not yet render a login UI — server-side
  enforcement is active, so realtime/API access requires a session cookie until
  the client flow lands (next frontend task). Socket.IO connections are
  rejected without one (`handle_connect` returns `False`).
- The rate limiter is in-process (single node). A distributed backend (Redis)
  is the planned upgrade when the control plane is clustered.
- Legacy scanner endpoints are session-gated; retrofitting them to consume
  scope-validated `ScanRequest`s is the next backend task (issue #11 output →
  scanner job hand-off).
