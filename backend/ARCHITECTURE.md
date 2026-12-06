# Backend Architecture — AI Scam Shield

## 1. Layered Design

```text
backend/
├── alembic.ini                 # Alembic config (path_separator=os, version_path_separator=os)
├── alembic/
│   ├── env.py                  # Online/offline SQLAlchemy metadata & SQLite batch migration support
│   └── versions/
│       ├── 20261206_0001_initial_schema.py  # Core tables: users, user_preferences, scans, notifications
│       └── 20261206_0002_auth_hardening.py  # User auth columns + refresh_tokens table
└── app/
    ├── main.py                 # FastAPI lifespan, strict CORS allowlist, security & no-store headers, /api & /api/v1
    ├── config.py               # Pydantic Settings + production fail-fast validators
    ├── database.py             # SQLAlchemy 2 engine (SQLite + PostgreSQL), PRAGMA foreign_keys=ON, Alembic runner, demo seed
    ├── models.py               # ORM models: User, UserPreference, Scan, Notification, RefreshToken
    ├── schemas.py              # Pydantic v2 schemas (extra="forbid" on auth/settings inputs)
    ├── api/
    │   ├── deps.py             # get_current_active_user (Bearer JWT + token_version + is_demo guard), trusted-proxy rate limiters
    │   ├── auth.py             # /auth/{register,login,demo,refresh,logout,me} + DELETE /auth/me & background retention cleanup
    │   ├── scans.py            # User-isolated scan endpoints, SQL wildcard-safe search, read-only demo seeds, CSV/JSON exports
    │   ├── dashboard.py        # User-isolated KPIs & risk breakdown + Demo separation
    │   ├── notifications.py    # User-isolated alerts
    │   ├── settings.py         # User-isolated preferences
    │   ├── safety.py           # Public Safety Centre guides & emergency recovery
    │   └── health.py           # Public health & Gemini availability telemetry
    ├── security/
    │   ├── auth_security.py    # Argon2id hashing, HS256 JWT issue/verify, refresh rotation & family revocation, Origin/CSRF, token cleanup
    │   ├── ssrf_blocker.py     # URL scheme, backslash/non-canonical IP, private/reserved IP blocking & DNS resolution checks
    │   ├── input_validation.py # Input caps, PII/OTP/card/password/token redaction, URL defanging, CSV neutralization
    │   └── rate_limiter.py     # Sliding-window rate limiter (Redis Lua multi-worker / bounded in-memory) + trusted proxy IP extraction
    ├── services/               # Deterministic scanners, IP-pinned URL inspector, Gemini AI engine, risk guardrails, safety content, export
    └── utils/                  # PII-safe structured logging
```

---

## 2. Authentication & Session Security Architecture

1. **Password Security (`argon2-cffi`):**
   - Passwords hashed with Argon2id (`time_cost=3`, `memory_cost=65536`, `parallelism=4`, `hash_len=32`, `salt_len=16`).
   - Unknown/demo/inactive accounts run verification against a precomputed dummy Argon2id hash (`_DUMMY_ARGON2_HASH`) to equalize timing and prevent user enumeration.
2. **Dual-Token Lifecycle (In-Memory Access JWT + Rotating `HttpOnly` Refresh Cookie):**
   - **Access JWT (`15m`, HS256):** Signed with `iss`, `aud`, `iat`, `nbf`, `exp`, `jti`, `type="access"`, `tv` (`users.token_version`), and `is_demo`. Algorithm header must strictly equal `HS256` (`alg=none` and algorithm substitution blocked). Never persisted in `localStorage` or `sessionStorage`.
   - **Refresh Token (`refresh_tokens` table):** Cryptographically random 48-byte token hashed with SHA-256 before persistence, bound to a `family_id`, and stored in `scam_shield_refresh` (`HttpOnly`, `Path=/api`, `SameSite=Lax`, `Secure=COOKIE_SECURE`).
   - **Rotation & Reuse Detection:** Every `/api/auth/refresh` marks the consumed row `revoked_at` and sets `replaced_by_id` to a new row in the same `family_id`. Replaying a revoked token revokes **all** tokens sharing that `family_id` and bumps `users.token_version` (`401 SESSION_REVOKED`).
   - **Logout & Account Deletion Revocation:** Logout revokes the refresh family, increments `users.token_version`, and clears cookies; `DELETE /api/auth/me` requires current password confirmation and cascades deletion across `user_preferences`, `scans`, `notifications`, and `refresh_tokens` (blocked for Demo accounts).
   - **Non-Blocking Retention Cleanup:** `cleanup_expired_auth_records()` removes expired/stale-revoked `refresh_tokens` (`REFRESH_TOKEN_RETENTION_DAYS=30`) and expired ephemeral demo users (`DEMO_SESSION_RETENTION_HOURS=24`) at startup and via throttled `BackgroundTasks` while keeping active tokens untouched.
3. **CSRF, CORS & SPA Content Security Policy:**
   - `Origin`/`Referer` allowlist and `Sec-Fetch-Site: cross-site` guards protect all `/auth/*` state-changing routes; double-submit CSRF (`scam_shield_csrf` + `X-CSRF-Token`) protects `/auth/refresh`, cookie-bearing `/auth/logout`, and `/auth/me` deletion.
   - SPA production builds disallow inline scripts (`script-src 'self'`) via `frontend/deploy/nginx.security.conf` and `frontend/vite.config.ts` `preview.headers`.

---

## 3. Multi-User Data Isolation & Demo Separation

- **Authorization Dependency (`deps.get_current_active_user`):** Every private route depends on `get_current_active_user`, verifying JWT signature/claims, active status (`is_active`), `token_version` match, and `bool(user.is_demo) == claim_is_demo`.
- **Ownership Scoping (IDOR Prevention):** Queries across `scans.py`, `dashboard.py`, `notifications.py`, and `settings.py` filter strictly by `(model.user_id == current_user.id)` and `(model.is_demo == current_user.is_demo)`. Missing or foreign scan/notification IDs consistently return `404`.
- **Per-Session Ephemeral Demo Mode (`Alex Morgan`):** Calling `POST /api/auth/demo` provisions an isolated ephemeral demo user seeded with read-only sample scans (`DELETE` on `is_demo=True` samples returns `403 DEMO_SAMPLE_READONLY`). Demo visitors never share scans or settings changes with each other or access real users' data.

---

## 4. Database Schema & Alembic Migration Lifecycle

Five SQLAlchemy tables work on SQLite locally (`render_as_batch=True` in Alembic) and PostgreSQL via `DATABASE_URL`:
- `users`: profile, normalized `email`, Argon2id `password_hash`, `role`, `is_active`, `is_demo`, `token_version`, `failed_login_attempts`, `locked_until`, `last_login_at`.
- `user_preferences`: `save_scan_history`, `store_redacted_only`, `real_time_alerts`.
- `scans`: redacted `source_preview` (max 160 chars), SHA-256 `content_hash`, scores, signals, recommendations, stage trace, `is_demo`.
- `notifications`: user-scoped alerts (`is_demo`, `is_read`).
- `refresh_tokens`: `user_id`, `family_id`, SHA-256 `token_hash`, `is_demo`, `expires_at`, `revoked_at`, `replaced_by_id`.

`database.run_alembic_upgrade()` checks existing tables before upgrading: if a legacy v1 SQLite/Postgres database has `users` without `alembic_version`, it stamps `20261206_0001` first and then applies `20261206_0002` cleanly, preserving existing scan records. On PostgreSQL, `pg_advisory_lock` serializes concurrent worker migrations.

### Data Retention & Forensic Email Metadata Policy
- **Raw Body Exclusion:** Full SMS, chat, and email bodies are never stored in `scans` or passed unredacted to Gemini when `storeRedactedOnly=True` (`OTP`, card numbers, passwords/tokens, and phone numbers are masked via `redact_sensitive_text()`).
- **Email Forensics Retention:** Parsed `senderAddress`, `replyToAddress`, `displayNameSpoofed`, and `authHeaderFailed` flags are intentionally retained inside `scans.technical_metadata_json` so users can inspect spoofing/Reply-To mismatches in Scan History details without retaining full email bodies. Users can disable persistence (`saveScanHistory=False`) or erase all account data anytime via `DELETE /api/auth/me`.
- **Redis TLS & Authentication:** Single-worker local setups default cleanly to bounded in-memory sliding windows (`RATE_LIMIT_BACKEND=auto`); multi-worker production (`UVICORN_WORKERS > 1`) requires `RATE_LIMIT_BACKEND=redis` with authenticated TLS `rediss://:password@host:6380/0`, failing closed (`503`) if Redis is unreachable rather than silently disabling auth limits.

---

## 5. Three-Stage Hybrid Detection & SSRF Guardrails

1. **Stage 1 — Deterministic Rule Engine (`message_scanner.py`, `url_inspector.py`, `email_analyzer.py`)**
2. **Stage 2 — Technical Verification (`ssrf_blocker.py`, `url_inspector.py`)**: Validates HTTP/HTTPS schemes, blocks private/loopback/link-local/CGNAT/reserved IP ranges, pins resolved public IPs at request time (`sni_hostname` + `Host` header to defeat DNS rebinding), caps redirects (`<= 4`) and response size (`<= 64 KB`), and re-validates every redirect target. Unreachable/failing hosts default to `verificationStatus: "unverified"` (`never SAFE`).
3. **Stage 3 — Google Gemini AI & Guardrails (`ai_engine.py`, `risk_engine.py`)**: Wraps untrusted input in `<UNTRUSTED_SCAN_INPUT>` tags, validates strict JSON (`GeminiStructuredVerdict`), degrades cleanly when unavailable, and prevents AI downgrade of deterministic `HIGH RISK` verdicts (`>= 70`).
