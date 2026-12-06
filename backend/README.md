# AI Scam Shield — Backend API

**Project:** AI Scam Shield — Detect, Explain & Prevent Digital Scams  
**Stack:** Python 3.11+ · FastAPI · Pydantic v2 · SQLAlchemy 2 · Alembic · Argon2id (`argon2-cffi`) · PyJWT (HS256) · HTTPX · Google Gemini (`google-genai`) · Pytest

---

## Features Implemented
- **Hardened Multi-User Authentication & Session Lifecycle:**
  - `POST /api/auth/register` — Argon2id (`argon2-cffi`, time_cost=3, memory=64 MiB) password hashing, strong password policy enforcement, and mass-assignment protection (`ConfigDict(extra="forbid")`).
  - `POST /api/auth/login` — Timing-equalized Argon2id verification, generic `401` credential errors (blocks password login on demo accounts and avoids disclosing lockout status), per-IP + per-account throttling, and 5-failure lockout protection.
  - `POST /api/auth/refresh` — Single-use rotating refresh tokens stored SHA-256 hashed in `refresh_tokens` inside an `HttpOnly` cookie (`scam_shield_refresh`, `Path=/api`), with full refresh-family + `token_version` revocation on token reuse and double-submit CSRF (`scam_shield_csrf` + `X-CSRF-Token`) + `Origin`/`Referer`/`Sec-Fetch-Site` checks.
  - `POST /api/auth/logout` & `DELETE /api/auth/me` — Session revocation (`token_version` bump + cookie clear) and password-confirmed permanent account deletion with full cascade removal (protected against Demo account deletion).
  - `POST /api/auth/demo` & `GET /api/auth/me` — Ephemeral per-session isolated Demo Mode workspaces (`Alex Morgan`, read-only seeded sample rows) and current-user profile introspection.
- **Distributed Rate Limiting & Trusted Proxies:** Optional Redis-backed sliding-window Lua limiter (`RATE_LIMIT_BACKEND=redis` + `REDIS_URL`) for multi-worker deployments with safe single-process in-memory fallback and explicit `TRUSTED_PROXY_CIDRS` right-most untrusted-hop `X-Forwarded-For` resolution.
- **Strict Per-User Data Isolation (IDOR Protection):**
  - All scans, dashboard KPIs, notifications, exports, and preferences filter strictly by `user_id == current_user.id` and `is_demo == current_user.is_demo`. Real users never see seeded demo rows even if `?include_demo=true` is passed.
- **Three Scam Scanners & Hybrid 3-Stage Engine:**
  - `POST /api/scans/message`, `POST /api/scans/website`, `POST /api/scans/email` — Deterministic rule engine + SSRF-hardened DNS/IP-pinned HTTP verification + optional Google Gemini AI (`gemini-2.5-flash`) with prompt-injection boundaries (`<UNTRUSTED_SCAN_INPUT>`) and clean rule-based fallback (`aiStatus: "unavailable"` / `"failed"`).
- **Controlled Alembic Migrations (SQLite & PostgreSQL):**
  - Versioned schema revisions (`20261206_0001` initial tables -> `20261206_0002` auth hardening columns & `refresh_tokens`), safe automatic stamping for pre-Alembic v1 databases, and full downgrade support.

---

## Windows PowerShell Setup Guide (Local Development)

### 1. Open the Backend Folder & Check Python (3.11+ Required)
```powershell
cd "D:\ai sheild\backend"
python --version
```

### 2. Create & Activate Virtual Environment
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```
If Windows blocks script execution:
```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process
.\.venv\Scripts\Activate.ps1
```

### 3. Install Dependencies
```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Create `.env` from `.env.example` & Generate Secrets
```powershell
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
```
Open `.env` and configure:
- `JWT_SECRET_KEY`: Paste the generated 64-character random value (mandatory `>= 32` chars when `APP_ENV=production`).
- `CORS_ORIGINS`: Strict comma-separated origins (default `http://localhost:8443,http://127.0.0.1:8443,http://localhost:5173`). Wildcard `*` is rejected.
- `COOKIE_SECURE`: `false` only on local HTTP (`127.0.0.1` / `localhost`); set `true` behind HTTPS in production.
- `AI_API_KEY`: Optional Google Gemini API key (leave blank to run cleanly in deterministic rule-based mode).

> **Important Local Cookie Tip:** Keep the frontend and backend on the **same hostname** during local development so browser `SameSite=Lax` refresh cookies (`scam_shield_refresh`) and double-submit CSRF cookies (`scam_shield_csrf`) work across page reloads — for example, open `http://127.0.0.1:8443/` when `VITE_API_BASE_URL=http://127.0.0.1:8000/api` (or `localhost` for both).

### 5. Database Migrations (Alembic)
FastAPI startup calls `init_db()`, which automatically runs `alembic upgrade head` (and safely stamps pre-Alembic v1 DBs at `20261206_0001` before upgrading to `20261206_0002` without losing demo/user data). To run or test migrations manually:
```powershell
# Upgrade to latest revision
alembic upgrade head

# Check current revision
alembic current

# Roll back Phase 3 auth migration safely (e.g. during rollback rehearsal)
alembic downgrade -1

# Re-apply latest revision
alembic upgrade head
```
*(For PostgreSQL in staging/production, set `DATABASE_URL=postgresql+psycopg://user:password@host:5432/scam_shield` and `DATABASE_SSL_MODE=require` or `verify-full` in `.env` — `psycopg[binary]` is included in `requirements.txt`.)*

### 6. Start the FastAPI Server & Vite Frontend (Local Dev)
Backend terminal:
```powershell
cd "D:\ai sheild\backend"
.\.venv\Scripts\Activate.ps1
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
Frontend terminal:
```powershell
cd "D:\ai sheild\frontend"
pnpm run dev
```
Then open `http://127.0.0.1:8443/` (matching `VITE_API_BASE_URL=http://127.0.0.1:8000/api`).

### 7. OpenAPI / Swagger Docs
- Swagger UI: `http://127.0.0.1:8000/docs`
- OpenAPI JSON: `http://127.0.0.1:8000/openapi.json`
- Health Check: `http://127.0.0.1:8000/api/health`

---

## Development vs. Production Security Checklist

| Setting / Behavior | Development (`APP_ENV=development`) | Production (`APP_ENV=production`) |
|---|---|---|
| `JWT_SECRET_KEY` | Ephemeral per-process fallback if unset | **Fail-fast required** (`>= 32` chars, placeholder rejected) |
| `COOKIE_SECURE` | `false` allowed on local HTTP | **Fail-fast required `true`** (HTTPS only) |
| `JWT_ALGORITHM` | Pinned to `HS256` | Pinned to `HS256` (non-`HS256` rejected at startup) |
| `CORS_ORIGINS` | `http://127.0.0.1:8443,http://localhost:8443` | Strict explicit HTTPS origins (`*` rejected) |
| `RATE_LIMIT_BACKEND` / Proxies | `auto` (safe single-process memory fallback); `TRUSTED_PROXY_CIDRS=""` | **`redis`** + `REDIS_URL` for multi-worker Uvicorn (or single-worker `--workers 1`); explicit `TRUSTED_PROXY_CIDRS` |
| Auth caching & CSP | `Cache-Control: no-store`, `Pragma: no-cache` on `/api/auth*` | Enforce [nginx.security.conf](file:///D:/ai%20sheild/frontend/deploy/nginx.security.conf) CSP + HSTS on SPA proxy |

---

## Running Automated & Security Tests

Run the full offline backend test suite (102 tests covering scanners, AI engine guardrails & PII redaction, SSRF/DNS rebinding mitigation, Argon2id/JWT/CSRF/refresh rotation, IDOR & per-session Demo isolation, account deletion, Redis/trusted-proxy rate limiting, CORS, and Alembic upgrades):
```powershell
cd "D:\ai sheild\backend"
.\.venv\Scripts\Activate.ps1
python -m pytest -v
```
Targeted security suites & dependency vulnerability scan:
```powershell
python -m pytest tests/test_auth.py tests/test_isolation_idor.py tests/test_security.py tests/test_security_hardening.py tests/test_adversarial_audit.py tests/test_phase41_production_readiness.py -v
pip install -r requirements-dev.txt
pip-audit -r requirements.txt
```
Frontend TypeScript, production bundle, and dependency audit (CSP enforced on `pnpm run preview`):
```powershell
cd "D:\ai sheild\frontend"
pnpm exec tsc --noEmit
pnpm run build
pnpm audit
```
