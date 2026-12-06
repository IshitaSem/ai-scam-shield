# API Documentation & Full-Stack Integration Reference — AI Scam Shield

**Local Backend Base URL:** `http://127.0.0.1:8000` (or `http://localhost:8000`)  
**Primary API Prefix:** `/api` *(Compatibility alias also mounted at `/api/v1`)*  
**Interactive Docs:** `GET /docs` (Swagger UI) · `GET /openapi.json`

---

## 1. Authentication, Token & CSRF Contract

- **Access Token:** Short-lived **HS256 JWT** (`ACCESS_TOKEN_EXPIRE_MINUTES=15`), signed with `iss="ai-scam-shield"`, `aud="ai-scam-shield-web"`, `type="access"`, `tv` (`token_version`), and `is_demo` flag. Kept **strictly in React/API client memory** (never written to `localStorage` or `sessionStorage`).
- **Refresh Cookie (`scam_shield_refresh`):** Opaque 48-byte URL-safe token stored SHA-256 hashed in `refresh_tokens`; set `HttpOnly`, `SameSite=Lax` (configurable), `Secure=COOKIE_SECURE`, `Path=/api`. Rotates on every `/api/auth/refresh` call (`7` days for users, `1` day for demo). Replaying a revoked refresh token revokes its entire `family_id` and bumps `token_version`.
- **Origin & Double-Submit CSRF Protection:** `Origin` (or `Referer` origin fallback) allowlist validation + `Sec-Fetch-Site: cross-site` rejection enforced on `/api/auth/{register,login,demo,refresh,logout}` and `DELETE /api/auth/me`, paired with `scam_shield_csrf` + `X-CSRF-Token` (`hmac.compare_digest`) on cookie-authenticated endpoints.
- **Auth Rate Limits & Lockout:** `AUTH_RATE_LIMIT_PER_MIN=12` per-account + per-IP (`auth:login-ip`, trusted-proxy aware) throttling; 5 consecutive failed logins trigger a 5-minute lock returning timing-equalized generic `401 INVALID_CREDENTIALS` (preventing lockout enumeration).
- **Response Cache Control:** All `/api/auth*` and `/api/v1/auth*` responses include `Cache-Control: no-store` and `Pragma: no-cache`.

---

## 2. Error Response Format
All `4xx`/`5xx` errors return a structured `ErrorResponse` JSON envelope without stack traces or secret leaks:
```json
{
  "error": {
    "code": "UNAUTHORIZED",
    "message": "Authentication required.",
    "details": null,
    "requestId": "req_a1b2c3d4e5f6"
  }
}
```

---

## 3. Endpoints Reference

### A. Public Endpoints (No Bearer Token Required)
| Method & Path | Description | Key Parameters / Notes |
|---|---|---|
| `GET /` | Service info & health/docs links | Public metadata |
| `GET /api/health` | API, DB connectivity, and Gemini availability status | Returns `status`, `aiStatus`, `geminiConfigured`, `model`, `timestamp` |
| `GET /api/safety/articles` | List or keyword-search Safety Centre guides | `?q=` |
| `GET /api/safety/articles/{slug}` | Full educational safety article & checklist | Path `slug` |
| `GET /api/safety/emergency` | Step-by-step scam victim recovery & emergency helplines | — |

### B. Authentication & Session Lifecycle (`/api/auth/*`)
| Method & Path | Description | Request Body / Security Controls | Response / Cookies |
|---|---|---|---|
| `POST /api/auth/register` | Create real account (Argon2id password hash, default prefs, welcome notification) | `{ fullName, email, password }` (`extra="forbid"`, `8-128` chars w/ upper, lower, digit, special char; rejects demo email `409`) | `201 Created`: `{ accessToken, tokenType, expiresIn, csrfToken, user }` + sets cookies |
| `POST /api/auth/login` | Authenticate user (timing-equalized Argon2id check, lockout enforcement) | `{ email, password }` (`extra="forbid"`; demo account password login returns generic `401`) | `200 OK`: `AuthTokenResponse` + sets cookies |
| `POST /api/auth/demo` | Start ephemeral isolated Demo Mode session (`Alex Morgan`, 5 read-only sample scans) | Empty body; rate-limited + Origin/Sec-Fetch-Site protected; `403` if `DEMO_MODE_ENABLED=false` | `200 OK`: `AuthTokenResponse` (`user.isDemo=true`) + sets cookies |
| `POST /api/auth/refresh` | Rotate refresh cookie and mint fresh short-lived access JWT | Requires `scam_shield_refresh` cookie + matching `X-CSRF-Token` header & valid `Origin` | `200 OK`: `AuthTokenResponse` + rotated cookies; revokes family + bumps `token_version` on reuse |
| `POST /api/auth/logout` | Revoke refresh token family, increment `token_version`, clear cookies | Optional Bearer header; Origin checked + CSRF verified when refresh cookie is present | `200 OK`: `{ "loggedOut": true }` + deletes cookies |
| `GET /api/auth/me` | Return currently authenticated active user profile | Requires valid `Authorization: Bearer <accessToken>` | `200 OK`: `AuthUserResponse` |
| `DELETE /api/auth/me` | Permanently delete authenticated registered user and cascade all user data | Requires Bearer JWT + `{ "password": "..." }` (`extra="forbid"`); Demo accounts blocked (`403`) | `200 OK`: `{ "deleted": true }` + clears cookies |

### C. Protected User-Scoped Endpoints (Requires Valid Bearer JWT; Enforces `user_id` + `is_demo` Isolation)
| Method & Path | Description | Key Parameters / Body |
|---|---|---|
| `GET /api/dashboard/summary` | Private user KPIs, risk distribution, weekly tip, `recentScans`, separated `demoStats` | Real users always receive strictly their own `is_demo=False` data (`demoStats.demoRecordsCount == 0`) |
| `POST /api/scans/message` | Analyze SMS / WhatsApp / DM text | `{ "content": "...", "channelHint"?: "sms", "saveToHistory"?: true }` |
| `POST /api/scans/website` | SSRF-safe DNS/IP-pinned website inspection + lexical + AI | `{ "url": "https://...", "saveToHistory"?: true }` |
| `POST /api/scans/email` | Email spoofing, reply-to, header, link, and phishing scan | `{ "content": "...", "sender"?: "...", "subject"?: "...", "saveToHistory"?: true }` |
| `GET /api/scans` | Paginated, searchable, filterable history owned by current user | `?q=&type=all\|message\|website\|email&risk=all\|SAFE\|SUSPICIOUS\|HIGH%20RISK&include_demo=true\|false&page=1&limit=20` *(Real users cannot view demo scans)* |
| `GET /api/scans/export` | Export current user's filtered history as CSV (formula-safe) or JSON | `?format=csv\|json&q=&type=&risk=&include_demo=true\|false` |
| `GET /api/scans/{scan_id}` | Retrieve full `ScanResult` owned by current user (`404` on cross-user IDs) | Path `scan_id` |
| `DELETE /api/scans/{scan_id}` | Delete user-created scan owned by current user (`404` cross-user; `403` on seeded `isDemo` samples) | Path `scan_id` |
| `GET /api/notifications` | Notifications owned by current user + unread count | Filtered by `user_id == current_user.id` and `is_demo == current_user.is_demo` |
| `PATCH /api/notifications/{notification_id}/read` | Mark current user's notification read (`404` on cross-user IDs) | Path `notification_id` |
| `GET /api/settings` | Current user's profile and privacy/alert preferences | Scoped strictly to `current_user` |
| `PATCH /api/settings` | Update `saveScanHistory`, `storeRedactedOnly`, `realTimeAlerts`, `fullName` (`extra="forbid"`) | Partial JSON |

---

## 4. Full-Stack Frontend Integration Status (`frontend/src/*`)

Both Phase 2 (API wiring) and Phase 3 (Authentication & Isolation) are integrated while preserving the original AI Scam Shield UI/UX design:

- **HTTP Client & In-Memory Token Refresh (`frontend/src/services/api.ts`, `services/auth.ts`):**
  - Stores JWT `accessToken` strictly in memory, reads `scam_shield_csrf` cookie for `X-CSRF-Token`, attaches `Authorization: Bearer ...`, deduplicates concurrent `401` refreshes via a single shared `attemptTokenRefresh()` call to `/api/auth/refresh`, and triggers session expiration reset when refresh fails.
- **Auth Context & Protected App (`frontend/src/context/AuthContext.tsx`, `src/components/AuthScreen.tsx`, `src/main.tsx`, `src/App.tsx`):**
  - Attempts bootstrap restore via `/api/auth/refresh` on initial load.
  - Renders `AuthScreen` (matching navy/blue visual identity with Sign in, Create account, password strength indicators, visibility toggles, and `"Continue in Demo Mode (Alex Morgan)"`) when unauthenticated.
  - Resets all user-scoped state (dashboard, recent scans, active scan results, notifications, settings) immediately on sign out or user switch, disables Demo Mode toggles for real accounts, and displays clear Demo badges/banners exclusively in Demo Mode.
