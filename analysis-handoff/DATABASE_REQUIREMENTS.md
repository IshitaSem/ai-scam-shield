# Database Requirements — AI Scam Shield

> **STATUS: PROPOSED SCHEMA — NO DATABASE EXISTS YET.**  
> Based strictly on features visible in `frontend/src/App.tsx` and required backend workflows. Keep the schema minimal and avoid unnecessary tables.

---

## 1. Persistence Scope & Privacy Reconciliation

### What Needs to Be Persisted
1. **Scan Results & History (`scans`):** Every scan's channel (`message`, `website`, `email`), safe preview, risk score (`0–100`), risk level (`SAFE` / `SUSPICIOUS` / `HIGH RISK`), verification status, explanation, warning signals, recommendations, and timestamp — needed for `HistoryPage`, `Overview > Recent scans`, `StatCard` calculations, and viewing past scan reports.
2. **User Accounts (`users`):** Basic identity (`Alex Morgan` / `AM` / `Free protection` visible in `Sidebar` and `Header`) to scope scan history and preferences per user.
3. **User Preferences (`user_preferences`):** Privacy retention flags and notification toggles.
4. **Notifications (`notifications`, lightweight/optional):** Unread threat/system alerts for the Header bell button.
*(Note: Educational `safetyArticles` and emergency checklist can live in static backend JSON/markdown or an optional read-only table; no complex CMS schema is needed for a hackathon.)*

### Resolving the Frontend Privacy Disclaimer Conflict
`DedicatedScanner` (`src/App.tsx:241`) currently states:
> *"Your content is encrypted and never stored"*

Yet `HistoryList` (`src/App.tsx:15-21, 169-182`) displays prior scanned sources (`"Your parcel is waiting..."`, `"billing@netflix-support.co"`).

**Recommended Minimal Solution:**
- **Never store raw full message/email payloads in plaintext by default.**
- Persist only:
  - `source_preview` (truncated & PII-redacted label, max ~80 chars, e.g., domain host or masked subject snippet)
  - `content_hash` (SHA-256 hash for deduplication/caching without storing raw content)
  - AI verdict fields (`risk_score`, `risk_level`, `headline`, `explanation`, `signals_json`, `recommendations_json`)
- Add a **`save_scan_history`** preference (`true` by default for logged-in/demo users, or toggleable to `false` for ephemeral private scans) and update line 241 copy to: *"Encrypted in transit · Only redacted summaries saved to history (configurable in Settings)"*.

---

## 2. Minimal Relational Schema (PostgreSQL / SQLite Compatible)

### Table 1: `users`
| Column | Type | Constraints | Notes |
|---|---|---|---|
| `id` | `UUID` / `TEXT` | `PRIMARY KEY` | User identifier |
| `email` | `VARCHAR(255)` | `UNIQUE NOT NULL` | Login identifier |
| `password_hash` | `TEXT` | `NULLABLE` | Argon2/bcrypt hash (null for demo-only user) |
| `full_name` | `VARCHAR(120)` | `NOT NULL` | e.g., `"Alex Morgan"` |
| `initials` | `VARCHAR(4)` | `NOT NULL` | e.g., `"AM"` |
| `plan_tier` | `VARCHAR(32)` | `NOT NULL DEFAULT 'free'` | `'free'` (`Free protection`) or `'plus'` (`Shield Plus`) |
| `is_demo` | `BOOLEAN` | `NOT NULL DEFAULT false` | Supports instant hackathon demo account |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

### Table 2: `user_preferences`
| Column | Type | Constraints | Notes |
|---|---|---|---|
| `user_id` | `UUID` / `TEXT` | `PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE` | 1:1 with `users` |
| `save_scan_history` | `BOOLEAN` | `NOT NULL DEFAULT true` | Controls whether new scans save to `scans` |
| `store_redacted_only` | `BOOLEAN` | `NOT NULL DEFAULT true` | Masks OTPs/emails/cards in `source_preview` |
| `real_time_alerts` | `BOOLEAN` | `NOT NULL DEFAULT true` | Ties to `"Protection active"` / notifications |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

### Table 3: `scans`
| Column | Type | Constraints | Notes |
|---|---|---|---|
| `id` | `UUID` / `TEXT` | `PRIMARY KEY` | Returned in `ScanResult.id` |
| `user_id` | `UUID` / `TEXT` | `NOT NULL REFERENCES users(id) ON DELETE CASCADE` | Scopes history & stats |
| `scan_type` | `VARCHAR(16)` | `NOT NULL CHECK (scan_type IN ('message','website','email'))` | Maps to UI scan channels |
| `source_preview` | `VARCHAR(160)` | `NOT NULL` | Display label in `HistoryList` (redacted/truncated) |
| `content_hash` | `CHAR(64)` | `NOT NULL` | SHA-256 hex digest of normalized input |
| `risk_score` | `SMALLINT` | `NOT NULL CHECK (risk_score BETWEEN 0 AND 100)` | Drives `.risk-ring` and `.score` |
| `risk_level` | `VARCHAR(16)` | `NOT NULL CHECK (risk_level IN ('SAFE','SUSPICIOUS','HIGH RISK'))` | Drives `.risk-pill` and `.risk-tag` |
| `verification_status` | `VARCHAR(16)` | `NOT NULL CHECK (verification_status IN ('verified','partial','unverified'))` | Enforces uncertainty rule |
| `confidence` | `REAL` | `NOT NULL CHECK (confidence BETWEEN 0 AND 1)` | AI confidence score |
| `scam_category` | `VARCHAR(64)` | `NOT NULL` | e.g. `'phishing_credential'`, `'delivery_parcel_scam'` |
| `headline` | `VARCHAR(200)` | `NOT NULL` | `RiskPanel` `<h2>` |
| `explanation` | `TEXT` | `NOT NULL` | `RiskPanel` summary `<p>` |
| `signals_json` | `JSONB` / `TEXT` | `NOT NULL` | Array of `{ id, icon, title, description, severity }` |
| `recommendations_json` | `JSONB` / `TEXT` | `NOT NULL` | `{ summary, actionSteps[] }` |
| `technical_metadata_json` | `JSONB` / `TEXT` | `NULLABLE` | Parsed email/URL signals & defanged extracted URLs |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Timestamp for history & 7-day KPI delta |

### Table 4: `notifications` *(Optional — Lightweight)*
| Column | Type | Constraints | Notes |
|---|---|---|---|
| `id` | `UUID` / `TEXT` | `PRIMARY KEY` | |
| `user_id` | `UUID` / `TEXT` | `NOT NULL REFERENCES users(id) ON DELETE CASCADE` | |
| `title` | `VARCHAR(140)` | `NOT NULL` | e.g., `"High-risk phishing URL detected"` |
| `body` | `TEXT` | `NOT NULL` | Short alert message |
| `severity` | `VARCHAR(16)` | `NOT NULL DEFAULT 'info'` | `'info' \| 'warning' \| 'high'` |
| `is_read` | `BOOLEAN` | `NOT NULL DEFAULT false` | Controls unread badge on bell |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | |

---

## 3. Indexes & Query Optimization

- `CREATE INDEX idx_scans_user_created ON scans (user_id, created_at DESC);` — Fast retrieval of recent scans & paginated history.
- `CREATE INDEX idx_scans_user_type_risk ON scans (user_id, scan_type, risk_level);` — Fast filtering for `HistoryPage` dropdowns (`All scan types`, `All results`).
- `CREATE INDEX idx_scans_hash ON scans (content_hash);` — Optional short-TTL cache lookup for identical URL/text hashes.
- `CREATE INDEX idx_notifications_user_unread ON notifications (user_id, is_read, created_at DESC);`

---

## 4. Seed Data Strategy (Demo Continuity)

For hackathon evaluation, seed one demo user (`Alex Morgan`, `AM`, `plan_tier = 'free'`, `is_demo = true`) along with normalized equivalents of the 5 existing `App.tsx` mock history rows (mapping legacy `"Critical"` -> `"HIGH RISK"`):
1. `accounts-verify-secure.net` (`website`, `HIGH RISK`, score `94`)
2. `Your parcel is waiting...` (`message`, `SUSPICIOUS`, score `68`)
3. `billing@netflix-support.co` (`email`, `HIGH RISK`, score `91`)
4. `https://www.nhs.uk` (`website`, `SAFE`, score `4`)
5. `Meeting reminder – Tuesday` (`email`, `SAFE`, score `7`)

This preserves immediate visual familiarity on first boot while making every KPI (`totalScans`, `threatsBlocked`, `protectionScore`), search, filter, and detail inspection genuinely database-driven.
