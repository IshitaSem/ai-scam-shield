# Backend Requirements Specification — AI Scam Shield

> **IMPORTANT DISCLAIMER:** `D:\ai sheild\backend` is currently **empty**. Zero backend code, endpoints, middleware, or integrations currently exist. Every endpoint, service, and architecture specified in this document is a **PROPOSED** requirement for **Adaptation AI** to implement.

---

## 1. Architectural Scope & Recommended Stack

### Core Responsibilities
The backend must serve as the secure orchestration layer between the React frontend (`D:\ai sheild\frontend`) and AI/threat-intelligence providers:
1. Input validation, sanitization, and PII minimization.
2. Safe URL inspection (SSRF-hardened DNS/WHOIS/TLS/redirect checks + threat-intel lookup).
3. Email parsing (sender/reply-to extraction, domain comparison, embedded link extraction).
4. AI scam inference & structured explainability generation.
5. Scan persistence, history search/filtering, dashboard aggregation, and report export.
6. User settings, notification feed, and lightweight authentication (plus seamless hackathon demo mode).

### Recommended Runtime Options
- **Option A — Python + FastAPI (Recommended for AI/Security Tooling):** Native Pydantic v2 strict JSON schema validation, clean async concurrency (`httpx`, `asyncio`), first-class AI SDKs (Gemini/OpenAI), and mature URL/email parsing libraries (`email`, `urllib`, `tldextract`, `python-whois`).
- **Option B — Node.js + TypeScript (Express or Fastify):** Shares TypeScript interfaces directly with `frontend/src/`. Works seamlessly with Vite dev proxy and Zod validation.

Regardless of Option A or B, all **PROPOSED** HTTP/JSON contracts in `API_CONTRACTS.md` remain identical.

---

## 2. Feature-by-Feature Backend Requirements

### Feature 1: Message Scanning (`POST /api/v1/scans/message` — *PROPOSED*)
- **Required Input:** Raw message text (`content`: string, 5–5,000 characters), optional `channelHint` (`sms` | `whatsapp` | `social_dm` | `other`), optional `saveToHistory` override.
- **Expected Output:** Complete `ScanResult` object containing `id`, `riskScore` (`0–100`), `riskLevel` (`SAFE` | `SUSPICIOUS` | `HIGH RISK`), `verificationStatus` (`verified` | `partial` | `unverified`), `confidence` (`0–1`), `scamCategory`, `headline`, `explanation`, `signals[]` (1–4 structured warning/trust items), `recommendations[]`, and `extractedUrls[]` (defanged).
- **Processing Requirements:**
  1. Trim whitespace, enforce 5–5,000 char limits (matching `Overview` scanner's `maxLength={5000}`).
  2. Extract embedded URLs/domains/phone numbers safely (regex + URL parser) without fetching arbitrary links unless safe inspection runs asynchronously or within timeout budget.
  3. Run deterministic rule heuristics (e.g., urgent payment/OTP keywords, shortened URLs like `bit.ly`, IP-literal links) + inspect extracted URLs if present.
  4. Send delimited untrusted text + deterministic signals to AI classifier.
  5. Enforce uncertainty rule: if extracted URLs could not be verified or AI confidence is low, never classify as `SAFE` (minimum `SUSPICIOUS`).
  6. Compute SHA-256 content hash + redacted source preview (`"Your parcel is waiting..."`), persist scan record (respecting retention setting), and return response.
- **Validation:** Reject empty/whitespace-only (`400 VALIDATION_ERROR`), `< 5` chars or `> 5,000` chars (`400 VALIDATION_ERROR`).
- **Error Handling:** `400` invalid input, `429` rate limit, `504` AI timeout (`> 15s`), `502` upstream AI failure -> return structured error JSON so frontend never fails silently or fakes a score.
- **Frontend UI States:**
  - *Loading:* Disable submit button in `Scanner`/`DedicatedScanner`, show inline spinner (`"Analyzing message..."`).
  - *Success:* Transition smoothly into `RiskPanel` populated with backend response; refresh Overview stats/recent scans cache.
  - *Error:* Inline alert banner above/below input with `"Try again"` action; preserve user's typed text!

### Feature 2: Suspicious Website / URL Scanning (`POST /api/v1/scans/website` — *PROPOSED*)
- **Required Input:** `url` string (max 2,048 chars).
- **Expected Output:** Complete `ScanResult` plus `technicalMetadata` (normalized host, redirect chain count, HTTPS/TLS status, domain age/registration info if resolved, reputation hit status).
- **Processing Requirements:**
  1. Normalize URL (prepend `https://` if scheme omitted, reject non-`http`/`https` schemes like `javascript:`, `data:`, `file:`).
  2. **Strict SSRF Prevention:** Resolve hostname DNS and **block** loopback (`127.0.0.0/8`, `::1`), private RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local (`169.254.0.0/16` cloud metadata), and reserved IP ranges before making any outbound connection.
  3. Perform lexical analysis (typosquatting against top brands, punycode/IDN homographs, excessive subdomains, suspicious TLDs, `@` credential tricks).
  4. Query threat reputation (e.g., Google Safe Browsing / PhishTank / OpenPhish / URLhaus if configured) and fetch headers/redirects (`HEAD`/`GET` with max 3–5 redirects, strict 4s timeout, no JS execution, max response cap).
  5. Feed deterministic evidence + webpage metadata (title/domain mismatch, never raw untrusted HTML scripts) to AI analyzer.
  6. **Unverified Safeguard:** If DNS fails, site is unreachable, WHOIS times out, or threat feeds are unavailable, set `verificationStatus: "unverified"` or `"partial"` and **prohibit `SAFE` verdict** (return `SUSPICIOUS` or `HIGH RISK`).
- **Validation:** Reject empty URL, invalid hostname, forbidden schemes (`javascript:`, `ftp:`), or private/internal IPs (`400 INVALID_URL` / `422 UNPROCESSABLE_URL`).
- **Error Handling:** Distinguish user invalid URL (`400`) from target site unreachable (still return a valid `200` scan report marked `unverified` / `SUSPICIOUS` explaining the domain could not be verified!).
- **Frontend UI States:**
  - *Loading:* `"Inspecting URL & redirects..."` spinner.
  - *Success:* `RiskPanel` with dynamic `SAFE`/`SUSPICIOUS`/`HIGH RISK` badge + explicit warning callout if `unverified`.

### Feature 3: Fraudulent Email Analysis (`POST /api/v1/scans/email` — *PROPOSED*)
- **Required Input:** `content` string (full pasted email including subject/sender/body, 10–10,000 chars) + optional structured fields (`sender`, `subject`, `rawHeaders`) if later expanded.
- **Expected Output:** `ScanResult` plus `emailMetadata` (parsed sender address/display name, reply-to mismatch flag, extracted URLs, impersonated brand if detected).
- **Processing Requirements:**
  1. Parse sender lines (`From:`, `Reply-To:`, `Subject:`) from pasted plain text if present, or extract email addresses via regex.
  2. Detect display-name spoofing (e.g., `"Netflix Support <billing@netflix-support.co>"`) and free-webmail impersonation.
  3. Extract and inspect any embedded URLs using the Website URL pipeline (bounded to top 5 unique URLs for latency).
  4. Run AI analysis for BEC (Business Email Compromise), invoice/billing fraud, credential harvesting, and social engineering.
  5. Persist and return `ScanResult`.
- **Validation:** Enforce min 10 chars, max 10,000 chars (expand beyond 5,000 if raw headers included, or keep 5,000 consistently with UI counter).
- **Frontend UI States:** Identical to Message Scanner (`DedicatedScanner type="email"` + `Overview` Email tab).

### Feature 4: Scan History, Search, Filtering & Detail View (`GET /api/v1/scans`, `GET /api/v1/scans/:id`, `DELETE /api/v1/scans/:id` — *PROPOSED*)
- **Required Input:** Query parameters: `q` (search string), `type` (`all` | `message` | `website` | `email`), `risk` (`all` | `SAFE` | `SUSPICIOUS` | `HIGH RISK`), `page` (default `1`), `limit` (default `20`, max `50`).
- **Expected Output:** Paginated list of `HistoryItem` records + total matching count; single-item endpoint returns full `ScanResult` so clicking a `HistoryList` row arrow opens the saved `RiskPanel`.
- **Processing Requirements:** Scope strictly to authenticated user (or active demo session), index by `(user_id, created_at DESC)`, filter safely with parameterized queries (no SQL injection).
- **Frontend UI States:**
  - *Loading:* Skeleton rows inside `.history-list`.
  - *Empty:* Helpful empty state (`"No scans match your filters"` with `"Clear filters"` button).
  - *Row Click:* Opens a clean slide-over drawer or modal rendering `RiskPanel` for that historical scan.

### Feature 5: Scan Report Export (`GET /api/v1/scans/export` — *PROPOSED*)
- **Required Input:** `format` (`csv` | `json`, default `csv`), plus active filter parameters (`q`, `type`, `risk`).
- **Expected Output:** File stream (`Content-Disposition: attachment; filename="ai-scam-shield-report-YYYY-MM-DD.csv"`) with RFC-4180 CSV formula-injection escaping (prefix cells starting with `=`, `+`, `-`, `@` with `'`).
- **Frontend UI States:** Button shows `"Exporting..."` disabled state while fetching Blob and triggering download.

### Feature 6: Dashboard Metrics Summary (`GET /api/v1/dashboard/summary` — *PROPOSED*)
- **Required Input:** Authenticated user / demo session context.
- **Expected Output:**
  - `totalScans` (replaces hardcoded `"24"` and sidebar badge `"5"`), `scansThisWeekDelta`
  - `threatsBlocked` (count of `HIGH RISK` + optionally `SUSPICIOUS`), `threatsPercent`
  - `protectionScore` (computed metric + tier label e.g. `"Excellent"` / `"Fair"`)
  - `recentScans` (latest 4 `HistoryItem`s)
  - `weeklyTip` (optional curated tip)
- **Frontend UI States:** Updates `StatCard`s, sidebar history badge `<b>`, and `Recent scans` automatically whenever a new scan finishes or a scan is deleted.

### Feature 7: Safety Centre Articles & Emergency Help (`GET /api/v1/safety/articles`, `GET /api/v1/safety/emergency` — *PROPOSED*)
- **Required Input:** Optional search query `q` or category `tag`.
- **Expected Output:** Full Markdown/structured sections for each safety guide (`Phishing`, `Quick guide`, `AI scams` + extensible guides) and actionable emergency recovery steps (bank card freeze, password change, MFA check, regional cybercrime reporting links).
- **Frontend UI States:** Search input filters cards live; `"Read guide"` opens clean reader modal; `"Get immediate help"` opens step-by-step emergency response modal.

### Feature 8: Notifications, User Settings & Authentication (*PROPOSED*)
- **Notifications (`GET /api/v1/notifications`, `PATCH /api/v1/notifications/:id/read`):** Populates Header bell popover (e.g., high-risk scan alerts, weekly digest).
- **User Settings (`GET /api/v1/settings`, `PATCH /api/v1/settings`):** Controls `saveScanHistory` (reconciling `"never stored"` privacy copy!), `storeRedactedOnly`, `realTimeAlerts`, display name.
- **Auth (`POST /api/v1/auth/register`, `login`, `logout`, `GET /auth/me`):** Optional/minimal JWT or HTTP-only cookie session. For hackathon demos, provide a **one-click Guest/Demo Session** seeded as `"Alex Morgan"` (`AM`) alongside real email/password signup so the dashboard opens immediately without blocking evaluators behind a login wall.

---

## 3. Cross-Cutting Backend Requirements

1. **CORS Configuration:** Allow frontend origin (`http://localhost:8443` / configured `FRONTEND_URL`) with credentials if cookie auth is used, or configure Vite `server.proxy` for `/api`.
2. **Rate Limiting:** Protect AI & outbound URL endpoints against abuse (e.g., 20 scans/minute per IP/session).
3. **Request Correlation & Logging:** Generate `requestId` per request; log scan metadata & timings **never logging raw sensitive message/email bodies**.
4. **Input & Output Security:** Validate all JSON payloads via strict schemas; escape HTML in exports; strip/defang clickable links in scan summaries (`hxxps://`) so users cannot accidentally click a malicious URL inside a report.
