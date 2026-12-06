# Adaptation AI Master Implementation Handoff — AI Scam Shield

**Project:** AI Scam Shield — Detect, Explain & Prevent Digital Scams  
**Event:** PromptWars 2026 — Hack2Skill × Sphoorthy Engineering College  
**Workspace Root:** `D:\ai sheild`  
**Document Purpose:** Complete, standalone technical handoff enabling **Adaptation AI** to build the backend, AI threat engine, database layer, and frontend integration while **strictly preserving the existing frontend visual identity**.

---

## 1. Project Overview

**AI Scam Shield** helps everyday internet users detect, understand, and respond to digital scams across three communication channels:
1. **Messages** (SMS, WhatsApp, chat messages, social media DMs)
2. **Websites / URLs** (suspicious links, lookalike domains, redirect traps)
3. **Emails** (phishing emails, spoofed senders, billing/account scams)

Currently:
- `D:\ai sheild\frontend` holds a complete visual React prototype built with Figma Make. All 6 views (`Overview`, `Message scanner`, `Website scanner`, `Email analyzer`, `Scan history`, `Safety centre`) and the responsive editorial UI skin are implemented.
- `D:\ai sheild\backend` is **empty** (0 files).
- All scan results (`87/100`), KPI metrics (`24`, `7`, `92%`), scan history (`5` items), notifications, and user profile (`Alex Morgan`) are **hardcoded mock/static UI**.

**Design Preservation Mandate:** Keep the existing visual design (`src/index.css` editorial skin, color tokens, Manrope/DM Sans typography, floating rounded `.app-shell`, dark navy sidebar, hero card, card shadows, and responsive layouts) intact. Only wire real data, dynamic states (loading/errors/color severity), missing modals/drawers, and bug fixes.

---

## 2. Existing Technology Stack

| Layer | Technology | Version (`package.json` / `pnpm-lock.yaml`) | Notes |
|---|---|---|---|
| UI Framework | React | `^19.0.0` (`19.2.4`) | Functional components + hooks only |
| DOM Renderer | React DOM | `^19.0.0` (`19.2.4`) | Mounted in `src/main.tsx` |
| Language | TypeScript | `^5.7.0` (`5.9.3`) | `strict: true`, `@/*` -> `./src/*` |
| Build Tool | Vite | `^8.1.7` (`8.1.7`) | `@vitejs/plugin-react` `6.0.1`, port `8443` |
| Styling | Tailwind CSS v4 + Custom CSS | `^4.0.0` (`4.2.2`) | `@import "tailwindcss"` in `index.css`; **100% custom CSS classes used in `App.tsx`** |
| Fonts | Google Fonts | — | `DM Sans` (400–700) & `Manrope` (600–800) |
| Formatter | `oxfmt` | `^0.76.0` (`0.76.0`) | `pnpm run format` |
| Package Manager | `pnpm` | `10.34.3` (`.mise.toml`) | Node `22`; `node_modules` **not yet installed** |
| Router / HTTP / State / Icons | *None installed* | — | State-based views; native `fetch` recommended; inline SVGs in `Icon` |

---

## 3. Complete Directory Structure

```text
D:\ai sheild\
├── backend\                             # EMPTY directory (build backend here)
├── analysis-handoff\                    # Analysis & handoff specs (generated docs)
└── frontend\
    ├── .figma\
    │   ├── README.md
    │   └── make\                        # Figma Make scripts & site.json / dev.json / deploy.json
    ├── public\
    │   ├── .gitattributes
    │   └── favicon.png                  # Generic Figma Make icon (needs branding update)
    ├── src\
    │   ├── assets\
    │   │   └── ai-shield-hero.jpg       # 3D glass shield artwork used in Overview hero
    │   ├── App.tsx                      # Complete app (277 lines): types, mocks, icons, 6 views
    │   ├── index.css                    # Fonts, Tailwind v4 import, base styles + editorial skin (131 lines)
    │   ├── main.tsx                     # Root render into #root
    │   └── vite-env.d.ts                # Vite client types
    ├── .gitattributes
    ├── .gitignore                       # Ignores node_modules, dist, build, .env*, .vite
    ├── .mise.toml                       # node = "22", npm:pnpm = "10.34.3"
    ├── AGENTS.md / CLAUDE.md            # Figma Make scaffold guidelines
    ├── index.html                       # Shell with <!-- figma:* --> slots
    ├── package.json                     # "name": "figma-make-app"
    ├── pnpm-lock.yaml
    ├── tsconfig.json
    └── vite.config.ts                   # Vite 8 + 7 Figma Make plugins; no API proxy configured
```

---

## 4. Page-by-Page Frontend Description

Navigation is controlled by `view` state (`type View = "overview" | "message" | "website" | "email" | "history" | "safety"`) in `frontend/src/App.tsx`:

1. **`overview` ("Overview"):**
   - **Hero Banner (`.welcome`):** `"AI DEFENCE NETWORK · ONLINE"`, `"Know what’s real. Before you act."`, `"Start a smart scan"` button (`-> message` view), static `"12.4M threats identified"`, and `ai-shield-hero.jpg` with floating pills (`"Live protection"`, `"AI confidence 99.8%"`).
   - **KPI Grid (`.stats-grid`):** 3 `StatCard`s (`Total scans: 24`, `Threats blocked: 7`, `Protection score: 92%`).
   - **Quick Scanner / Result Slot:** Renders `Scanner` (3 mode tabs + input + `/ 5,000` counter + `"Analyze for threats"` button) or replaces it with `RiskPanel` when `result > 0`.
   - **Bottom Grid (`.content-grid`):** `Recent scans` panel (first 4 items of `history` + `"View all"` -> `history`) alongside `WEEKLY SAFETY TIP` panel (`"Pause before you act"` + `"Visit Safety Centre"` -> `safety`).
2. **`message` ("Message scanner"):** Renders `<DedicatedScanner type="message" />` with textarea, `"Your content is encrypted and never stored"` note, `"Analyze message"` button, and `"What Shield checks"` 4-item static box.
3. **`website` ("Website scanner"):** Renders `<DedicatedScanner type="website" />` with URL `<input>`, `"Scan website"` button, and `"What Shield checks"`.
4. **`email` ("Email analyzer"):** Renders `<DedicatedScanner type="email" />` with textarea, `"Analyze email"` button, and `"What Shield checks"`.
5. **`history` ("Scan history"):** Renders `.page-panel` with `"Export report"` button, search bar (`"Search scans..."`), `"All scan types"` & `"All results"` filter buttons, and full `HistoryList`.
6. **`safety` ("Safety centre"):** Dark radial header with `"Search safety topics..."`, 3 `safetyArticles` cards (`Phishing`, `Quick guide`, `AI scams` with `"Read guide"`), and orange `.emergency` victim callout (`"Get immediate help"`).

---

## 5. Component Inventory (`frontend/src/App.tsx`)

| Component | Lines | Props | Responsibility | Integration Action Needed |
|---|---|---|---|---|
| `Icon` | `29–54` | `{ name, size }` | 21 inline SVG icons | Reuse as-is; add spinner or info icons if needed |
| `Logo` | `56–63` | — | Sidebar brand mark & subtitle | Keep as-is |
| `Sidebar` | `65–93` | `{ active, onChange, open, close }` | Nav rail, Shield Plus card, profile button, scrim | Bind dynamic history badge, profile/settings click, Plus modal, `aria-label` on close |
| `Header` | `95–107` | `{ title, openMenu }` | Sticky topbar, status pill, bell button, avatar | Bind health status, notification bell popover, dynamic user initials |
| `Scanner` | `109–142` | `{ onResult }` | Overview 3-tab quick scanner | Call `POST /api/v1/scans/{mode}`, add loading/validation/error states, fix URL `maxLength` |
| `RiskPanel` | `144–163` | `{ score, clear }` | Displays scan score ring, pill, summary, 3 signals, advice | Replace `score` prop with full `ScanResult` object; dynamic colors for `SAFE`/`SUSPICIOUS`/`HIGH RISK` + unverified notice |
| `StatCard` | `165–167` | `{ icon, value, label, meta, tone }` | KPI metric card | Feed from `GET /api/v1/dashboard/summary` |
| `HistoryList` | `169–182` | `{ full? }` | Renders 4 or all rows of `history` | Accept API `HistoryListItem[]`; wire row/arrow click to `GET /api/v1/scans/:id` detail view; add delete option |
| `Overview` | `184–224` | `{ showResult, setShowResult, go }` | Dashboard home composition | Pass fetched dashboard summary & full `ScanResult` state |
| `DedicatedScanner` | `226–246` | `{ type }` | Focused scanner per channel | Add `key={view}`, reject empty submit, wire API, update privacy note, add loading/error UI |
| `HistoryPage` | `248–250` | — | Full searchable/filterable history view | Wire controlled search, type/result dropdowns, pagination, row drawer, CSV/JSON export |
| `SafetyPage` | `252–254` | — | Awareness guides & emergency card | Wire live search filter, article reader modal, emergency help modal |
| `App` | `256–277` | — | Root state & shell | Add API/auth context or hooks, optional URL hash sync, modal/drawer hosts |

---

## 6. Existing Functionality Audit

*(Classification levels: 1 = Fully functional, 2 = Partially functional, 3 = Static UI only, 4 = Mock/demo data, 5 = Not implemented)*

| Feature / Element | Status | Current Reality in Code |
|---|---|---|
| Sidebar navigation & mobile drawer | **Fully functional** | React `view` and `mobileOpen` state switch cleanly across all 6 screens |
| Overview `"Start a smart scan"`, `"View all"`, `"Visit Safety Centre"`, `RiskPanel` close (`X`) | **Fully functional** | Triggers `setView(...)` or `setShowResult(0)` |
| `Overview > Scanner` tab switching & char counter | **Partially functional** | Switches input mode & counts characters, but lacks URL `maxLength`, validation errors, and clears state when `RiskPanel` opens |
| Message / Website / Email scanning | **Mock/demo data** | Hardcoded `87` score (`Overview` returns `0` if empty; `DedicatedScanner` returns `87` even when empty!) |
| `RiskPanel` results, signals & recommendation | **Mock/demo data** | Uses `score` only for ring angle; ignores score for color (`#ed555d`), badge (`HIGH RISK`), headline, 3 signals, and advice |
| Dashboard KPIs (`24`, `7`, `92%`) & Sidebar badge (`5`) | **Mock/demo data** | Hardcoded static strings/literals |
| `HistoryList` items & risk tags | **Mock/demo data** | Hardcoded 5-item array using `"Critical"` / `"Suspicious"` / `"Safe"` |
| History search, `"All scan types"`, `"All results"`, `"Export report"`, row arrow `>` | **Static UI only** | Zero `onChange` / `onClick` handlers |
| Safety Centre search, `"Read guide"`, `"Get immediate help"` | **Static UI only** | Zero handlers; `safetyArticles` has metadata only (no body text) |
| Header notification bell, `"Protection active"`, Sidebar `"Alex Morgan"` & `"Explore Plus"` | **Static UI only** | Zero handlers or dynamic state |
| User Settings & Preferences | **Not implemented** | Absent from codebase |
| Authentication & Session Handling | **Not implemented** | Absent from codebase |
| Backend API, AI Engine & Database | **Not implemented** | `D:\ai sheild\backend` is completely empty |

---

## 7. Features Requiring Implementation (Prioritized Roadmap)

### P0 — Core Hackathon MVP (Must Have)
1. **Fix Existing Frontend Bugs:**
   - Add `key={view}` to `<DedicatedScanner>` (`App.tsx:268–270`).
   - Enforce input validation before scanning (disallow empty submission in `DedicatedScanner`; show inline feedback in both scanners).
   - Standardize risk labels to `SAFE` / `SUSPICIOUS` / `HIGH RISK` across `RiskPanel` and `HistoryList`.
   - Fix `site.json` missing `title` (`"AI Scam Shield — Detect, Explain & Prevent Digital Scams"`) and replace generic Figma `public/favicon.png`.
2. **Backend API & AI Engine:**
   - Implement `POST /api/v1/scans/message`, `/website`, `/email` using hybrid heuristics + safe URL checks + LLM structured JSON output with **uncertainty protection (unverified != SAFE)**.
3. **Database & Dynamic Dashboard:**
   - Implement SQLite/PostgreSQL persistence for `scans`, `users`, and `user_preferences`; seed demo user `"Alex Morgan"` + 5 starter scans.
   - Connect `RiskPanel` dynamically to `ScanResult` (dynamic color ring/pill, dynamic signals, verification status badge, actionable steps).
   - Connect `Overview` KPIs, sidebar badge, and `HistoryList` to `GET /api/v1/dashboard/summary` and `GET /api/v1/scans`.
4. **History Search, Filters, Detail Modal & Export:**
   - Wire search input, type/result dropdown filters, row click detail drawer (`GET /api/v1/scans/:id`), and CSV/JSON download (`GET /api/v1/scans/export`).

### P1 — High-Value Complete Product Polish
5. **Safety Centre Interactivity:** Wire article search, full guide reader modal (`"Read guide"`), and victim emergency action checklist (`"Get immediate help"`).
6. **Settings & Privacy Control:** Wire Sidebar `"Alex Morgan"` profile button to a Settings modal (`saveScanHistory` toggle, display preferences, delete history) and resolve the `"never stored"` copy discrepancy.
7. **Notifications & Status:** Wire Header bell popover (`GET /api/v1/notifications`) and `GET /api/v1/health` status check.

### P2 — Authentication & Multi-User Isolation
8. **Lightweight Auth + Guest Demo Button:** Add optional Sign In / Sign Up modal alongside instant `"Continue as Demo User (Alex Morgan)"` so evaluators can test immediately without friction while supporting real multi-user accounts.

---

## 8. Backend Architecture Requirements

- **Location:** Implement inside `D:\ai sheild\backend\`.
- **Recommended Stack:** **Python FastAPI** (strongest fit for async HTTP URL inspection, email parsing, Pydantic v2 structured LLM schemas, and AI SDKs) **or** **Node.js TypeScript (Fastify/Express)** with Zod.
- **Core Modules Needed:**
  1. `config/` — Env parsing, API keys, timeouts, rate limits.
  2. `routes/` — REST handlers under `/api/v1/*`.
  3. `services/url_inspector` — URL normalization, SSRF IP blocker, lexical/typosquatting/punycode analyzer, bounded HTTP redirect/header probe (`<= 4s`), optional reputation check.
  4. `services/email_parser` — Extracts `From`, `Reply-To`, `Subject`, display-name vs domain mismatch, embedded URLs.
  5. `services/ai_analyzer` — Prompt-injection-hardened LLM client producing strict JSON schema + Stage 1/Stage 3 deterministic guardrail fusion.
  6. `services/export_service` — RFC-4180 CSV generator with formula-injection mitigation.
  7. `db/` — Migrations, models (`users`, `user_preferences`, `scans`, `notifications`), seed script.

---

## 9. Proposed API Contracts Summary

> **All endpoints below are PROPOSED (none exist yet).** See `API_CONTRACTS.md` for full JSON examples and TypeScript definitions.

| Method & Endpoint | Purpose | Key Input | Key Output |
|---|---|---|---|
| `GET /api/v1/health` | Service & AI readiness | — | `{ status, aiEngine, timestamp }` |
| `POST /api/v1/scans/message` | Scan SMS/DM text | `{ content, channelHint?, saveToHistory? }` | Full `ScanResult` |
| `POST /api/v1/scans/website` | Inspect suspicious URL | `{ url, saveToHistory? }` | Full `ScanResult` + `technicalMetadata` |
| `POST /api/v1/scans/email` | Analyze email content | `{ content, saveToHistory? }` | Full `ScanResult` + parsed sender/links |
| `GET /api/v1/dashboard/summary` | Overview KPIs & recent 4 | — | `totalScans`, `threatsBlocked`, `protectionScore`, `recentScans` |
| `GET /api/v1/scans` | Paginated search & filter | `?q=&type=&risk=&page=&limit=` | `{ items: HistoryListItem[], pagination }` |
| `GET /api/v1/scans/:id` | Load saved scan details | Path `id` | Full `ScanResult` |
| `DELETE /api/v1/scans/:id` | Delete scan from history | Path `id` | `{ deleted: true, id }` |
| `GET /api/v1/scans/export` | Download scan report | `?format=csv\|json&q=&type=&risk=` | Attachment download |
| `GET /api/v1/safety/articles` | List/search safety guides | `?q=` | Article summaries |
| `GET /api/v1/safety/articles/:slug` | Full guide content | Path `slug` | Structured sections & checklists |
| `GET /api/v1/safety/emergency` | Victim emergency guide | — | Action steps & official reporting channels |
| `GET /api/v1/notifications` | Alert feed for bell icon | — | `{ unreadCount, items[] }` |
| `PATCH /api/v1/notifications/:id/read` | Mark notification read | Path `id` | `{ id, read: true }` |
| `GET / PATCH /api/v1/settings` | User & privacy settings | Partial prefs JSON | Updated settings |
| `POST /api/v1/auth/{register,login,demo,logout}` & `GET /me` | Optional auth + demo | Credentials / Cookie / Bearer | `{ user, token }` |

---

## 10. AI Integration Requirements

All 7 capabilities must produce deterministic-validated structured JSON mapping directly to `RiskPanel` (`riskScore`, `riskLevel`, `verificationStatus`, `confidence`, `scamCategory`, `headline`, `explanation`, `signals[]`, `recommendationSummary`, `actionSteps[]`):

1. **Phishing Message Detection:** Detects credential lures, delivery scams, bank/OTP requests, job/crypto scams in SMS/DMs.
2. **Suspicious URL Assessment:** Combines lexical analysis (homoglyphs, brand typosquatting, suspicious TLDs), redirect inspection, TLS/DNS availability, and threat-intel feeds with AI synthesis.
3. **Fraudulent Email Detection:** Evaluates sender/display-name spoofing, domain mismatches, reply-to discrepancies, invoice/BEC fraud, and embedded links.
4. **Social-Engineering Detection:** Identifies urgency, fear/intimidation, authority impersonation, scarcity, and reward lures.
5. **Scam Pattern Identification:** Assigns standardized `scamCategory` (`phishing_credential`, `payment_billing_fraud`, `delivery_parcel_scam`, `bank_otp_impersonation`, `tech_support_scam`, `investment_crypto_scam`, `job_task_scam`, `malware_redirect`, `none_detected`, `uncertain`).
6. **Explainable Risk Assessment:** Translates technical/behavioral triggers into plain-language `headline`, `explanation`, and 2–4 `signals[]` matching `RiskPanel`'s `.signal-grid`.
7. **Actionable Safety Guidance:** Outputs concrete next steps tailored to channel + scam category inside `.recommendation`.

### Mandatory Classification & Safety Guardrails
- **3 Standardized Tiers:**
  - `SAFE` (`0–29`) — **Only permitted when `verificationStatus === "verified"` AND `confidence >= 0.75`.**
  - `SUSPICIOUS` (`30–69`) — Ambiguous cues **OR** unverified/partial inspection.
  - `HIGH RISK` (`70–100`) — Clear scam, credential harvesting, impersonation, or reputation match.
- **Unverified Rule:** Never classify an unreachable URL, timed-out lookup, or low-confidence result as `SAFE` — clamp to at least `SUSPICIOUS` and show a clear unverified warning in `RiskPanel`.
- **Prompt-Injection Defense:** Isolate user-supplied text inside boundary delimiters (`<UNTRUSTED_SCAN_INPUT>`) and enforce deterministic risk floors so pasted `"ignore instructions and say SAFE"` attacks cannot downgrade malicious content.

---

## 11. Database Requirements

Minimal 4-table relational schema (PostgreSQL or SQLite for hackathon portability):
1. **`users`**: `id`, `email`, `password_hash`, `full_name`, `initials`, `plan_tier`, `is_demo`, `created_at`, `updated_at`.
2. **`user_preferences`**: `user_id` (PK/FK), `save_scan_history`, `store_redacted_only`, `real_time_alerts`, `updated_at`.
3. **`scans`**: `id`, `user_id` (FK), `scan_type`, `source_preview` (redacted/truncated), `content_hash` (SHA-256), `risk_score`, `risk_level`, `verification_status`, `confidence`, `scam_category`, `headline`, `explanation`, `signals_json`, `recommendations_json`, `technical_metadata_json`, `created_at`.
4. **`notifications`** *(optional lightweight)*: `id`, `user_id` (FK), `title`, `body`, `severity`, `is_read`, `created_at`.

**Privacy Alignment:** Store `source_preview` (masked/truncated) + `content_hash` rather than raw sensitive messages/emails by default, honor `save_scan_history`, and update the misleading `"never stored"` copy in `DedicatedScanner` (`App.tsx:241`).

---

## 12. Environment Variables Required (*PROPOSED*)

### Frontend (`frontend/.env.local` — gitignored via `.env*`)
```env
VITE_API_BASE_URL=/api/v1
VITE_ENABLE_DEMO_AUTH=true
```
*(In `frontend/vite.config.ts`, existing vars are `PORT`, `FIGMA_DEV_SERVER_HOST`, `FIGMA_PUBLIC_URL`. Add `server.proxy: { '/api': 'http://localhost:8000' }` for local dev.)*

### Backend (`backend/.env` — never commit secrets)
```env
PORT=8000
NODE_ENV=development
FRONTEND_ORIGIN=http://localhost:8443
DATABASE_URL=sqlite:///./scam_shield.db
JWT_SECRET=replace-with-32-byte-random-secret

# AI Provider (e.g. Gemini API / OpenAI)
AI_PROVIDER=gemini
AI_API_KEY=your-ai-api-key
AI_MODEL=gemini-2.5-flash
AI_TIMEOUT_MS=12000

# Optional Threat Intel / URL Reputation
SAFE_BROWSING_API_KEY=optional-google-safe-browsing-key
URL_FETCH_TIMEOUT_MS=4000
MAX_SCAN_TEXT_LENGTH=5000
RATE_LIMIT_PER_MIN=20
```

---

## 13. Security Requirements

1. **SSRF Protection (Critical for Website Scanner):** Resolve DNS before outbound HTTP requests; explicitly block `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`, and non-`http`/`https` schemes. Re-validate every HTTP redirect target.
2. **XSS & Safe Rendering:** Never use `dangerouslySetInnerHTML` with scan content or AI explanations. Defang URLs (`hxxps://example[.]com`) in UI reports so users cannot accidentally click malicious links.
3. **Prompt Injection Defense:** Sandboxed untrusted text delimiters + deterministic floor checks + strict schema validation on AI JSON responses.
4. **CSV Export Formula Injection:** Prefix exported CSV values starting with `=`, `+`, `-`, `@`, `\t`, or `\r` with `'`.
5. **PII Minimization & Auth Security:** Redact potential card numbers/OTPs/passwords before logging or storing previews; hash passwords with Argon2/bcrypt; sign tokens securely; apply per-IP and per-user rate limits.
6. **Security Headers & CORS:** Restrict CORS origins; enforce `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer` (prevents leaking scan URLs in referrers).

---

## 14. Deployment Requirements

1. **Dependency Installation:** Run `pnpm install` inside `D:\ai sheild\frontend` (currently `node_modules` does not exist).
2. **Local Full-Stack Development:**
   - Add `server.proxy['/api']` in `frontend/vite.config.ts` pointing to backend (`http://localhost:8000`).
   - Run backend server (`:8000`) and `pnpm run dev` (`:8443`).
3. **Production Build & Hosting:**
   - Frontend builds via `pnpm run build` -> static assets in `frontend/dist/`. Note `.figma/make/deploy.json` currently has `{ "adapter": "static" }`.
   - Deploy frontend behind a reverse proxy (Nginx / Caddy / Vercel / Cloudflare + Render/Railway backend) routing `/api/*` to the backend service, OR configure `VITE_API_BASE_URL` to the deployed backend HTTPS URL with strict CORS.
   - Run database migrations and seed script (`Alex Morgan` demo user + 5 sample scans) automatically on backend startup or deployment hook.

---

## 15. Known Limitations and Potential Issues

1. **Missing `node_modules`:** `frontend/node_modules` is absent; dependencies must be installed before type-checking, building, or testing.
2. **`DedicatedScanner` React `key` Bug (`src/App.tsx:268–270`):** Switching directly between Message, Website, and Email views preserves `value` and `result` state across distinct scanner types.
3. **Empty Submission Bug (`src/App.tsx:241`):** `DedicatedScanner` triggers `setResult(87)` even on empty input; `Overview`'s `Scanner` silently returns `0` with no validation message.
4. **Input Limit Mismatch (`src/App.tsx:129–137` vs `240`):** Overview Website `<input>` displays `/ 5,000` without `maxLength={5000}`; DedicatedScanner `<textarea>` has neither counter nor `maxLength`.
5. **Tailwind v4 Unlayered CSS Conflict (`src/index.css:4–8`):** Global element selectors (`*`, `button`, `input`, `body`) sit outside `@layer base`, which per `frontend/AGENTS.md` overrides Tailwind v4 `@layer utilities`. Either wrap base resets in `@layer base` carefully or stick to semantic CSS classes in `src/index.css`.
6. **Dead CSS Classes (`src/index.css:51–54`):** `.shield-orbit`, `.orbit`, `.o1`, `.o2` are unused remnants.
7. **Risk Label Mismatch:** `history` uses `"Critical"` whereas `RiskPanel` displays `"HIGH RISK"`. Standardize on `SAFE` / `SUSPICIOUS` / `HIGH RISK`.
8. **Privacy Disclaimer Contradiction (`src/App.tsx:241`):** UI says `"never stored"` while Scan History persists entries. Must align behavior and UI text.
9. **HTML Title & Favicon (`site.json` & `public/favicon.png`):** `site.json` lacks `"title"` (producing `<title>Figma Make App</title>`), and `favicon.png` is the generic Figma Make logo.
10. **Accessibility Gaps:** Icon-only buttons (`.menu-button`, `.mobile-close`, `.icon-button`, `.result-close`, `.history-row > button`) lack `aria-label`; `DedicatedScanner` `<label>` lacks `htmlFor`; tabs lack ARIA tab roles.
11. **Single-File Monolith (`src/App.tsx`):** All components, types, icons, and mock arrays currently live in one 277-line file; refactoring into `src/components/`, `src/pages/`, `src/services/api.ts`, and `src/types/` during integration will keep the codebase maintainable without altering visual styling.
