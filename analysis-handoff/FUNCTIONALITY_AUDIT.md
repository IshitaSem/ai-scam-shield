# Frontend Functionality Audit — AI Scam Shield

**Audit Basis:** Line-by-line inspection of `frontend/src/App.tsx`, `frontend/src/index.css`, `frontend/index.html`, `frontend/vite.config.ts`, and `frontend/.figma/make/site.json`.

---

## 1. Classification Legend

1. **Fully functional** — Works end-to-end as intended with real logic or complete client-side behavior.
2. **Partially functional** — Interactive UI state transitions exist, but underlying business logic, validation, or real data is missing.
3. **Static UI only** — Rendered HTML/CSS controls with zero event handlers or interactivity.
4. **Mock/demo data** — Displays hardcoded sample records, metrics, or simulated responses.
5. **Not implemented** — Feature expected for the application or explicitly referenced in requirements, absent from code.

---

## 2. Element-by-Element Audit Table

| Element | Location (`App.tsx`) | Classification | Current implementation | Expected functionality | Backend required |
|---|---|---|---|---|---|
| Sidebar nav buttons (6 views) | `lines 73–77` | **Fully functional** | Updates `view` state in `App` and closes mobile drawer | Switch views (ideally also sync URL path/hash) | No (except dynamic history count badge) |
| Sidebar history count badge (`<b>5</b>`) | `line 75` | **Mock/demo data** | Hardcoded literal `"5"` | Display real total scan count (or recent threat badge) | Yes (`GET /dashboard/summary` or `/scans`) |
| Mobile menu open/close/scrim | `lines 68, 70, 98` | **Fully functional** | Toggles `mobileOpen` boolean for off-canvas drawer | Open/close mobile navigation drawer | No |
| Sidebar `"Explore Plus"` button | `line 84` | **Static UI only** | `<button>` with no `onClick` handler | Open Shield Plus plan comparison/feature info modal | Optional (tier status / billing if implemented) |
| Sidebar `"Alex Morgan"` profile button | `lines 86–88` | **Static UI only** | Hardcoded `"AM" / "Alex Morgan" / "Free protection"` `<button>` with no `onClick` | Open user settings, account menu, or login/profile | Yes (user profile, settings, auth) |
| Topbar `"Protection active"` pill | `line 101` | **Static UI only** | Static green dot and text | Reflect real API/protection service status & user protection prefs | Yes (`GET /health` + user settings) |
| Topbar notification bell button | `line 102` | **Static UI only** | `<button>` with no `onClick` handler and no badge count | Toggle notification popover with threat/system alerts & mark-as-read | Yes (`GET /notifications`, `PATCH /notifications/:id/read`) |
| Topbar `"AM"` avatar | `line 103` | **Static UI only** | Non-interactive `<span>AM</span>` | Reflect logged-in user initials & optionally open account menu | Yes (user session) |
| Overview Hero `"Start a smart scan"` CTA | `line 193` | **Fully functional** | Calls `go("message")` to navigate to Message Scanner | Navigate user to scanner flow | No |
| Overview Hero stats (`12.4M`, `99.8%`) | `lines 194, 200` | **Mock/demo data** | Hardcoded marketing copy and confidence pill | Display verified platform stats or live model telemetry | Optional |
| Overview KPI `StatCard`s (3 cards) | `lines 203–207` | **Mock/demo data** | Hardcoded `"24"`, `"7"`, `"92%"` (`StatCard` props) | Dynamically calculate user's total scans, threats blocked, and protection score | Yes (`GET /dashboard/summary`) |
| Overview `Scanner` tabs | `lines 124–126` | **Fully functional** (UI) | Switches `mode` (`message` / `website` / `email`), switches `<input>` vs `<textarea>`, updates placeholder | Switch scan input mode (ideally clear/preserve per mode + adjust validation) | No |
| Overview `Scanner` text/URL field | `lines 127–138` | **Partially functional** | Controlled `value`; `textarea` has `maxLength={5000}`, `input` (URL) lacks `maxLength`; displays counter | Validate input format (URL syntax vs message/email length), sanitize, submit | No (submission hits backend) |
| Overview `Scanner` `"Analyze for threats"` button | `lines 117, 139` | **Mock/demo data** | Calls `onResult(value.trim() ? 87 : 0)` — returns hardcoded `87` or silently ignores empty input | Validate non-empty input, show loading state, call AI scan endpoint, show result | Yes (`POST /scans/*`) |
| `RiskPanel` score ring & summary | `lines 144–162` | **Mock/demo data** | Uses `score` only for ring angle & number; always displays red `HIGH RISK`, fixed phishing headline, 3 fixed signals, and 1 fixed recommendation | Dynamically render `SAFE` / `SUSPICIOUS` / `HIGH RISK` styling, confidence/verification status, AI-generated summary, warning signals, and guidance | Yes (AI scan result payload) |
| `RiskPanel` close (`X`) button | `line 150` | **Fully functional** | Calls `clear()` -> sets `score` to `0`, returning to scanner view | Dismiss current scan result and return to scanner | No |
| Overview `"View all"` button | `line 211` | **Fully functional** | Calls `go("history")` | Navigate to full Scan History page | No |
| Overview `"Visit Safety Centre"` button | `line 219` | **Fully functional** | Calls `go("safety")` | Navigate to Safety Centre page | No |
| `Recent scans` & `HistoryList` rows | `lines 169–182` | **Mock/demo data** | Reads static 5-item `history` array (`Critical`, `Suspicious`, `Safe`) | Display persisted scan records from DB with consistent risk taxonomy | Yes (`GET /scans`) |
| `HistoryList` row arrow buttons (`>`) | `line 178` | **Static UI only** | `<button>` with no `onClick` handler | Open full `RiskPanel` / detail modal for that historical scan | Yes (`GET /scans/:id`) |
| `DedicatedScanner` (`message` / `website` / `email`) | `lines 226–246` | **Mock/demo data** (+ **Bug**) | Controlled `value`; CTA unconditionally calls `setResult(87)` even when empty; lacks `key={view}` so state leaks across tabs | Validate input, show loading state, call specific AI endpoint, persist scan, show dynamic `RiskPanel` | Yes (`POST /scans/message`, `/website`, `/email`) |
| `DedicatedScanner` `"What Shield checks"` box | `line 243` | **Static UI only** | Fixed 4 bullet points identical for all 3 scan types | Optionally tailor bullets per channel (or keep as informative static guide) | No |
| `HistoryPage` `"Export report"` button | `line 249` | **Static UI only** | `<button>` with no `onClick` handler | Download CSV, JSON, or PDF scan summary report | Yes (`GET /scans/export`) |
| `HistoryPage` `"Search scans..."` input | `line 249` | **Static UI only** | Uncontrolled `<input>` with no `value` or `onChange` | Filter scan history by source text/domain/email | Yes (server query `q=` + client debounce) |
| `HistoryPage` `"All scan types"` & `"All results"` buttons | `line 249` | **Static UI only** | Two `<button>` elements with no dropdowns or `onClick` | Filter history by `message/website/email` and `SAFE/SUSPICIOUS/HIGH RISK` | Yes (server query `type=`, `risk=`) |
| `SafetyPage` `"Search safety topics..."` input | `line 253` | **Static UI only** | Uncontrolled `<input>` with no `value` or `onChange` | Filter/search safety guides by keyword/tag | Optional (`GET /safety/articles?q=` or client filter) |
| `SafetyPage` article cards & `"Read guide"` buttons | `lines 23–27, 253` | **Mock/demo data** + **Static UI** | 3 metadata-only items (`tag`, `title`, `read`, `icon`, `color`); no article body; buttons have no `onClick` | Open full educational guide modal/page with actionable checklists | Optional (`GET /safety/articles/:slug`) |
| `SafetyPage` `"Get immediate help"` emergency button | `line 253` | **Static UI only** | `<button>` with no `onClick` handler | Open immediate scam victim response steps & official reporting links (cybercrime/bank freeze) | Optional (`GET /safety/emergency`) |
| User Settings / Privacy Preferences | *Absent* | **Not implemented** | No settings page, modal, or controls exist | Manage profile, scan history retention (`encrypted and never stored` vs saved history), alert preferences | Yes (`GET/PATCH /settings`) |
| Authentication (Sign up / Login / Logout) | *Absent* | **Not implemented** | No login form, token logic, or session management exists | Authenticate users to isolate private scan history & settings (or support demo guest mode) | Yes (`POST /auth/*`) |

---

## 3. Feature-Area Classification Summary (Prompt Phase 3 Required Checklist)

1. **Message scanning:** **Mock/demo data** — UI captures text (`Overview` and `DedicatedScanner`), but returns hardcoded score `87` with zero analysis.
2. **Suspicious URL scanning:** **Mock/demo data** — UI captures URL string, but performs zero URL validation, DNS/WHOIS/redirect inspection, or AI evaluation.
3. **Email phishing analysis:** **Mock/demo data** — UI provides a single textarea for subject + sender + body, returning hardcoded score `87` without parsing headers or evaluating spoofing.
4. **Scam detection results:** **Mock/demo data** — `RiskPanel` renders static phishing copy regardless of user input.
5. **Risk score indicators:** **Partially functional (visual only)** — `.risk-ring` CSS dynamically rotates `conic-gradient` based on `--risk: ${score * 3.6}deg`, but color is hardcoded red (`#ed555d`) and only `0` or `87` are ever passed.
6. **Risk classification:** **Static UI / Mismatched Mock** — `RiskPanel` hardcodes `"HIGH RISK"` while `history` uses `"Critical"`, `"Suspicious"`, and `"Safe"`. No `SAFE` / `SUSPICIOUS` / `HIGH RISK` or unverified states are dynamically computed.
7. **Threat explanation:** **Mock/demo data** — Hardcoded 3-card warning signs (`Urgent language`, `Misleading link`, `Details requested`) and fixed explanation paragraph.
8. **Safety recommendations:** **Mock/demo data** — Hardcoded `"What you should do"` paragraph in `RiskPanel`; Safety Centre guides lack full text and interactivity.
9. **Scan history:** **Mock/demo data + Static UI** — Displays 5 hardcoded records; new scans do not append to history; search, dropdown filters, export, and row detail buttons are non-functional.
10. **User settings:** **Not implemented** — Sidebar profile button exists visually (`Alex Morgan / Free protection`) with no action or settings UI.
11. **Authentication:** **Not implemented** — No login, registration, password reset, session token, or route guard exists.

---

## 4. Critical Bugs, Mismatches & Integration Risks Discovered

1. **Privacy Copy vs. Persistence Contradiction (`src/App.tsx:241` vs `line 249`):**
   - `DedicatedScanner` displays: `"Your content is encrypted and never stored"`.
   - Meanwhile, `Scan history` displays message snippets (`"Your parcel is waiting..."`) and email addresses (`"billing@netflix-support.co"`).
   - **Action for Adaptation AI:** Reconcile this explicitly — e.g., store only redacted/truncated previews, SHA-256 hashes, and AI verdicts unless the user opts in via Settings, and update the disclaimer text to match actual storage behavior.
2. **`DedicatedScanner` Missing React `key` (`src/App.tsx:268–270`):**
   - Switching directly between `Message scanner`, `Website scanner`, and `Email analyzer` does not reset `value` or `result`, causing stale inputs or an old `RiskPanel` to persist across scanner types.
   - **Fix during integration:** Add `key={view}` on `<DedicatedScanner />`.
3. **Unconditional Scan Trigger on Empty Input (`src/App.tsx:241`):**
   - `DedicatedScanner` runs `setResult(87)` even when `value === ""`.
   - `Overview`'s `Scanner` (`line 117`) returns `0` when empty, showing zero feedback to the user.
   - **Fix during integration:** Add proper empty/invalid validation messages on both scanners.
4. **Input Length Asymmetry (`src/App.tsx:129–137` vs `240`):**
   - `Overview` `Scanner` displays `/ 5,000` counter on Website mode too, even though `<input>` lacks `maxLength={5000}`.
   - `DedicatedScanner` `<textarea>` lacks `maxLength={5000}` and character counter entirely.
5. **Risk Label Terminology Conflict (`Critical` vs `HIGH RISK`):**
   - `history` array uses `"Critical"`, `"Suspicious"`, `"Safe"`.
   - `RiskPanel` uses `"HIGH RISK"`.
   - Prompt specification requires distinguishing **`SAFE`**, **`SUSPICIOUS`**, **`HIGH RISK`** (and never treating unverified inputs as definitively `SAFE`). Standardize on `SAFE` | `SUSPICIOUS` | `HIGH RISK` across API, DB, `RiskPanel`, and `HistoryList`.
6. **Document Title & Favicon Placeholders (`site.json` & `public/favicon.png`):**
   - `site.json` omits `title`, causing Vite (`vite.config.ts:92`) to render `<title>Figma Make App</title>`.
   - `public/favicon.png` is still the generic Figma Make icon.
7. **Accessibility Gaps:**
   - Icon-only buttons (`.menu-button`, `.mobile-close`, `.icon-button` bell, `.result-close`, `.history-row > button`) have no `aria-label`.
   - `<label>` in `DedicatedScanner` (`line 239`) is not linked via `htmlFor`/`id`.
   - `Scanner` tabs lack `role="tablist"` / `role="tab"` / `aria-selected`.
8. **Uninstalled `node_modules` & Missing Dev Proxy:**
   - `frontend/node_modules` is absent (`pnpm install` required before running/building).
   - `vite.config.ts` has no `/api` proxy configuration for local full-stack development.
