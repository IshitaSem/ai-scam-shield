# UI & Component Inventory — AI Scam Shield

**Source Inspected:** `frontend/src/App.tsx` (lines 1–277) and `frontend/src/index.css` (lines 1–131).  
**Directive for Adaptation AI:** Preserve the existing visual identity, palette, typography, spacing, and card hierarchy. Add new dynamic states (loading, errors, drawers/modals, dynamic severity styling) using matching design tokens.

---

## 1. Visual Design System Tokens (Active Skin)

Values below come from the active `/* Premium editorial skin */` overrides (`src/index.css:105-131`) merged with base rules (`src/index.css:4-103`):

### Color Palette
| Token / Role | Value | Usage |
|---|---|---|
| `--ink` (Primary Text) | `#101a2f` | Headings, strong labels, primary copy |
| `--muted` (Secondary Text) | `#727e94` | Subtitles, metadata |
| `--line` (Borders) | `#dfe6ef` | Card dividers, input borders, row separators |
| `--blue` (Primary Brand) | `#2458ff` | Active accents, links, tabs |
| `--navy` (Deep Brand) | `#0c1730` | Sidebar & hero dark navy base |
| `--bg` / Outer Canvas | `#d9e4ef` with radial lavender (`#f6e8ff`) & ice-blue (`#c3e8fa`) glows | Viewport backdrop around `.app-shell` |
| Shell Surface | `#f3f6fa` / `#f4f7fb` | Main dashboard canvas |
| Card Surface | `#ffffff` | Cards, panels, inputs, result cards |
| Primary Button Gradient | `linear-gradient(135deg, #1f4fee, #3979ff)` | `"Analyze for threats"` & dedicated scan CTAs (`border-radius: 20px`) |
| Sidebar Surface | `linear-gradient(165deg, #101d3c, #091329 78%)` + top radial `#314c88` | Fixed left navigation rail |
| Hero Gradient | `linear-gradient(110deg, #13234a 0%, #1f4aa8 48%, #c9e8f8 100%)` | Overview welcome banner |
| Semantic — High Risk / Critical | Text `#d33d48` / `#dc4951`, BG `#fff0f1`, Ring `#ed555d` on `#f3e2e2` | Critical/High risk pills, icons, conic ring |
| Semantic — Suspicious / Warning | Text `#cf8a26`, Dot `#e4a849`, Emergency BG `#fff5ed` / `#ffe3ce` | Suspicious tags & emergency callout |
| Semantic — Safe / Active | Text `#299663` / `#1e9e62`, BG `#eaf9f1` / `#f0faf3`, Dot `#31ad5d` / `#55e39c` | Safe tags, protection active pill, check icons |

### Typography
- **Body / UI Font:** `"DM Sans", sans-serif` (weights 400, 500, 600, 700)
- **Display / Headings / Metric Numbers:** `"Manrope", sans-serif` (weights 600, 700, 800)
- **Scale Highlights:**
  - Hero Headline (`h2`): `clamp(32px, 4vw, 53px)` (`800`, `-2.4px` tracking)
  - Page / Dedicated Intro Titles: `23px` (`800`, `-0.7px` tracking)
  - Topbar `h1`: `18px` (`700`)
  - Risk Score Number: `26px` (`800`, `21px` on mobile)
  - Stat Value: `20px` (`800`, `17px` on mobile)
  - Form Input / Textarea: `11px`

### Layout & Responsive Breakpoints
- **Desktop (`> 900px`):** Floating rounded application container (`.app-shell`, `18px` outer margin, `28px` border-radius, elevated drop shadow). Left fixed sidebar (`242px`), sticky translucent topbar (`82px` height, `backdrop-filter: blur(18px)`), main content (`max-width: 1450px`, `28px 34px 45px` padding). No footer.
- **Tablet / Compact (`<= 900px`):** `.app-shell` becomes full-bleed (`margin: 0; border-radius: 0`). Sidebar slides off-canvas (`translateX(-100%)`) with `.menu-button` in topbar and `.sidebar-scrim` overlay when open. `.content-grid` stacks to 1 column; `.article-grid` becomes 2 columns.
- **Mobile (`<= 620px`):** `.topbar` shrinks (`68px`), hides subtitle, `Protection active` badge, and bell button. `.private-badge`, `.history-row .score`, `"Export report"`, and hero stat counter are hidden. `.stats-grid` switches back to a compact 3-column mini-grid; `.signal-grid`, `.checks`, and `.article-grid` stack to 1 column; hero visual moves to bottom (`185px` height).

---

## 2. Layout & Screen Inventory (6 Views)

Users navigate between 6 views via the persistent `Sidebar` (and quick-jump buttons on `Overview`):

1. **`overview` ("Overview")** — Command center: Dark-to-sky hero banner with `ai-shield-hero.jpg`, 3 KPI `StatCard`s, inline quick `Scanner` (swapped for `RiskPanel` when a scan triggers), 4-row `Recent scans` list, and `Weekly safety tip` card.
2. **`message` ("Message scanner")** — Focused single-column workspace (`DedicatedScanner type="message"`) for SMS, chat, and DM text, plus 4-point `"What Shield checks"` checklist.
3. **`website` ("Website scanner")** — Focused single-column workspace (`DedicatedScanner type="website"`) with URL `<input>`, privacy banner, and `"What Shield checks"`.
4. **`email` ("Email analyzer")** — Focused single-column workspace (`DedicatedScanner type="email"`) for subject + sender + body analysis and `"What Shield checks"`.
5. **`history` ("Scan history")** — Full-width white `.page-panel` with `"Export report"` button, search bar, `"All scan types"` & `"All results"` filter buttons, and full `HistoryList`.
6. **`safety` ("Safety centre")** — Dark radial header (`"SCAM AWARENESS"`) with topic search bar, 3-card `article-grid` (`Phishing`, `Quick guide`, `AI scams`), and orange `emergency` callout banner (`"Think you’ve already been scammed?"`).

---

## 3. Complete Component Inventory (`frontend/src/App.tsx`)

### `Icon` (`lines 29–54`)
- **Props:** `{ name: string; size?: number }` (default `size = 20`)
- **Implementation:** Inline `<svg viewBox="0 0 24 24" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">` mapping 21 keys: `grid`, `message`, `globe`, `mail`, `clock`, `book`, `bell`, `arrow`, `spark`, `shield`, `upload`, `check`, `alert`, `external`, `search`, `menu`, `x`, `card`, `link`, `wave`, `chevron`.

### `Logo` (`lines 56–63`)
- **Props:** None
- **Renders:** White rounded badge (`.logo-mark`) with `shield` icon + `"AI Scam Shield"` + `"PERSONAL CYBER DEFENCE"`.

### `Sidebar` (`lines 65–93`)
- **Props:** `{ active: View; onChange: (v: View) => void; open: boolean; close: () => void }`
- **Elements:**
  - `.sidebar-scrim` button (`aria-label="Close menu"`) shown when `open === true` on `<900px`.
  - `.mobile-close` button (`x` icon — **missing `aria-label`**).
  - `WORKSPACE` section label + 6 `navItems` buttons (`overview`, `message`, `website`, `email`, `history` with hardcoded `<b>5</b>` pill, `safety`).
  - `.pro-card` (`"Shield Plus"` upsell + `"Explore Plus"` button with **no handler**).
  - `.profile` footer button (`AM`, `"Alex Morgan"`, `"Free protection"`, `chevron` icon — **no handler**).

### `Header` (`lines 95–107`)
- **Props:** `{ title: string; openMenu: () => void }`
- **Elements:**
  - `.menu-button` (`menu` icon — **missing `aria-label`**) -> triggers `openMenu()`.
  - `<h1>{title}</h1>` + static `<p>Your AI-powered layer of protection</p>`.
  - `.status` badge: green dot + `"Protection active"` (static).
  - `.icon-button` (`bell` icon — **no handler, missing `aria-label`**).
  - `.top-avatar` `"AM"` (static `<span>`).

### `Scanner` (`lines 109–142`)
- **Props:** `{ onResult: (score: number) => void }`
- **Local State:** `mode` (`"message" | "website" | "email"`), `value` (`string`).
- **Elements:**
  - Eyebrow `"AI THREAT ANALYSIS"`, heading `"Check something suspicious"`, `.private-badge` (`"Private & encrypted"`).
  - 3 tab buttons (`Message`, `Website / URL`, `Email`).
  - Input shell: `<input>` when `mode === "website"` (note: **no `maxLength`**), `<textarea maxLength={5000}>` otherwise.
  - `.input-foot`: live `{value.length.toLocaleString()} / 5,000` counter + `"Don’t include passwords or sensitive personal information."`.
  - `.primary-button` `"Analyze for threats"` -> calls `onResult(value.trim() ? 87 : 0)`.

### `RiskPanel` (`lines 144–163`)
- **Props:** `{ score: number; clear: () => void }`
- **Elements:**
  - `.risk-ring` (`--risk: ${score * 3.6}deg` CSS conic-gradient — **hardcoded red `#ed555d`**).
  - `.risk-pill` (**hardcoded** `"HIGH RISK"` with `alert` icon).
  - `<h2>` (**hardcoded** `"This appears to be a phishing attempt"`).
  - `<p>` (**hardcoded** `"The content uses urgency, a suspicious link, and requests personal account details."`).
  - `.result-close` (`x` icon — **missing `aria-label`**) -> calls `clear()`.
  - `.signals` / `.signal-grid`: 3 **hardcoded** cards (`Urgent language`, `Misleading link`, `Details requested`).
  - `.recommendation`: **hardcoded** `"What you should do"` guidance block.

### `StatCard` (`lines 165–167`)
- **Props:** `{ icon: string; value: string; label: string; meta: string; tone: string }` (`tone` classes: `blue`, `red`, `green`).
- **Usage:** Rendered 3 times in `Overview` with hardcoded props (`24 / +6 this week`, `7 / 29% of scans`, `92% / Excellent`).

### `HistoryList` (`lines 169–182`)
- **Props:** `{ full?: boolean }` (default `false`; slices `history` to 4 rows in `Overview`, 5 rows in `HistoryPage`).
- **Data Source:** Module-level constant `history` (`lines 15–21`).
- **Row Elements:** Type icon (`.website` / `.message` / `.email`), truncated `source` + `type · time`, `.risk-tag` (`.critical` / `.suspicious` / `.safe`), `{score}/100`, and trailing arrow `<button>` (**no `onClick` handler, missing `aria-label`**).

### `Overview` (`lines 184–224`)
- **Props:** `{ showResult: number; setShowResult: (n: number) => void; go: (v: View) => void }`
- **Sections:**
  1. `.welcome` Hero Banner: `"AI DEFENCE NETWORK · ONLINE"`, `"Know what’s real. Before you act."`, `"Start a smart scan"` CTA (`go("message")`), `"12.4M threats identified"`, `.hero-visual` (`shieldHero` image + `"Live protection"` & `"AI confidence 99.8%"` floating pills).
  2. `.stats-grid`: 3 `StatCard`s.
  3. Conditional Slot: `showResult > 0 ? <RiskPanel .../> : <Scanner .../>`.
  4. `.content-grid`: `Recent scans` panel (`"View all"` -> `go("history")` + `<HistoryList/>`) and `tip-panel` (`"WEEKLY SAFETY TIP"`, `"Pause before you act"`, `"Visit Safety Centre"` -> `go("safety")`).

### `DedicatedScanner` (`lines 226–246`)
- **Props:** `{ type: "message" | "website" | "email" }`
- **Local State:** `value` (`string`), `result` (`number`).
- **Behavior:** If `result` is truthy (`87`), replaces the entire view with `<RiskPanel score={result} clear={() => setResult(0)} />`. Otherwise renders `.dedicated-intro`, `.dedicated-card` (with `<label>` lacking `htmlFor`, `<input>`/`<textarea>`, disclaimer `"Your content is encrypted and never stored"`, and CTA button calling `setResult(87)` even when empty), plus `.checks` (`"What Shield checks"` 4-item static list).

### `HistoryPage` (`lines 248–250`)
- **Props:** None
- **Elements:** Title `"Your scan history"`, `"Export report"` button (unwired), search `<input>` (uncontrolled/unwired), `"All scan types"` & `"All results"` buttons (unwired), `<HistoryList full/>`.

### `SafetyPage` (`lines 252–254`)
- **Props:** None
- **Elements:** `.safety-hero` with topic search `<input>` (uncontrolled/unwired), `.article-grid` mapping 3 static `safetyArticles` (`"Read guide"` buttons unwired), `.emergency` banner (`"Get immediate help"` button unwired).

### `App` (`lines 256–277`)
- **Root Component:** Manages `view`, `mobileOpen`, `result`, derives `title`, renders `.app-shell` (`Sidebar` + `<main>` containing `Header` and `.main-content`).

---

## 4. Missing UI States & Overlays Required for Integration

While preserving the existing layout, Adaptation AI will need to add subtle UI states/components matching the current design tokens:
1. **Loading / Scanning State:** Disabled button + spinner/progress indicator inside `Scanner` and `DedicatedScanner` during async API calls.
2. **Validation & Error Feedback:** Inline validation messages (empty/invalid input) and recoverable error banners (network failure, rate limit, timeout).
3. **Unverified / Partial Warning Banner:** Visual treatment inside `RiskPanel` when `verificationStatus !== "verified"` (distinct from `SAFE`).
4. **History Detail Drawer/Modal:** Opened when clicking any row or arrow button in `HistoryList` to inspect full scan explanation, signals, and guidance.
5. **Safety Article Reader Modal/View & Emergency Action Sheet:** Opened by `"Read guide"` and `"Get immediate help"`.
6. **Notification Popover, Settings/Preferences Modal & Auth/Account Menu:** Triggered by Header bell icon and Sidebar `"Alex Morgan"` profile button (plus `"Explore Plus"` info modal).
7. **Empty States:** When filtered scan history or safety search yields zero matches.
