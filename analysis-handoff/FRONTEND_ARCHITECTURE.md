# Frontend Architecture Analysis — AI Scam Shield

This document records the exact technical architecture discovered by inspecting every source and configuration file under `D:\ai sheild\frontend` and `D:\ai sheild\backend`.

---

## 1. Complete Workspace Directory Structure

```text
D:\ai sheild\
├── backend\                             # EMPTY directory (0 files)
└── frontend\
    ├── .figma\
    │   ├── README.md                    # Figma Make tooling documentation
    │   └── make\
    │       ├── analyze-routes           # Bash wrapper: figma-analyze routes
    │       ├── deploy                   # Bash wrapper: pnpm run build + figma make deploy
    │       ├── deploy-preview           # Bash wrapper: vite build --mode development
    │       ├── deploy.json              # { "adapter": "static" }
    │       ├── dev                      # Bash wrapper: pnpm run dev
    │       ├── dev.json                 # Watches package.json for reinstall
    │       ├── format                   # Bash wrapper: pnpm run format
    │       ├── install                  # Bash wrapper: pnpm install --prefer-offline --no-frozen-lockfile
    │       ├── langserver               # Bash wrapper: vtsls language server
    │       └── site.json                # Site meta description, robots, accessibility flags
    ├── .gitattributes
    ├── .gitignore                       # Ignores node_modules, dist, build, .env*, .vite, etc.
    ├── .mise.toml                       # Runtime pins: node = "22", npm:pnpm = "10.34.3"
    ├── AGENTS.md                        # Scaffold instructions (Vite, Tailwind v4, React 19)
    ├── CLAUDE.md                        # Contains "@AGENTS.md"
    ├── index.html                       # HTML entry shell with <!-- figma:* --> comment slots
    ├── package.json                     # Dependencies and npm/pnpm scripts
    ├── pnpm-lock.yaml                   # pnpm lockfile v9.0 (1050 lines)
    ├── public\
    │   ├── .gitattributes
    │   └── favicon.png                  # Current icon: generic 4-loop dark/white Figma Make placeholder
    ├── src\
    │   ├── assets\
    │   │   └── ai-shield-hero.jpg       # 3D translucent blue glass shield with orbital rings (94,383 bytes)
    │   ├── App.tsx                      # Entire application UI, state, mock data, icons, and 6 views (277 lines)
    │   ├── index.css                    # Google Fonts, Tailwind v4 import, base CSS + editorial skin (131 lines)
    │   ├── main.tsx                     # React DOM root mount (10 lines)
    │   └── vite-env.d.ts                # /// <reference types="vite/client" />
    ├── tsconfig.json                    # Strict TypeScript config with @/* -> ./src/* alias
    └── vite.config.ts                   # Vite 8 config + 7 Figma Make plugins (628 lines)
```

> **Workspace Note:** `D:\ai sheild\frontend\node_modules` does **not** currently exist on disk.

---

## 2. Technology Stack & Dependencies

### Runtime & Framework
| Technology | Declared Version (`package.json`) | Locked Version (`pnpm-lock.yaml`) | Role |
|---|---|---|---|
| **React** | `^19.0.0` | `19.2.4` | UI rendering & component state |
| **React DOM** | `^19.0.0` | `19.2.4` | DOM mounting (`createRoot`) |
| **TypeScript** | `^5.7.0` | `5.9.3` | Static typing (`strict: true`) |
| **Vite** | `^8.1.7` | `8.1.7` | Dev server & production bundler |
| **@vitejs/plugin-react** | `^6.0.0` | `6.0.1` | React JSX transform & Fast Refresh |
| **Tailwind CSS** | `^4.0.0` | `4.2.2` | CSS framework (`@import "tailwindcss"`) |
| **@tailwindcss/vite** | `^4.0.0` | `4.2.2` | Tailwind v4 Vite plugin |
| **@types/node** | `^22.0.0` | `22.19.17` | Node types (used by `vite.config.ts`) |
| **@types/react / react-dom** | `^19.0.0` | `19.2.14` / `19.2.3` | React 19 TS definitions |
| **oxfmt** | `^0.76.0` | `0.76.0` | Code formatter (`pnpm run format`) |

### Toolchain & Scripts
- **Package Manager:** `pnpm` (`10.34.3` in `.mise.toml`, `pnpm-lock.yaml` present).
- **Node.js:** `22` (`.mise.toml`).
- **Scripts (`package.json`):**
  - `dev`: `vite` (serves on `0.0.0.0:8443` by default via `vite.config.ts`)
  - `build`: `vite build` (outputs static bundle to `dist/`)
  - `preview`: `vite preview` (serves `dist/` on `0.0.0.0:8443`)
  - `format`: `oxfmt`

### Libraries Explicitly **Not** Installed
- No routing library (`react-router-dom`, etc.)
- No HTTP client (`axios`, `@tanstack/react-query`, etc.)
- No state manager (`zustand`, `@reduxjs/toolkit`, etc.)
- No icon package (`lucide-react`, `@heroicons/react`) — icons are inline SVGs in `App.tsx`
- No charting library — the circular risk gauge uses CSS `conic-gradient`
- No form/validation library (`react-hook-form`, `zod`)
- No test runner (`vitest`, `playwright`, `jest`)

---

## 3. Entry Points & Build Configuration

1. **`frontend/index.html`**
   - Contains placeholder comments (`<!-- figma:lang -->`, `<!-- figma:title -->`, `<!-- figma:head-start -->`, `<!-- figma:head-end -->`, `<!-- figma:body-start -->`, `<!-- figma:body-end -->`).
   - Mounts `<div id="root"></div>` and loads `/src/main.tsx` as an ES module.
2. **`frontend/vite.config.ts` & `frontend/.figma/make/site.json`**
   - `figmaSiteConfiguration` transforms `index.html` using `site.json` during Vite serve/build.
   - **Important Configuration Gap:** `site.json` sets `description`, `robots.index = false`, and `accessibility` flags, **but omits `title` and `icons.icon`**. As a result, `vite.config.ts` falls back to `<title>Figma Make App</title>` and `/favicon.png` (the generic Figma Make logo).
   - `resolve.alias` maps `@` -> `./src`, matching `tsconfig.json` (`"@/*": ["./src/*"]`).
   - `server.port` defaults to `8443` (`strictPort: true`). **No `server.proxy` block exists** for backend `/api` requests.
3. **`frontend/src/main.tsx`**
   - Wraps `<App />` in `<React.StrictMode>` and imports `./index.css`.
4. **`frontend/src/App.tsx`**
   - Monolithic single-file React module (277 lines) containing all types, mock datasets, SVG icon definitions, subcomponents, page views, and root layout.

---

## 4. Routing & Navigation Architecture

- **Routing Mechanism:** Local React component state in `App()` (`src/App.tsx:257`):
  ```ts
  type View = "overview" | "message" | "website" | "email" | "history" | "safety";
  const [view, setView] = useState<View>("overview");
  ```
- **Page Header Title:** Derived dynamically via `useMemo` from `navItems` (`src/App.tsx:260`).
- **Limitations of Current Routing:**
  - Changing views does **not** update `window.location.pathname` or hash.
  - Browser Back/Forward buttons leave the app rather than navigating between views.
  - Reloading the browser always resets to `"overview"`.
  - Deep links (e.g., `/history`, `/scans/:id`, `/safety/:slug`) are unsupported.

---

## 5. State Management & Data Flow

All state is local `useState` without Context, URL state, or persistent browser storage (`localStorage`/`sessionStorage`):

| Component | State Variable | Type | Initial Value | Purpose & Lifespan |
|---|---|---|---|---|
| `App` | `view` | `View` | `"overview"` | Controls which of the 6 views renders in `<main>` |
| `App` | `mobileOpen` | `boolean` | `false` | Controls mobile off-canvas sidebar drawer + scrim |
| `App` | `result` | `number` | `0` | Stores Overview quick-scan mock score (`87` or `0`); persists while navigating away from Overview |
| `Scanner` | `mode` | `"message" \| "website" \| "email"` | `"message"` | Active tab inside Overview quick-scanner; resets when `RiskPanel` replaces `Scanner` |
| `Scanner` | `value` | `string` | `""` | Text/URL input inside Overview quick-scanner; lost when `RiskPanel` mounts |
| `DedicatedScanner` | `value` | `string` | `""` | Text/URL input in Message/Website/Email pages |
| `DedicatedScanner` | `result` | `number` | `0` | Mock score in DedicatedScanner (`87` or `0`) |

### Discovered State Management Bug
In `src/App.tsx:268-270`:
```tsx
{view === "message" && <DedicatedScanner type="message"/>}
{view === "website" && <DedicatedScanner type="website"/>}
{view === "email" && <DedicatedScanner type="email"/>}
```
Because all three views render `<DedicatedScanner>` without a `key` prop (`key={view}`), React reuses the **same component instance** when a user switches directly between `Message scanner`, `Website scanner`, and `Email analyzer` in the sidebar. As a consequence:
- Input typed in one dedicated scanner leaks into the next dedicated scanner.
- An open `RiskPanel` (`result = 87`) stays mounted across different scanner views until explicitly closed or navigating to `Overview`, `Scan history`, or `Safety centre`.

---

## 6. Styling System & Design Architecture (`frontend/src/index.css`)

### Architecture Pattern
- Line 1: Imports Google Fonts **`DM Sans`** (`400, 500, 600, 700`) and **`Manrope`** (`600, 700, 800`).
- Line 2: Imports Tailwind CSS v4 (`@import "tailwindcss";`).
- Lines 4–103: Original base semantic CSS rules and media queries (`@media (max-width: 900px)` and `@media (max-width: 620px)`).
- Lines 105–131: `/* Premium editorial skin */` override block that redefines `:root` tokens and applies the active visual design (floating rounded `.app-shell`, dark navy gradient `.sidebar`, frosted `.topbar`, hero banner with `ai-shield-hero.jpg`, rounded pill CTA buttons).

### Critical Styling Caveats for Adaptation AI
1. **Zero Tailwind Utility Classes in `App.tsx`:** Although Tailwind CSS v4 is configured, **100% of styling in `App.tsx` uses custom semantic CSS classes** (`.scanner-card`, `.risk-ring`, `.history-row`, etc.).
2. **Cascade Layer Override Risk:** As noted in `frontend/AGENTS.md`, Tailwind v4 puts utilities in `@layer utilities`, while `src/index.css` defines unlayered resets (`*`, `button, input, textarea`, `body`, etc.). Any Tailwind utility class added later to elements styled by unlayered CSS rules in `index.css` may be overridden by `index.css` unless Adaptation AI either continues using custom CSS classes in `index.css` or carefully isolates new styles.
3. **Unused Dead CSS:** `.shield-orbit`, `.orbit`, `.o1`, `.o2` (lines 51–54, 99, 102) are leftovers from an older geometric hero graphic replaced by `ai-shield-hero.jpg`.

---

## 7. API, Environment, and Authentication Status

| Category | Current Status | Details |
|---|---|---|
| **Existing API Integrations** | None | Zero `fetch`, `XMLHttpRequest`, `WebSocket`, or SDK imports in `src/` |
| **Environment Variables (Client)** | None | No `.env*` files; no `import.meta.env` references in `src/` |
| **Environment Variables (Build/Dev)** | 3 Vite-only vars | `FIGMA_PUBLIC_URL`, `FIGMA_DEV_SERVER_HOST`, `PORT` in `vite.config.ts` |
| **Authentication** | None | Hardcoded `"Alex Morgan"` (`AM` / `Free protection`) UI placeholder only |
| **Browser Persistence** | None | No `localStorage`, `sessionStorage`, or cookies used |
