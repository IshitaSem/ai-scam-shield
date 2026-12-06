# AI Scam Shield — Project Overview

**Project:** AI Scam Shield — Detect, Explain & Prevent Digital Scams  
**Hackathon:** PromptWars 2026 — Hack2Skill × Sphoorthy Engineering College  
**Analysis Date:** December 2026  
**Workspace Root:** `D:\ai sheild`

---

## 1. Executive Summary

**AI Scam Shield** is a consumer-facing cybersecurity web application designed to help everyday internet users inspect suspicious text messages, website URLs, and emails, understand *why* something may be a scam through plain-language threat explanations, and take safe preventive or recovery actions.

At the current stage of development:
- **Frontend (`D:\ai sheild\frontend`):** A polished, responsive React 19 + TypeScript + Vite 8 + Tailwind CSS v4 (custom CSS skin) single-page application prototype exists, originally scaffolded via Figma Make. All major views, navigation flows, visual styling, and interactive input surfaces are built in `frontend/src/App.tsx` and `frontend/src/index.css`.
- **Backend (`D:\ai sheild\backend`):** Currently an **empty directory**. No server code, API endpoints, AI integration, threat intelligence lookups, authentication, or database persistence exist yet.
- **Dependencies Status:** `frontend/node_modules` is **not installed** in the current workspace (`pnpm install` has not been run locally yet), though `frontend/package.json` and `frontend/pnpm-lock.yaml` are present.

This handoff package documents the exact current state of the codebase and defines the full technical blueprint required for **Adaptation AI** to implement the backend, AI analysis pipeline, database persistence, and frontend-to-backend integration **without altering the existing visual identity**.

---

## 2. Core Product Pillars Visible in the Existing UI

Based strictly on source inspection of `frontend/src/App.tsx` and `frontend/.figma/make/site.json`:

1. **Multi-Channel Threat Scanning**
   - **Message Scanner:** Analyze SMS, WhatsApp/chat messages, and social media DMs (up to 5,000 characters in Overview scanner).
   - **Website / URL Scanner:** Inspect suspicious links before visiting (reputation, redirects, domain impersonation).
   - **Email Analyzer:** Inspect email subject, sender, and full message body for spoofing, malicious links, and social engineering.

2. **Explainable Risk Assessment (`RiskPanel`)**
   - Circular **0–100 Risk Score** gauge.
   - Risk classification badge (currently hardcoded `HIGH RISK`; history uses `Critical`, `Suspicious`, `Safe` — see normalization requirements in `AI_INTEGRATION_SPEC.md`).
   - Plain-English summary headline and explanation paragraph.
   - **Warning signs detected** (3-card breakdown grid).
   - **What you should do** actionable safety recommendation banner.

3. **Dashboard & Scan History**
   - Overview KPI cards (`Total scans`, `Threats blocked`, `Protection score`).
   - Recent scans list on Overview + dedicated `Scan history` view with search input, scan type filter, result filter, and `Export report` button.

4. **Scam Awareness & Victim Support (`Safety centre`)**
   - Searchable educational articles (`Phishing`, `Quick guide`, `AI scams`).
   - Weekly Safety Tip card on Overview (`Pause before you act`).
   - Emergency callout banner (`Think you've already been scammed?` -> `Get immediate help`).

5. **Account & Tier Shell**
   - Sidebar profile widget (`Alex Morgan`, `AM`, `Free protection`), `Shield Plus` promotional card, header `Protection active` status indicator, and notification bell icon.

---

## 3. High-Level Reality Check: Implemented vs. Missing

| Area | Current State in Codebase | Required Next Step |
|---|---|---|
| Visual Shell & Responsive Layout | **Implemented** in `App.tsx` & `index.css` | Preserve design system verbatim |
| Client-Side View Switching | **Implemented** via React `useState<View>` | Wire real data & optionally URL sync |
| Quick & Dedicated Scanners | **Mocked / Static**: `setResult(87)` hardcoded | Connect to backend AI scan endpoints + loading/error states |
| Risk Assessment Panel | **Mocked / Static**: ignores actual score for text/colors | Bind dynamically to API response (`SAFE` / `SUSPICIOUS` / `HIGH RISK`) |
| KPI Stats & Scan History | **Mock / Demo Data**: hardcoded constants (`24`, `7`, `92%`, 5 items) | Persist scans in DB; compute metrics dynamically |
| History Search, Filters, Export & Row Details | **Static UI Only**: inputs/buttons have no handlers | Implement filtering, detail drawer/modal, and report export |
| Safety Centre Articles & Emergency Help | **Static UI Only**: cards and buttons have no handlers | Add article reader modal/view & actionable emergency checklist |
| Settings, Notifications & Auth | **Not Implemented / Static Shell** | Build minimal settings, notifications, and auth/demo session |
| Backend Server & AI Engine | **Not Implemented** (`backend/` is empty) | Build API server, AI pipeline, URL inspection, and database |

---

## 4. Document Index (`analysis-handoff/`)

| Document | Purpose |
|---|---|
| `PROJECT_OVERVIEW.md` | High-level summary, product pillars, and current vs. target state |
| `FRONTEND_ARCHITECTURE.md` | Tech stack, file tree, build setup, styling system, state & routing analysis |
| `UI_COMPONENT_INVENTORY.md` | Exhaustive inspection of every page, component, design token, and UX flow |
| `FUNCTIONALITY_AUDIT.md` | Element-by-element audit classifying every control + discovered frontend bugs |
| `BACKEND_REQUIREMENTS.md` | Proposed backend architecture, processing pipelines, validation, error & UI states |
| `AI_INTEGRATION_SPEC.md` | AI detection specs for messages/URLs/emails, explainability, uncertainty rules |
| `API_CONTRACTS.md` | Complete proposed REST API endpoints, TypeScript types, and JSON payloads |
| `DATABASE_REQUIREMENTS.md` | Minimal relational schema, privacy/retention reconciliation, and seed plan |
| `ADAPTATION_AI_MASTER_HANDOFF.md` | Self-contained 15-section implementation brief for Adaptation AI |
