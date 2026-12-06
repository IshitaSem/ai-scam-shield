# Proposed API Contracts — AI Scam Shield

> **STATUS: PROPOSED SPECIFICATION — NOT YET IMPLEMENTED.**  
> Currently, `D:\ai sheild\backend` is empty and `D:\ai sheild\frontend` makes zero HTTP requests. These contracts define the REST API for Adaptation AI to build and integrate.

---

## 1. Conventions & Shared TypeScript Interfaces

- **Base Path:** `/api/v1` (proxied in Vite dev mode to backend, e.g., `http://localhost:8000`).
- **Content-Type:** `application/json` (except `GET /api/v1/scans/export`, which returns `text/csv` or `application/json` download).
- **Standard Error Envelope (`4xx` / `5xx`):**
  ```json
  {
    "error": {
      "code": "VALIDATION_ERROR",
      "message": "Please enter a valid website URL (e.g. https://example.com).",
      "details": { "field": "url" },
      "requestId": "req_01JFAKE9X2"
    }
  }
  ```

### Proposed Shared TypeScript Types (`frontend/src/types/api.ts`)
```ts
export type ScanType = "message" | "website" | "email";
export type RiskLevel = "SAFE" | "SUSPICIOUS" | "HIGH RISK";
export type VerificationStatus = "verified" | "partial" | "unverified";
export type SignalIcon = "clock" | "link" | "card" | "alert" | "shield" | "mail" | "globe" | "spark" | "check";

export interface ThreatSignal {
  id: string;
  icon: SignalIcon;
  title: string;
  description: string;
  severity: "low" | "medium" | "high";
}

export interface ScanResult {
  id: string;
  type: ScanType;
  sourcePreview: string;
  riskScore: number; // 0..100
  riskLevel: RiskLevel;
  verificationStatus: VerificationStatus;
  confidence: number; // 0..1
  scamCategory: string;
  headline: string;
  explanation: string;
  signals: ThreatSignal[];
  recommendationTitle: string;
  recommendationSummary: string;
  actionSteps: string[];
  extractedUrls: string[]; // Defanged for safe display, e.g. hxxps://...
  technicalMetadata?: Record<string, unknown>;
  createdAt: string; // ISO-8601 UTC timestamp
}

export interface HistoryListItem {
  id: string;
  source: string;
  type: ScanType;
  riskLevel: RiskLevel;
  riskScore: number;
  verificationStatus: VerificationStatus;
  scamCategory: string;
  createdAt: string;
  relativeTime: string;
}

export interface DashboardSummary {
  totalScans: number;
  scansThisWeek: number;
  threatsBlocked: number;
  threatsPercentage: number;
  protectionScore: number;
  protectionLabel: string;
  recentScans: HistoryListItem[];
  weeklyTip: {
    title: string;
    body: string;
  };
}
```

---

## 2. Scan Endpoints (*PROPOSED*)

### 2.1 `POST /api/v1/scans/message`
Analyzes SMS, WhatsApp, or social DM text.
- **Request Body:**
  ```json
  {
    "content": "URGENT: Your parcel could not be delivered. Pay £1.99 fee at http://parcel-rebook-now.co/track",
    "channelHint": "sms",
    "saveToHistory": true
  }
  ```
- **Validation:** `content` required string, trimmed length `5..5000`.
- **200 OK Response:** Full `ScanResult` JSON:
  ```json
  {
    "id": "scn_01J9XYZ",
    "type": "message",
    "sourcePreview": "URGENT: Your parcel could not be delivered...",
    "riskScore": 89,
    "riskLevel": "HIGH RISK",
    "verificationStatus": "verified",
    "confidence": 0.93,
    "scamCategory": "delivery_parcel_scam",
    "headline": "Likely parcel delivery phishing message",
    "explanation": "Uses artificial urgency, requests a small fee, and includes an unverified lookalike tracking link.",
    "signals": [
      { "id": "sig_1", "icon": "clock", "title": "Urgent language", "description": "Pressures immediate payment action", "severity": "high" },
      { "id": "sig_2", "icon": "link", "title": "Suspicious link", "description": "parcel-rebook-now.co is not an official carrier", "severity": "high" },
      { "id": "sig_3", "icon": "card", "title": "Fee requested", "description": "Common small-fee lure used to capture card data", "severity": "high" }
    ],
    "recommendationTitle": "What you should do",
    "recommendationSummary": "Do not click the link or pay any fee. Check delivery status directly on the courier's official website.",
    "actionSteps": [
      "Delete the message and block the sender.",
      "Track packages only using the courier's official app or site."
    ],
    "extractedUrls": ["hxxp://parcel-rebook-now[.]co/track"],
    "createdAt": "2026-12-06T06:20:00Z"
  }
  ```
- **Error Statuses:** `400 VALIDATION_ERROR`, `429 RATE_LIMITED`, `502 AI_UPSTREAM_ERROR`, `504 SCAN_TIMEOUT`.

### 2.2 `POST /api/v1/scans/website`
Inspects a URL for phishing, impersonation, redirects, and domain risk.
- **Request Body:**
  ```json
  {
    "url": "https://accounts-verify-secure.net/login",
    "saveToHistory": true
  }
  ```
- **Validation:** Valid `http://` or `https://` URL (scheme auto-prepended if omitted and safe), length `<= 2048`, **must fail SSRF check for private/loopback/metadata IPs (`400 INVALID_URL`)**.
- **200 OK Response:** `ScanResult` with `technicalMetadata`:
  ```json
  {
    "id": "scn_01J9ABC",
    "type": "website",
    "sourcePreview": "accounts-verify-secure.net",
    "riskScore": 94,
    "riskLevel": "HIGH RISK",
    "verificationStatus": "partial",
    "confidence": 0.91,
    "scamCategory": "phishing_credential",
    "headline": "High-risk credential phishing domain",
    "explanation": "The domain mimics account verification terminology and exhibits high-risk domain characteristics.",
    "signals": [
      { "id": "sig_1", "icon": "link", "title": "Lookalike security domain", "description": "Combines generic trust words ('accounts-verify-secure')", "severity": "high" },
      { "id": "sig_2", "icon": "alert", "title": "Unrecognized brand owner", "description": "Not linked to a verified legitimate organization", "severity": "high" }
    ],
    "recommendationTitle": "What you should do",
    "recommendationSummary": "Close this page immediately and do not enter any passwords or verification codes.",
    "actionSteps": ["Navigate manually to your service provider's official domain."],
    "extractedUrls": ["hxxps://accounts-verify-secure[.]net/login"],
    "technicalMetadata": {
      "normalizedHost": "accounts-verify-secure.net",
      "https": true,
      "redirectCount": 0,
      "dnsResolved": false
    },
    "createdAt": "2026-12-06T06:21:00Z"
  }
  ```

### 2.3 `POST /api/v1/scans/email`
Analyzes pasted email subject, sender, and body.
- **Request Body:**
  ```json
  {
    "content": "From: Netflix Billing <billing@netflix-support.co>\nSubject: Payment declined\n\nUpdate your card within 24 hours...",
    "saveToHistory": true
  }
  ```
- **Validation:** Required string, length `10..10000`.
- **200 OK Response:** `ScanResult` with `type: "email"` and `technicalMetadata` containing parsed `senderAddress`, `replyToMismatch`, and `extractedUrls`.

---

## 3. History, Export & Dashboard Endpoints (*PROPOSED*)

### 3.1 `GET /api/v1/dashboard/summary`
Populates `Overview` `StatCard`s, sidebar count badge, recent scans, and weekly tip.
- **200 OK Response:** `DashboardSummary` JSON.

### 3.2 `GET /api/v1/scans`
Powers `HistoryPage` search, type filter, risk filter, and pagination.
- **Query Params:** `?q=netflix&type=all|message|website|email&risk=all|SAFE|SUSPICIOUS|HIGH%20RISK&page=1&limit=20`
- **200 OK Response:**
  ```json
  {
    "items": [
      {
        "id": "scn_01J9ABC",
        "source": "accounts-verify-secure.net",
        "type": "website",
        "riskLevel": "HIGH RISK",
        "riskScore": 94,
        "verificationStatus": "partial",
        "scamCategory": "phishing_credential",
        "createdAt": "2026-12-06T06:18:00Z",
        "relativeTime": "2 min ago"
      }
    ],
    "pagination": { "page": 1, "limit": 20, "total": 5, "totalPages": 1 }
  }
  ```

### 3.3 `GET /api/v1/scans/:id`
Loads full `ScanResult` when a user clicks a `HistoryList` row arrow (`>`).
- **200 OK:** Full `ScanResult`.
- **404 Not Found:** `{ "error": { "code": "SCAN_NOT_FOUND", "message": "Scan record not found." } }`.

### 3.4 `DELETE /api/v1/scans/:id`
Allows users to erase an entry from history.
- **200 OK:** `{ "deleted": true, "id": "scn_01J9ABC" }`.

### 3.5 `GET /api/v1/scans/export`
Powers `HistoryPage` `"Export report"` button.
- **Query Params:** `?format=csv|json&q=...&type=...&risk=...`
- **200 OK:** File download (`text/csv` or `application/json`) with formula-injection protection.

---

## 4. Safety Centre, Notifications, Settings & Auth (*PROPOSED*)

| Method & Path | Purpose | Request / Query | Response Summary |
|---|---|---|---|
| `GET /api/v1/health` | Status pill (`Protection active`) & AI health | — | `{ "status": "ok", "aiEngine": "ready", "timestamp": "..." }` |
| `GET /api/v1/safety/articles` | List/search Safety Centre guides | `?q=phishing` | `{ "articles": [{ "slug", "tag", "title", "readTime", "color", "icon", "summary" }] }` |
| `GET /api/v1/safety/articles/:slug` | Full guide body for modal | — | `{ "slug", "tag", "title", "readTime", "sections": [{ "heading", "body", "checklist" }] }` |
| `GET /api/v1/safety/emergency` | `"Get immediate help"` action guide | — | `{ "steps": [...], "helplines": [...] }` |
| `GET /api/v1/notifications` | Header bell popover items | — | `{ "unreadCount": 2, "items": [{ "id", "title", "body", "severity", "read", "createdAt" }] }` |
| `PATCH /api/v1/notifications/:id/read` | Mark alert as read | — | `{ "id", "read": true }` |
| `GET /api/v1/settings` | User preferences & privacy toggle | — | `{ "saveScanHistory": true, "storeRedactedOnly": true, "realTimeAlerts": true }` |
| `PATCH /api/v1/settings` | Update privacy/profile settings | `{ "saveScanHistory": false }` | Updated settings object |
| `POST /api/v1/auth/register` | Create user account (optional/full auth) | `{ "fullName", "email", "password" }` | `{ "user": { "id", "fullName", "initials", "planTier" }, "token" }` |
| `POST /api/v1/auth/login` | Sign in | `{ "email", "password" }` | `{ "user": ..., "token" }` |
| `POST /api/v1/auth/demo` | One-click hackathon demo session (`Alex Morgan`) | — | `{ "user": { "fullName": "Alex Morgan", "initials": "AM", "planTier": "free" }, "token" }` |
| `GET /api/v1/auth/me` | Restore active user for Sidebar/Header | Bearer / Cookie | `{ "user": ... }` |
