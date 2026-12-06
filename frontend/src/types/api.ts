/** TypeScript definitions mirroring backend/app/schemas.py exactly. */

export type ScanType = "message" | "website" | "email";
export type RiskLevel = "SAFE" | "SUSPICIOUS" | "HIGH RISK";
export type VerificationStatus = "verified" | "partial" | "unverified";
export type SignalSeverity = "low" | "medium" | "high";
export type SignalIcon =
  | "clock"
  | "link"
  | "card"
  | "alert"
  | "shield"
  | "mail"
  | "globe"
  | "spark"
  | "check";
export type AIStatus = "available" | "unavailable" | "failed";
export type AnalysisMode = "hybrid_ai" | "rule_based_only";
export type NotificationSeverity = "info" | "warning" | "high";

export interface ErrorDetail {
  code: string;
  message: string;
  details?: Record<string, unknown> | null;
  requestId: string;
}

export interface ErrorResponse {
  error: ErrorDetail;
}

export interface ThreatSignal {
  id: string;
  icon: SignalIcon;
  title: string;
  description: string;
  severity: SignalSeverity;
}

export interface MessageScanRequest {
  content: string;
  channelHint?: "sms" | "whatsapp" | "social_dm" | "other";
  saveToHistory?: boolean;
}

export interface WebsiteScanRequest {
  url: string;
  saveToHistory?: boolean;
}

export interface EmailScanRequest {
  content: string;
  sender?: string;
  subject?: string;
  saveToHistory?: boolean;
}

export interface ScanResult {
  id: string;
  type: ScanType;
  sourcePreview: string;
  riskScore: number;
  riskLevel: RiskLevel;
  verificationStatus: VerificationStatus;
  confidence: number;
  scamCategory: string;
  headline: string;
  explanation: string;
  signals: ThreatSignal[];
  recommendationTitle: string;
  recommendationSummary: string;
  actionSteps: string[];
  extractedUrls: string[];
  technicalMetadata?: Record<string, unknown> | null;
  aiStatus: AIStatus;
  analysisMode: AnalysisMode;
  analysisStages: string[];
  advisoryNote: string;
  isDemo: boolean;
  persisted: boolean;
  createdAt: string;
}

export interface HistoryListItem {
  id: string;
  source: string;
  type: ScanType;
  riskLevel: RiskLevel;
  riskScore: number;
  verificationStatus: VerificationStatus;
  scamCategory: string;
  isDemo: boolean;
  createdAt: string;
  relativeTime: string;
}

export interface PaginationMeta {
  page: number;
  limit: number;
  total: number;
  totalPages: number;
}

export interface ScanHistoryResponse {
  items: HistoryListItem[];
  pagination: PaginationMeta;
  demoRecordsIncluded: number;
}

export interface DeleteScanResponse {
  deleted: boolean;
  id: string;
}

export interface WeeklyTip {
  title: string;
  body: string;
}

export interface DemoStatsSummary {
  demoRecordsCount: number;
  demoTotalScans: number;
  demoThreatsBlocked: number;
  note: string;
}

export interface DashboardUserInfo {
  id: string;
  fullName: string;
  initials: string;
  planTier: string;
  isDemo: boolean;
}

export interface DashboardSummaryResponse {
  totalScans: number;
  scansThisWeek: number;
  threatsBlocked: number;
  threatsPercentage: number;
  protectionScore: number;
  protectionLabel: string;
  statsScope: "real_user_scans_only";
  recentScans: HistoryListItem[];
  weeklyTip: WeeklyTip;
  demoStats: DemoStatsSummary;
  user: DashboardUserInfo;
}

export interface HealthResponse {
  status: "ok" | "degraded";
  service: string;
  version: string;
  database: "connected" | "error";
  aiProvider: string;
  aiModel: string;
  aiStatus: "available" | "unavailable";
  demoMode: boolean;
  timestamp: string;
}

export interface SafetyArticleSummary {
  slug: string;
  tag: string;
  title: string;
  readTime: string;
  color: string;
  icon: string;
  summary: string;
}

export interface SafetyArticleSection {
  heading: string;
  body: string;
  checklist: string[];
}

export interface SafetyArticleDetail extends SafetyArticleSummary {
  sections: SafetyArticleSection[];
}

export interface SafetyArticlesResponse {
  articles: SafetyArticleSummary[];
}

export interface EmergencyStep {
  step: number;
  title: string;
  description: string;
  priority: "immediate" | "high" | "follow_up";
}

export interface EmergencyHelpline {
  region: string;
  channel: string;
  contact: string;
  url: string;
}

export interface SafetyEmergencyResponse {
  headline: string;
  summary: string;
  steps: EmergencyStep[];
  helplines: EmergencyHelpline[];
}

export interface NotificationItem {
  id: string;
  title: string;
  body: string;
  severity: NotificationSeverity;
  read: boolean;
  isDemo: boolean;
  createdAt: string;
}

export interface NotificationsResponse {
  unreadCount: number;
  items: NotificationItem[];
}

export interface NotificationReadResponse {
  id: string;
  read: boolean;
}

export interface UserProfileInfo {
  id: string;
  fullName: string;
  email: string;
  initials: string;
  planTier: string;
  isDemo: boolean;
}

export interface SettingsResponse {
  user: UserProfileInfo;
  saveScanHistory: boolean;
  storeRedactedOnly: boolean;
  realTimeAlerts: boolean;
  privacyPolicySummary: string;
  updatedAt: string;
}

export interface SettingsPatchRequest {
  saveScanHistory?: boolean;
  storeRedactedOnly?: boolean;
  realTimeAlerts?: boolean;
  fullName?: string;
}

export interface RegisterRequest {
  fullName: string;
  email: string;
  password: string;
}

export interface LoginRequest {
  email: string;
  password: string;
}

export interface AuthUser {
  id: string;
  fullName: string;
  email: string;
  initials: string;
  planTier: string;
  isDemo: boolean;
  isActive: boolean;
  createdAt: string;
}

export interface AuthTokenResponse {
  accessToken: string;
  tokenType: "bearer";
  expiresIn: number;
  csrfToken: string;
  user: AuthUser;
}

export interface LogoutResponse {
  loggedOut: boolean;
}

export interface DeleteAccountRequest {
  password: string;
}

export interface DeleteAccountResponse {
  deleted: boolean;
}
