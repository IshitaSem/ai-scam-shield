import { useCallback, useEffect, useMemo, useState } from "react";
import { AuthScreen } from "./components/AuthScreen";
import { BrandLogo, BrandMark, normalizeBrandCopy } from "./components/BrandLogo";
import { DedicatedScanner } from "./components/DedicatedScanner";
import { HeroShieldVisual } from "./components/HeroShieldVisual";
import { HistoryList } from "./components/HistoryList";
import { Icon } from "./components/Icon";
import {
  DeleteAccountModal,
  DeleteConfirmModal,
  EmergencyHelpModal,
  PlusInfoModal,
  SafetyArticleModal,
  ScanDetailModal,
  SettingsModal,
  type DeleteTarget,
} from "./components/Modals";
import { NotificationsPopover } from "./components/NotificationsPopover";
import { RiskPanel } from "./components/RiskPanel";
import { Scanner } from "./components/Scanner";
import { useAuth } from "./context/AuthContext";
import { getFriendlyErrorMessage } from "./services/api";
import { fetchDashboardSummary, fetchHealth } from "./services/dashboard";
import {
  deleteScan,
  exportScansReport,
  fetchScanDetail,
  fetchScans,
} from "./services/history";
import { fetchNotifications, markNotificationRead } from "./services/notifications";
import {
  fetchEmergencyGuidance,
  fetchSafetyArticleDetail,
  fetchSafetyArticles,
} from "./services/safety";
import { fetchSettings } from "./services/settings";
import type {
  DashboardSummaryResponse,
  HealthResponse,
  HistoryListItem,
  NotificationItem,
  SafetyArticleDetail,
  SafetyArticleSummary,
  SafetyEmergencyResponse,
  ScanResult,
  SettingsResponse,
} from "./types/api";

type View = "overview" | "message" | "website" | "email" | "history" | "safety";

const navItems: { id: View; label: string; icon: string }[] = [
  { id: "overview", label: "Overview", icon: "grid" },
  { id: "message", label: "Message scanner", icon: "message" },
  { id: "website", label: "Website scanner", icon: "globe" },
  { id: "email", label: "Email analyzer", icon: "mail" },
  { id: "history", label: "Scan history", icon: "clock" },
  { id: "safety", label: "Safety centre", icon: "book" },
];

function Sidebar({
  active,
  onChange,
  open,
  close,
  historyBadgeCount,
  userName,
  userInitials,
  planTier,
  isDemo,
  onOpenSettings,
  onOpenPlus,
  onLogout,
  loggingOut,
}: {
  active: View;
  onChange: (v: View) => void;
  open: boolean;
  close: () => void;
  historyBadgeCount: number | null;
  userName: string;
  userInitials: string;
  planTier: string;
  isDemo: boolean;
  onOpenSettings: () => void;
  onOpenPlus: () => void;
  onLogout: () => void;
  loggingOut: boolean;
}) {
  return (
    <>
      {open && (
        <button
          type="button"
          className="sidebar-scrim"
          onClick={close}
          aria-label="Close menu"
        />
      )}
      <aside className={`sidebar ${open ? "sidebar-open" : ""}`}>
        <div className="side-head">
          <BrandLogo compact />
          <button
            type="button"
            className="mobile-close"
            onClick={close}
            aria-label="Close navigation menu"
          >
            <Icon name="x" />
          </button>
        </div>
        <div className="side-label">WORKSPACE</div>
        <nav aria-label="Primary navigation">
          {navItems.map((item) => (
            <button
              type="button"
              key={item.id}
              aria-current={active === item.id ? "page" : undefined}
              className={`nav-item ${active === item.id ? "active" : ""}`}
              onClick={() => {
                onChange(item.id);
                close();
              }}
            >
              <Icon name={item.icon} />
              <span>{item.label}</span>
              {item.id === "history" && historyBadgeCount !== null && (
                <b>{historyBadgeCount}</b>
              )}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="pro-card">
            <span>
              <Icon name="spark" size={16} /> Threatora Plus
            </span>
            <h4>Detect. Defend. Stay Ahead.</h4>
            <p>Continuous browser and inbox protection powered by Threatora.</p>
            <button type="button" onClick={onOpenPlus}>
              Explore Plus <Icon name="arrow" size={15} />
            </button>
          </div>
          <button
            type="button"
            className="profile"
            onClick={onOpenSettings}
            aria-label="Open privacy and account settings"
          >
            <span className="avatar">{userInitials}</span>
            <span>
              <strong>
                {userName}
                {isDemo && <span className="demo-pill sidebar-demo-pill">Demo</span>}
              </strong>
              <small>
                {planTier === "free" ? "Free protection" : planTier} · Settings
              </small>
            </span>
            <Icon name="chevron" size={16} />
          </button>
          <button
            type="button"
            className="logout-btn"
            onClick={onLogout}
            disabled={loggingOut}
            aria-label="Sign out"
          >
            <Icon name="logout" size={15} />
            <span>{loggingOut ? "Signing out..." : "Sign out"}</span>
          </button>
        </div>
      </aside>
    </>
  );
}

function Header({
  title,
  openMenu,
  health,
  healthError,
  unreadCount,
  notifOpen,
  onToggleNotif,
  notifLoading,
  notifError,
  notifications,
  markingNotifId,
  onMarkNotifRead,
  onRetryNotif,
  userInitials,
  onOpenSettings,
}: {
  title: string;
  openMenu: () => void;
  health: HealthResponse | null;
  healthError: string | null;
  unreadCount: number;
  notifOpen: boolean;
  onToggleNotif: () => void;
  notifLoading: boolean;
  notifError: string | null;
  notifications: NotificationItem[];
  markingNotifId: string | null;
  onMarkNotifRead: (id: string) => void;
  onRetryNotif: () => void;
  userInitials: string;
  onOpenSettings: () => void;
}) {
  const statusLabel = healthError
    ? "Backend offline"
    : health
      ? health.aiStatus === "available"
        ? "Protection active · Gemini AI"
        : "Protection active · Rule-based"
      : "Checking status...";

  const statusTone = healthError ? "offline" : health?.status === "degraded" ? "warn" : "";

  return (
    <header className="topbar">
      <button
        type="button"
        className="menu-button"
        onClick={openMenu}
        aria-label="Open navigation menu"
      >
        <Icon name="menu" />
      </button>
      <div>
        <h1>{title}</h1>
        <p>Threatora Shield · Detect. Defend. Stay Ahead.</p>
      </div>
      <div className="top-actions">
        <span className={`status ${statusTone}`}>
          <i /> {statusLabel}
        </span>
        <div className="notif-anchor">
          <button
            type="button"
            className="icon-button"
            onClick={onToggleNotif}
            aria-label="Open notifications"
            aria-expanded={notifOpen}
          >
            <Icon name="bell" />
            {unreadCount > 0 && (
              <span className="bell-badge" aria-label={`${unreadCount} unread`}>
                {unreadCount > 9 ? "9+" : unreadCount}
              </span>
            )}
          </button>
          <NotificationsPopover
            open={notifOpen}
            loading={notifLoading}
            error={notifError}
            items={notifications}
            markingId={markingNotifId}
            onClose={onToggleNotif}
            onMarkRead={onMarkNotifRead}
            onRetry={onRetryNotif}
          />
        </div>
        <button
          type="button"
          className="top-avatar top-avatar-btn"
          onClick={onOpenSettings}
          aria-label="Open account settings"
        >
          {userInitials}
        </button>
      </div>
    </header>
  );
}

function StatCard({
  icon,
  value,
  label,
  meta,
  tone,
}: {
  icon: string;
  value: string;
  label: string;
  meta: string;
  tone: string;
}) {
  return (
    <div className="stat-card">
      <span className={`stat-icon ${tone}`}>
        <Icon name={icon} />
      </span>
      <div>
        <p>{label}</p>
        <strong>{value}</strong>
        <small>{meta}</small>
      </div>
    </div>
  );
}

function Overview({
  isDemo,
  summary,
  summaryLoading,
  summaryError,
  riskBreakdown,
  onRetrySummary,
  showResult,
  setShowResult,
  onScanCompleted,
  onSelectScan,
  go,
}: {
  isDemo: boolean;
  summary: DashboardSummaryResponse | null;
  summaryLoading: boolean;
  summaryError: string | null;
  riskBreakdown: { safe: number; suspicious: number; highRisk: number };
  onRetrySummary: () => void;
  showResult: ScanResult | null;
  setShowResult: (r: ScanResult | null) => void;
  onScanCompleted: (r: ScanResult) => void;
  onSelectScan: (id: string) => void;
  go: (v: View) => void;
}) {
  const totalScans = summary ? String(summary.totalScans) : summaryLoading ? "—" : "0";
  const scansMeta = summary
    ? `+${summary.scansThisWeek} this week`
    : "Your scans";
  const threatsBlocked = summary ? String(summary.threatsBlocked) : summaryLoading ? "—" : "0";
  const threatsMeta = summary
    ? `${summary.threatsPercentage}% of your scans`
    : "High risk detected";
  const protectionScore = summary
    ? `${summary.protectionScore}%`
    : summaryLoading
      ? "—"
      : "—";
  const protectionMeta = summary?.protectionLabel || "Status unavailable";

  return (
    <>
      <section className="welcome">
        <div className="hero-copy">
          <span className="hero-kicker">
            <i /> THREATORA DEFENCE NETWORK · {isDemo ? "DEMO WORKSPACE" : "PRIVATE ACCOUNT"}
          </span>
          <h2>
            Detect. Defend.
            <br />
            <em>Stay Ahead.</em>
          </h2>
          <p>
            Real-time AI threat intelligence by Threatora Shield for suspicious messages,
            malicious links, and phishing emails.
          </p>
          <div className="hero-actions">
            <button type="button" onClick={() => go("message")}>
              <Icon name="spark" size={16} /> Start a smart scan
            </button>
            <span>
              <b>{summary ? `${summary.totalScans} Scans` : "0 Scans"}</b>
              <small>
                {isDemo && summary
                  ? `${summary.demoStats.demoRecordsCount} demo samples separate`
                  : "isolated to your account"}
              </small>
            </span>
          </div>
        </div>
        <div className="hero-visual">
          <HeroShieldVisual className="hero-svg-art" />
          <span className="hero-float float-top">
            <i /> Threatora active
          </span>
          <span className="hero-float float-bottom">
            <Icon name="spark" size={13} /> Hybrid Rules + Gemini
          </span>
        </div>
      </section>

      {summaryError && (
        <div className="inline-alert error banner-gap" role="alert">
          <Icon name="alert" size={15} />
          <span>{summaryError}</span>
          <button type="button" className="text-link-btn" onClick={onRetrySummary}>
            Retry
          </button>
        </div>
      )}

      <div className="stats-grid">
        <StatCard
          icon="search"
          label="Total scans"
          value={totalScans}
          meta={scansMeta}
          tone="blue"
        />
        <StatCard
          icon="alert"
          label="Threats blocked"
          value={threatsBlocked}
          meta={threatsMeta}
          tone="red"
        />
        <StatCard
          icon="shield"
          label="Protection score"
          value={protectionScore}
          meta={protectionMeta}
          tone="green"
        />
      </div>

      {summary && (
        <div className="risk-dist-bar">
          <span>
            <b>Your Risk Distribution:</b>{" "}
            <em className="dist-safe">{riskBreakdown.safe} Safe</em> ·{" "}
            <em className="dist-susp">{riskBreakdown.suspicious} Suspicious</em> ·{" "}
            <em className="dist-high">{riskBreakdown.highRisk} High Risk</em>
          </span>
          <span className="dist-note">{normalizeBrandCopy(summary.demoStats.note)}</span>
        </div>
      )}

      {showResult ? (
        <RiskPanel result={showResult} clear={() => setShowResult(null)} />
      ) : (
        <Scanner
          onResult={(res) => {
            setShowResult(res);
            onScanCompleted(res);
          }}
        />
      )}

      <div className="content-grid">
        <section className="panel recent">
          <div className="panel-head">
            <div>
              <h3>Recent scans</h3>
              <p>
                {isDemo
                  ? "Latest security checks (demo rows clearly labeled)"
                  : "Your private account security checks"}
              </p>
            </div>
            <button type="button" onClick={() => go("history")}>
              View all <Icon name="arrow" size={16} />
            </button>
          </div>
          <HistoryList
            items={summary?.recentScans || []}
            loading={summaryLoading && !summary}
            emptyMessage="No scan activity yet in Threatora Shield. Run your first scan above!"
            onSelect={onSelectScan}
          />
        </section>
        <section className="panel tip-panel">
          <span className="tip-label">WEEKLY SAFETY TIP</span>
          <div className="tip-art">
            <span className="tip-phone">
              <Icon name="message" size={30} />
              <i>!</i>
            </span>
            <span className="tip-lock">
              <Icon name="shield" size={22} />
            </span>
          </div>
          <h3>{summary?.weeklyTip.title || "Pause before you act"}</h3>
          <p>
            {summary?.weeklyTip.body ||
              "Scammers create urgency to stop you thinking clearly. Take a moment and verify the request independently."}
          </p>
          <button type="button" onClick={() => go("safety")}>
            Visit Safety Centre <Icon name="arrow" size={16} />
          </button>
        </section>
      </div>
    </>
  );
}

function HistoryPage({
  isDemo,
  refreshTick,
  onSelectScan,
  onRequestDelete,
  onNotify,
}: {
  isDemo: boolean;
  refreshTick: number;
  onSelectScan: (id: string) => void;
  onRequestDelete: (item: DeleteTarget) => void;
  onNotify: (msg: string) => void;
}) {
  const [searchInput, setSearchInput] = useState("");
  const [debouncedQ, setDebouncedQ] = useState("");
  const [typeFilter, setTypeFilter] = useState("all");
  const [riskFilter, setRiskFilter] = useState("all");
  const [includeDemo, setIncludeDemo] = useState(isDemo);
  const [page, setPage] = useState(1);
  const limit = 8;

  const [items, setItems] = useState<HistoryListItem[]>([]);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [demoIncluded, setDemoIncluded] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exporting, setExporting] = useState<"csv" | "json" | null>(null);

  useEffect(() => {
    setIncludeDemo(isDemo);
  }, [isDemo]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedQ(searchInput.trim());
      setPage(1);
    }, 300);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const effectiveIncludeDemo = isDemo ? includeDemo : false;

  const loadHistory = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchScans({
        q: debouncedQ || undefined,
        type: typeFilter,
        risk: riskFilter,
        include_demo: effectiveIncludeDemo,
        page,
        limit,
      });
      setItems(res.items);
      setTotal(res.pagination.total);
      setTotalPages(res.pagination.totalPages);
      setDemoIncluded(res.demoRecordsIncluded);
      if (page > res.pagination.totalPages) {
        setPage(res.pagination.totalPages);
      }
    } catch (err) {
      setError(getFriendlyErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [debouncedQ, typeFilter, riskFilter, effectiveIncludeDemo, page]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory, refreshTick]);

  const handleExport = async (format: "csv" | "json") => {
    if (exporting) return;
    setExporting(format);
    setError(null);
    try {
      const { blob, filename } = await exportScansReport(format, {
        q: debouncedQ || undefined,
        type: typeFilter,
        risk: riskFilter,
        include_demo: effectiveIncludeDemo,
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      onNotify(`Exported ${format.toUpperCase()} report (${filename}).`);
    } catch (err) {
      setError(getFriendlyErrorMessage(err));
    } finally {
      setExporting(null);
    }
  };

  return (
    <section className="page-panel">
      <div className="page-title">
        <div>
          <h2>Your scan history</h2>
          <p>
            Review the content you’ve checked and the threats we found.
            {isDemo && demoIncluded > 0 ? ` (${demoIncluded} demo sample rows shown)` : ""}
          </p>
        </div>
        <div className="export-group">
          <button
            type="button"
            className="secondary-button"
            onClick={() => void handleExport("csv")}
            disabled={exporting !== null}
          >
            <Icon name="upload" size={17} />{" "}
            {exporting === "csv" ? "Exporting..." : "Export CSV"}
          </button>
          <button
            type="button"
            className="secondary-button"
            onClick={() => void handleExport("json")}
            disabled={exporting !== null}
          >
            <Icon name="upload" size={17} />{" "}
            {exporting === "json" ? "Exporting..." : "Export JSON"}
          </button>
        </div>
      </div>

      <div className="history-tools">
        <div>
          <Icon name="search" size={18} />
          <input
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Search scans..."
            aria-label="Search scans"
          />
        </div>
        <select
          className="filter-select"
          aria-label="Filter by scan type"
          value={typeFilter}
          onChange={(e) => {
            setTypeFilter(e.target.value);
            setPage(1);
          }}
        >
          <option value="all">All scan types</option>
          <option value="message">Messages</option>
          <option value="website">Websites</option>
          <option value="email">Emails</option>
        </select>
        <select
          className="filter-select"
          aria-label="Filter by risk result"
          value={riskFilter}
          onChange={(e) => {
            setRiskFilter(e.target.value);
            setPage(1);
          }}
        >
          <option value="all">All results</option>
          <option value="HIGH RISK">HIGH RISK</option>
          <option value="SUSPICIOUS">SUSPICIOUS</option>
          <option value="SAFE">SAFE</option>
        </select>
        {isDemo && (
          <label className="demo-toggle-pill">
            <input
              type="checkbox"
              checked={includeDemo}
              onChange={(e) => {
                setIncludeDemo(e.target.checked);
                setPage(1);
              }}
            />
            <span>Demo samples</span>
          </label>
        )}
      </div>

      {error && (
        <div className="inline-alert error banner-gap" role="alert">
          <Icon name="alert" size={15} />
          <span>{error}</span>
          <button type="button" className="text-link-btn" onClick={() => void loadHistory()}>
            Retry
          </button>
        </div>
      )}

      <HistoryList
        items={items}
        loading={loading}
        emptyMessage={
          debouncedQ || typeFilter !== "all" || riskFilter !== "all"
            ? "No scans match your current filters."
            : "No scan history records yet."
        }
        onSelect={onSelectScan}
        onDelete={(item) =>
          onRequestDelete({ id: item.id, source: item.source, isDemo: item.isDemo })
        }
        showDelete
      />

      {total > 0 && (
        <div className="pagination-bar">
          <span>
            Showing page <strong>{page}</strong> of <strong>{totalPages}</strong> ({total}{" "}
            total)
          </span>
          <div className="pagination-actions">
            <button
              type="button"
              className="secondary-button"
              disabled={page <= 1 || loading}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
            >
              Previous
            </button>
            <button
              type="button"
              className="secondary-button"
              disabled={page >= totalPages || loading}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            >
              Next
            </button>
          </div>
        </div>
      )}
    </section>
  );
}

function SafetyPage({
  onOpenArticle,
  onOpenEmergency,
}: {
  onOpenArticle: (slug: string) => void;
  onOpenEmergency: () => void;
}) {
  const [search, setSearch] = useState("");
  const [debouncedQ, setDebouncedQ] = useState("");
  const [articles, setArticles] = useState<SafetyArticleSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedQ(search.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [search]);

  const loadArticles = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchSafetyArticles(debouncedQ || undefined);
      setArticles(res.articles);
    } catch (err) {
      setError(getFriendlyErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [debouncedQ]);

  useEffect(() => {
    void loadArticles();
  }, [loadArticles]);

  return (
    <>
      <section className="safety-hero">
        <span className="eyebrow">THREATORA SAFETY CENTRE</span>
        <h2>Knowledge is your strongest shield.</h2>
        <p>
          Practical cybersecurity guidance from Threatora Shield to spot fraud patterns early
          and protect everyone in your network.
        </p>
        <div className="safety-search">
          <Icon name="search" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search safety topics..."
            aria-label="Search safety topics"
          />
        </div>
      </section>

      {error && (
        <div className="inline-alert error banner-gap" role="alert">
          <Icon name="alert" size={15} />
          <span>{error}</span>
          <button type="button" className="text-link-btn" onClick={() => void loadArticles()}>
            Retry
          </button>
        </div>
      )}

      {loading && articles.length === 0 ? (
        <div className="empty-state panel banner-gap">Loading safety guides...</div>
      ) : articles.length === 0 ? (
        <div className="empty-state panel banner-gap">
          No safety guides matched "{debouncedQ}".
        </div>
      ) : (
        <div className="article-grid">
          {articles.map((a) => (
            <article key={a.slug}>
              <div className={`article-art ${a.color}`}>
                <span>
                  <Icon name={a.icon} size={34} />
                </span>
              </div>
              <div>
                <span>{a.tag}</span>
                <h3>{a.title}</h3>
                <p>{a.readTime}</p>
                <button type="button" onClick={() => onOpenArticle(a.slug)}>
                  Read guide <Icon name="arrow" size={15} />
                </button>
              </div>
            </article>
          ))}
        </div>
      )}

      <section className="emergency">
        <span>
          <Icon name="alert" />
        </span>
        <div>
          <h3>Think you’ve already been scammed?</h3>
          <p>Act quickly. Follow our step-by-step response guide to limit the damage.</p>
        </div>
        <button type="button" onClick={onOpenEmergency}>
          Get immediate help <Icon name="external" size={16} />
        </button>
      </section>
    </>
  );
}

export default function App() {
  const { user, status: authStatus, sessionNotice, logout, deleteAccount, updateLocalUserName } = useAuth();
  const [view, setView] = useState<View>("overview");
  const [mobileOpen, setMobileOpen] = useState(false);
  const [overviewResult, setOverviewResult] = useState<ScanResult | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const [loggingOut, setLoggingOut] = useState(false);

  // Dashboard & Health state
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [summary, setSummary] = useState<DashboardSummaryResponse | null>(null);
  const [summaryLoading, setSummaryLoading] = useState(false);
  const [summaryError, setSummaryError] = useState<string | null>(null);
  const [riskBreakdown, setRiskBreakdown] = useState({
    safe: 0,
    suspicious: 0,
    highRisk: 0,
  });

  // Notifications state
  const [notifOpen, setNotifOpen] = useState(false);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [notifLoading, setNotifLoading] = useState(false);
  const [notifError, setNotifError] = useState<string | null>(null);
  const [markingNotifId, setMarkingNotifId] = useState<string | null>(null);

  // Settings & Plus modal state
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsLoading, setSettingsLoading] = useState(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [settingsData, setSettingsData] = useState<SettingsResponse | null>(null);
  const [deleteAccountOpen, setDeleteAccountOpen] = useState(false);
  const [plusOpen, setPlusOpen] = useState(false);

  // History Detail & Delete modals
  const [detailOpen, setDetailOpen] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [detailData, setDetailData] = useState<ScanResult | null>(null);

  const [deleteTarget, setDeleteTarget] = useState<DeleteTarget | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  // Safety Article & Emergency modals
  const [articleOpen, setArticleOpen] = useState(false);
  const [articleLoading, setArticleLoading] = useState(false);
  const [articleError, setArticleError] = useState<string | null>(null);
  const [articleData, setArticleData] = useState<SafetyArticleDetail | null>(null);

  const [emergencyOpen, setEmergencyOpen] = useState(false);
  const [emergencyLoading, setEmergencyLoading] = useState(false);
  const [emergencyError, setEmergencyError] = useState<string | null>(null);
  const [emergencyData, setEmergencyData] = useState<SafetyEmergencyResponse | null>(null);

  const [toast, setToast] = useState<string | null>(null);

  const showToast = useCallback((message: string) => {
    setToast(message);
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = window.setTimeout(() => setToast(null), 3500);
    return () => window.clearTimeout(t);
  }, [toast]);

  const title = useMemo(
    () => navItems.find((n) => n.id === view)?.label || "Overview",
    [view],
  );

  useEffect(() => {
    document.title = user
      ? `${title} — Threatora Shield | Detect. Defend. Stay Ahead.`
      : "Threatora Shield — Detect. Defend. Stay Ahead.";
  }, [title, user]);

  const clearPrivateState = useCallback(() => {
    setView("overview");
    setMobileOpen(false);
    setOverviewResult(null);
    setSummary(null);
    setSummaryError(null);
    setRiskBreakdown({ safe: 0, suspicious: 0, highRisk: 0 });
    setNotifOpen(false);
    setNotifications([]);
    setUnreadCount(0);
    setNotifError(null);
    setSettingsOpen(false);
    setSettingsData(null);
    setDeleteAccountOpen(false);
    setDetailOpen(false);
    setDetailData(null);
    setDeleteTarget(null);
  }, []);

  const loadHealth = useCallback(async () => {
    try {
      const res = await fetchHealth();
      setHealth(res);
      setHealthError(null);
    } catch (err) {
      setHealthError(getFriendlyErrorMessage(err));
    }
  }, []);

  const loadSummary = useCallback(async () => {
    if (!user) return;
    setSummaryLoading(true);
    setSummaryError(null);
    try {
      const data = await fetchDashboardSummary(user.isDemo);
      setSummary(data);

      if (data.totalScans === 0) {
        setRiskBreakdown({ safe: 0, suspicious: 0, highRisk: 0 });
      } else {
        const realRes = await fetchScans({
          include_demo: false,
          page: 1,
          limit: 50,
        });
        let safe = 0;
        let suspicious = 0;
        let highRisk = 0;
        for (const item of realRes.items) {
          if (item.riskLevel === "SAFE") safe += 1;
          else if (item.riskLevel === "SUSPICIOUS") suspicious += 1;
          else highRisk += 1;
        }
        setRiskBreakdown({ safe, suspicious, highRisk });
      }
    } catch (err) {
      setSummaryError(getFriendlyErrorMessage(err));
    } finally {
      setSummaryLoading(false);
    }
  }, [user]);

  const loadNotifications = useCallback(async () => {
    if (!user) return;
    setNotifLoading(true);
    setNotifError(null);
    try {
      const data = await fetchNotifications();
      setNotifications(data.items);
      setUnreadCount(data.unreadCount);
    } catch (err) {
      setNotifError(getFriendlyErrorMessage(err));
    } finally {
      setNotifLoading(false);
    }
  }, [user]);

  useEffect(() => {
    if (authStatus === "authenticated" && user) {
      void loadHealth();
      void loadSummary();
      void loadNotifications();
    } else if (authStatus === "unauthenticated") {
      clearPrivateState();
    }
  }, [authStatus, user?.id, loadHealth, loadSummary, loadNotifications, clearPrivateState]);

  const handleScanCompleted = useCallback(() => {
    setRefreshTick((t) => t + 1);
    void loadSummary();
    void loadNotifications();
  }, [loadSummary, loadNotifications]);

  const handleLogout = async () => {
    if (loggingOut) return;
    setLoggingOut(true);
    try {
      await logout();
      clearPrivateState();
    } finally {
      setLoggingOut(false);
    }
  };

  const handleOpenSettings = async () => {
    if (!user) return;
    setSettingsOpen(true);
    setSettingsLoading(true);
    setSettingsError(null);
    try {
      const data = await fetchSettings();
      setSettingsData(data);
    } catch (err) {
      setSettingsError(getFriendlyErrorMessage(err));
    } finally {
      setSettingsLoading(false);
    }
  };

  const handleOpenScanDetail = async (scanId: string) => {
    setDetailOpen(true);
    setDetailLoading(true);
    setDetailError(null);
    setDetailData(null);
    try {
      const data = await fetchScanDetail(scanId);
      setDetailData(data);
    } catch (err) {
      setDetailError(getFriendlyErrorMessage(err));
    } finally {
      setDetailLoading(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget || deleting) return;
    setDeleting(true);
    setDeleteError(null);
    try {
      await deleteScan(deleteTarget.id);
      const deletedId = deleteTarget.id;
      setDeleteTarget(null);
      if (detailData?.id === deletedId) {
        setDetailOpen(false);
        setDetailData(null);
      }
      if (overviewResult?.id === deletedId) {
        setOverviewResult(null);
      }
      setRefreshTick((t) => t + 1);
      void loadSummary();
      showToast("Scan deleted from history.");
    } catch (err) {
      setDeleteError(getFriendlyErrorMessage(err));
    } finally {
      setDeleting(false);
    }
  };

  const handleOpenArticle = async (slug: string) => {
    setArticleOpen(true);
    setArticleLoading(true);
    setArticleError(null);
    setArticleData(null);
    try {
      const data = await fetchSafetyArticleDetail(slug);
      setArticleData(data);
    } catch (err) {
      setArticleError(getFriendlyErrorMessage(err));
    } finally {
      setArticleLoading(false);
    }
  };

  const handleOpenEmergency = async () => {
    setEmergencyOpen(true);
    setEmergencyLoading(true);
    setEmergencyError(null);
    try {
      const data = await fetchEmergencyGuidance();
      setEmergencyData(data);
    } catch (err) {
      setEmergencyError(getFriendlyErrorMessage(err));
    } finally {
      setEmergencyLoading(false);
    }
  };

  const handleMarkNotifRead = async (id: string) => {
    setMarkingNotifId(id);
    try {
      await markNotificationRead(id);
      setNotifications((prev) =>
        prev.map((n) => (n.id === id ? { ...n, read: true } : n)),
      );
      setUnreadCount((c) => Math.max(0, c - 1));
    } catch (err) {
      showToast(getFriendlyErrorMessage(err));
    } finally {
      setMarkingNotifId(null);
    }
  };

  // Guard protected application routes: never render dashboard or private data while unauthenticated
  if (authStatus === "loading") {
    return (
      <div className="auth-shell">
        <div className="auth-loading-card">
          <div className="logo-mark">
            <BrandMark size={48} />
          </div>
          <p>Verifying Threatora Shield session...</p>
        </div>
      </div>
    );
  }

  if (!user) {
    return <AuthScreen initialNotice={sessionNotice} />;
  }

  const userName = settingsData?.user.fullName || summary?.user.fullName || user.fullName;
  const userInitials = settingsData?.user.initials || summary?.user.initials || user.initials;
  const planTier = settingsData?.user.planTier || summary?.user.planTier || user.planTier;
  const sidebarHistoryCount = summary
    ? summary.totalScans + (user.isDemo ? summary.demoStats.demoRecordsCount : 0)
    : null;

  return (
    <div className="app-shell">
      <Sidebar
        active={view}
        onChange={(nextView) => {
          setView(nextView);
          setNotifOpen(false);
        }}
        open={mobileOpen}
        close={() => setMobileOpen(false)}
        historyBadgeCount={sidebarHistoryCount}
        userName={userName}
        userInitials={userInitials}
        planTier={planTier}
        isDemo={user.isDemo}
        onOpenSettings={() => void handleOpenSettings()}
        onOpenPlus={() => setPlusOpen(true)}
        onLogout={() => void handleLogout()}
        loggingOut={loggingOut}
      />
      <main className="main">
        <Header
          title={title}
          openMenu={() => setMobileOpen(true)}
          health={health}
          healthError={healthError}
          unreadCount={unreadCount}
          notifOpen={notifOpen}
          onToggleNotif={() => {
            const next = !notifOpen;
            setNotifOpen(next);
            if (next) void loadNotifications();
          }}
          notifLoading={notifLoading}
          notifError={notifError}
          notifications={notifications}
          markingNotifId={markingNotifId}
          onMarkNotifRead={(id) => void handleMarkNotifRead(id)}
          onRetryNotif={() => void loadNotifications()}
          userInitials={userInitials}
          onOpenSettings={() => void handleOpenSettings()}
        />
        <div className="main-content">
          {view === "overview" && (
            <Overview
              isDemo={user.isDemo}
              summary={summary}
              summaryLoading={summaryLoading}
              summaryError={summaryError}
              riskBreakdown={riskBreakdown}
              onRetrySummary={() => void loadSummary()}
              showResult={overviewResult}
              setShowResult={setOverviewResult}
              onScanCompleted={handleScanCompleted}
              onSelectScan={(id) => void handleOpenScanDetail(id)}
              go={setView}
            />
          )}
          {view === "message" && (
            <DedicatedScanner
              key={`${user.id}-message`}
              type="message"
              onScanComplete={handleScanCompleted}
            />
          )}
          {view === "website" && (
            <DedicatedScanner
              key={`${user.id}-website`}
              type="website"
              onScanComplete={handleScanCompleted}
            />
          )}
          {view === "email" && (
            <DedicatedScanner
              key={`${user.id}-email`}
              type="email"
              onScanComplete={handleScanCompleted}
            />
          )}
          {view === "history" && (
            <HistoryPage
              isDemo={user.isDemo}
              refreshTick={refreshTick}
              onSelectScan={(id) => void handleOpenScanDetail(id)}
              onRequestDelete={(target) => {
                setDeleteError(null);
                setDeleteTarget(target);
              }}
              onNotify={showToast}
            />
          )}
          {view === "safety" && (
            <SafetyPage
              onOpenArticle={(slug) => void handleOpenArticle(slug)}
              onOpenEmergency={() => void handleOpenEmergency()}
            />
          )}
        </div>
        <footer className="app-footer">
          <span>
            <strong>Threatora Shield</strong> · AI Cybersecurity &amp; Digital Threat Detection
          </span>
          <span className="app-footer-tagline">Detect. Defend. Stay Ahead.</span>
        </footer>
      </main>

      <ScanDetailModal
        open={detailOpen}
        loading={detailLoading}
        error={detailError}
        detail={detailData}
        onClose={() => setDetailOpen(false)}
        onDeleteRequest={(scan) => {
          setDeleteError(null);
          setDeleteTarget({
            id: scan.id,
            source: scan.sourcePreview,
            isDemo: scan.isDemo,
          });
        }}
      />

      <DeleteConfirmModal
        target={deleteTarget}
        deleting={deleting}
        error={deleteError}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => void handleConfirmDelete()}
      />

      <SafetyArticleModal
        open={articleOpen}
        loading={articleLoading}
        error={articleError}
        article={articleData}
        onClose={() => setArticleOpen(false)}
      />

      <EmergencyHelpModal
        open={emergencyOpen}
        loading={emergencyLoading}
        error={emergencyError}
        data={emergencyData}
        onClose={() => setEmergencyOpen(false)}
      />

      <SettingsModal
        open={settingsOpen}
        loading={settingsLoading}
        error={settingsError}
        settings={settingsData}
        onClose={() => setSettingsOpen(false)}
        onUpdated={(next) => {
          setSettingsData(next);
          updateLocalUserName(next.user.fullName, next.user.initials);
          void loadSummary();
        }}
        onNotify={showToast}
        onDeleteAccountRequest={
          !user.isDemo
            ? () => {
                setSettingsOpen(false);
                setDeleteAccountOpen(true);
              }
            : undefined
        }
      />

      <DeleteAccountModal
        open={deleteAccountOpen}
        userEmail={user.email}
        onCancel={() => setDeleteAccountOpen(false)}
        onConfirm={async (password) => {
          await deleteAccount(password);
          clearPrivateState();
        }}
      />

      <PlusInfoModal
        open={plusOpen}
        userName={userName}
        isDemo={user.isDemo}
        onClose={() => setPlusOpen(false)}
      />

      {toast && (
        <div className="toast-banner" role="status" aria-live="polite">
          <Icon name="check" size={16} />
          <span>{toast}</span>
        </div>
      )}
    </div>
  );
}
