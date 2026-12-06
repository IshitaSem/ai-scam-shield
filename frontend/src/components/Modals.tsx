import { useEffect, useState, type ReactNode } from "react";
import { getFriendlyErrorMessage } from "@/services/api";
import { updateSettings } from "@/services/settings";
import type {
  HistoryListItem,
  SafetyArticleDetail,
  SafetyEmergencyResponse,
  ScanResult,
  SettingsResponse,
} from "@/types/api";
import { normalizeBrandCopy } from "./BrandLogo";
import { Icon } from "./Icon";
import { RiskPanel } from "./RiskPanel";

function ModalShell({
  title,
  onClose,
  wide = false,
  children,
}: {
  title: string;
  onClose: () => void;
  wide?: boolean;
  children: ReactNode;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className={`modal-card ${wide ? "modal-wide" : ""}`}>
        <div className="modal-head">
          <h3>{title}</h3>
          <button
            type="button"
            className="result-close modal-x"
            onClick={onClose}
            aria-label={`Close ${title}`}
          >
            <Icon name="x" size={18} />
          </button>
        </div>
        <div className="modal-body">{children}</div>
      </div>
    </div>
  );
}

export function ScanDetailModal({
  open,
  loading,
  error,
  detail,
  onClose,
  onDeleteRequest,
}: {
  open: boolean;
  loading: boolean;
  error: string | null;
  detail: ScanResult | null;
  onClose: () => void;
  onDeleteRequest: (scan: ScanResult) => void;
}) {
  if (!open) return null;

  return (
    <ModalShell title="Scan Assessment Details" onClose={onClose} wide>
      {loading ? (
        <div className="empty-state">Loading scan report...</div>
      ) : error ? (
        <div className="inline-alert error">
          <Icon name="alert" size={15} />
          <span>{error}</span>
        </div>
      ) : detail ? (
        <div>
          <RiskPanel result={detail} compact />
          <div className="modal-footer-actions">
            <span className="modal-meta-id">
              Record ID: {detail.id} · {new Date(detail.createdAt).toLocaleString()}
            </span>
            {!detail.isDemo && (
              <button
                type="button"
                className="danger-outline-btn"
                onClick={() => onDeleteRequest(detail)}
              >
                <Icon name="trash" size={14} /> Delete scan
              </button>
            )}
          </div>
        </div>
      ) : null}
    </ModalShell>
  );
}

export function DeleteConfirmModal({
  target,
  deleting,
  error,
  onCancel,
  onConfirm,
}: {
  target: { id: string; source: string; isDemo: boolean } | null;
  deleting: boolean;
  error: string | null;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  if (!target) return null;

  return (
    <ModalShell title="Delete Scan Record" onClose={onCancel}>
      <p className="modal-copy">
        Are you sure you want to remove{" "}
        <strong>{target.source}</strong>
        {target.isDemo ? " (Demo sample)" : ""} from scan history? This action cannot be
        undone.
      </p>
      {error && (
        <div className="inline-alert error">
          <Icon name="alert" size={15} />
          <span>{error}</span>
        </div>
      )}
      <div className="modal-footer-actions">
        <button
          type="button"
          className="secondary-button"
          onClick={onCancel}
          disabled={deleting}
        >
          Cancel
        </button>
        <button
          type="button"
          className="danger-solid-btn"
          onClick={onConfirm}
          disabled={deleting}
        >
          <Icon name={deleting ? "loader" : "trash"} size={15} className={deleting ? "spin" : undefined} />
          {deleting ? "Deleting..." : "Confirm delete"}
        </button>
      </div>
    </ModalShell>
  );
}

export function SafetyArticleModal({
  open,
  loading,
  error,
  article,
  onClose,
}: {
  open: boolean;
  loading: boolean;
  error: string | null;
  article: SafetyArticleDetail | null;
  onClose: () => void;
}) {
  if (!open) return null;

  return (
    <ModalShell title={article?.title || "Safety Guide"} onClose={onClose} wide>
      {loading ? (
        <div className="empty-state">Loading guide...</div>
      ) : error ? (
        <div className="inline-alert error">
          <Icon name="alert" size={15} />
          <span>{error}</span>
        </div>
      ) : article ? (
        <div className="article-detail">
          <div className="article-detail-meta">
            <span className="meta-pill neutral">{article.tag}</span>
            <span>{article.readTime}</span>
          </div>
          <p className="article-summary">{article.summary}</p>
          {article.sections.map((sec, idx) => (
            <div className="article-section" key={idx}>
              <h4>{sec.heading}</h4>
              <p>{sec.body}</p>
              {sec.checklist.length > 0 && (
                <ul>
                  {sec.checklist.map((item, cIdx) => (
                    <li key={cIdx}>
                      <Icon name="check" size={14} />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ))}
        </div>
      ) : null}
    </ModalShell>
  );
}

export function EmergencyHelpModal({
  open,
  loading,
  error,
  data,
  onClose,
}: {
  open: boolean;
  loading: boolean;
  error: string | null;
  data: SafetyEmergencyResponse | null;
  onClose: () => void;
}) {
  if (!open) return null;

  return (
    <ModalShell title="Immediate Scam Response Guide" onClose={onClose} wide>
      {loading ? (
        <div className="empty-state">Loading emergency steps...</div>
      ) : error ? (
        <div className="inline-alert error">
          <Icon name="alert" size={15} />
          <span>{error}</span>
        </div>
      ) : data ? (
        <div className="emergency-detail">
          <div className="emergency-banner-top">
            <Icon name="alert" size={20} />
            <div>
              <h4>{data.headline}</h4>
              <p>{data.summary}</p>
            </div>
          </div>

          <div className="emergency-steps">
            {data.steps.map((st) => (
              <div className="emergency-step-card" key={st.step}>
                <span className={`step-badge pri-${st.priority}`}>{st.step}</span>
                <div>
                  <strong>{st.title}</strong>
                  <p>{st.description}</p>
                </div>
              </div>
            ))}
          </div>

          <h4 className="helpline-heading">Official Reporting Channels</h4>
          <div className="helpline-grid">
            {data.helplines.map((help) => {
              const safeHref = help.url.startsWith("https://") ? help.url : "#";
              return (
                <div className="helpline-card" key={help.region}>
                  <strong>{help.region}</strong>
                  <small>{help.channel}</small>
                  <span>{help.contact}</span>
                  {safeHref !== "#" && (
                    <a href={safeHref} target="_blank" rel="noopener noreferrer">
                      Visit official portal <Icon name="external" size={12} />
                    </a>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      ) : null}
    </ModalShell>
  );
}

export function SettingsModal({
  open,
  loading,
  error,
  settings,
  onClose,
  onUpdated,
  onNotify,
  onDeleteAccountRequest,
}: {
  open: boolean;
  loading: boolean;
  error: string | null;
  settings: SettingsResponse | null;
  onClose: () => void;
  onUpdated: (next: SettingsResponse) => void;
  onNotify: (msg: string) => void;
  onDeleteAccountRequest?: () => void;
}) {
  const [fullName, setFullName] = useState("");
  const [saveScanHistory, setSaveScanHistory] = useState(true);
  const [storeRedactedOnly, setStoreRedactedOnly] = useState(true);
  const [realTimeAlerts, setRealTimeAlerts] = useState(true);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  useEffect(() => {
    if (settings) {
      setFullName(settings.user.fullName);
      setSaveScanHistory(settings.saveScanHistory);
      setStoreRedactedOnly(settings.storeRedactedOnly);
      setRealTimeAlerts(settings.realTimeAlerts);
      setSaveError(null);
    }
  }, [settings, open]);

  if (!open) return null;

  const handleSave = async () => {
    if (saving) return;
    const trimmedName = fullName.trim();
    if (trimmedName.length < 2) {
      setSaveError("Display name must be at least 2 characters.");
      return;
    }
    setSaving(true);
    setSaveError(null);
    try {
      const updated = await updateSettings({
        fullName: trimmedName,
        saveScanHistory,
        storeRedactedOnly,
        realTimeAlerts,
      });
      onUpdated(updated);
      onNotify("Privacy settings saved.");
      onClose();
    } catch (err) {
      setSaveError(getFriendlyErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <ModalShell title="Account & Privacy Settings" onClose={onClose}>
      {loading ? (
        <div className="empty-state">Loading settings...</div>
      ) : error ? (
        <div className="inline-alert error">
          <Icon name="alert" size={15} />
          <span>{error}</span>
        </div>
      ) : settings ? (
        <div className="settings-form">
          <div className="settings-user-card">
            <span className="avatar">{settings.user.initials}</span>
            <div>
              <strong>{settings.user.fullName}</strong>
              <small>
                {settings.user.email} · {settings.user.planTier === "free" ? "Free protection" : settings.user.planTier}
                {settings.user.isDemo ? " · Demo account" : ""}
              </small>
            </div>
          </div>

          <div className="setting-field">
            <label htmlFor="settings-display-name">Display name</label>
            <input
              id="settings-display-name"
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              maxLength={120}
              disabled={saving}
            />
          </div>

          <label className="toggle-row">
            <div>
              <strong>Save scan history</strong>
              <small>Store scan verdicts and redacted previews in history</small>
            </div>
            <input
              type="checkbox"
              checked={saveScanHistory}
              onChange={(e) => setSaveScanHistory(e.target.checked)}
              disabled={saving}
            />
          </label>

          <label className="toggle-row">
            <div>
              <strong>Store redacted previews only</strong>
              <small>Mask OTPs, card numbers, and phone numbers in saved previews</small>
            </div>
            <input
              type="checkbox"
              checked={storeRedactedOnly}
              onChange={(e) => setStoreRedactedOnly(e.target.checked)}
              disabled={saving}
            />
          </label>

          <label className="toggle-row">
            <div>
              <strong>Real-time high-risk alerts</strong>
              <small>Generate an alert notification when HIGH RISK threats are saved</small>
            </div>
            <input
              type="checkbox"
              checked={realTimeAlerts}
              onChange={(e) => setRealTimeAlerts(e.target.checked)}
              disabled={saving}
            />
          </label>

          <div className="privacy-note-box">
            <Icon name="shield" size={16} />
            <span>{normalizeBrandCopy(settings.privacyPolicySummary)}</span>
          </div>

          {!settings.user.isDemo && onDeleteAccountRequest && (
            <div className="danger-zone-box">
              <div>
                <strong>Delete account &amp; data</strong>
                <small>
                  Permanently remove your profile, privacy settings, alerts, and scan history.
                </small>
              </div>
              <button
                type="button"
                className="danger-outline-btn"
                onClick={onDeleteAccountRequest}
                disabled={saving}
              >
                <Icon name="trash" size={14} /> Delete account
              </button>
            </div>
          )}

          {saveError && (
            <div className="inline-alert error">
              <Icon name="alert" size={15} />
              <span>{saveError}</span>
            </div>
          )}

          <div className="modal-footer-actions">
            <button
              type="button"
              className="secondary-button"
              onClick={onClose}
              disabled={saving}
            >
              Cancel
            </button>
            <button
              type="button"
              className="primary-button modal-save-btn"
              onClick={handleSave}
              disabled={saving}
            >
              {saving ? "Saving..." : "Save preferences"}
            </button>
          </div>
        </div>
      ) : null}
    </ModalShell>
  );
}

export function PlusInfoModal({
  open,
  userName,
  isDemo,
  onClose,
}: {
  open: boolean;
  userName: string;
  isDemo: boolean;
  onClose: () => void;
}) {
  if (!open) return null;

  return (
    <ModalShell title="Threatora Shield — Plan Details" onClose={onClose}>
      <p className="modal-copy">
        Signed in as <strong>{userName}</strong> ({isDemo ? "Demo Mode · Free tier" : "Private Account · Free tier"}).
        Core Threatora Shield scanning for Messages, Websites, Emails, History Export, Safety Centre, and Privacy Controls
        is included with no paid subscription required.
      </p>
      <div className="privacy-note-box">
        <Icon name="info" size={16} />
        <span>
          Real-time browser extension and inbox plugins for Threatora are outside this web workspace’s scope.
        </span>
      </div>
      <div className="modal-footer-actions">
        <button type="button" className="primary-button modal-save-btn" onClick={onClose}>
          Got it
        </button>
      </div>
    </ModalShell>
  );
}

export function DeleteAccountModal({
  open,
  userEmail,
  onCancel,
  onConfirm,
}: {
  open: boolean;
  userEmail: string;
  onCancel: () => void;
  onConfirm: (password: string) => Promise<void>;
}) {
  const [password, setPassword] = useState("");
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setPassword("");
      setError(null);
      setDeleting(false);
    }
  }, [open]);

  if (!open) return null;

  const handleSubmit = async () => {
    if (deleting) return;
    if (!password) {
      setError("Please enter your password to confirm account deletion.");
      return;
    }
    setDeleting(true);
    setError(null);
    try {
      await onConfirm(password);
    } catch (err) {
      setError(getFriendlyErrorMessage(err));
    } finally {
      setDeleting(false);
    }
  };

  return (
    <ModalShell title="Delete Your Account" onClose={() => !deleting && onCancel()}>
      <div className="inline-alert error" role="alert">
        <Icon name="alert" size={16} />
        <span>
          This action is permanent and cannot be undone. Your account ({userEmail}), scan history,
          notifications, and preferences will be erased immediately.
        </span>
      </div>

      <div className="setting-field" style={{ marginTop: 12 }}>
        <label htmlFor="delete-account-password">Confirm your password</label>
        <input
          id="delete-account-password"
          type="password"
          autoComplete="current-password"
          placeholder="Enter current password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          maxLength={128}
          disabled={deleting}
        />
      </div>

      {error && (
        <div className="inline-alert error" role="alert" style={{ marginTop: 10 }}>
          <Icon name="alert" size={15} />
          <span>{error}</span>
        </div>
      )}

      <div className="modal-footer-actions">
        <button
          type="button"
          className="secondary-button"
          onClick={onCancel}
          disabled={deleting}
        >
          Cancel
        </button>
        <button
          type="button"
          className="danger-solid-btn"
          onClick={() => void handleSubmit()}
          disabled={deleting || !password}
        >
          <Icon name={deleting ? "loader" : "trash"} size={15} className={deleting ? "spin" : undefined} />
          {deleting ? "Deleting account..." : "Permanently delete"}
        </button>
      </div>
    </ModalShell>
  );
}

export type DeleteTarget = Pick<HistoryListItem, "id" | "source" | "isDemo">;
