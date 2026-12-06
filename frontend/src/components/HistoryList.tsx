import type { HistoryListItem, RiskLevel } from "@/types/api";
import { Icon } from "./Icon";

function riskClass(riskLevel: RiskLevel): string {
  if (riskLevel === "HIGH RISK") return "critical";
  if (riskLevel === "SUSPICIOUS") return "suspicious";
  return "safe";
}

function typeLabel(type: HistoryListItem["type"]): string {
  if (type === "website") return "Website";
  if (type === "message") return "Message";
  return "Email";
}

export function HistoryList({
  items,
  loading = false,
  emptyMessage = "No scans found yet.",
  onSelect,
  onDelete,
  showDelete = false,
}: {
  items: HistoryListItem[];
  loading?: boolean;
  emptyMessage?: string;
  onSelect?: (id: string) => void;
  onDelete?: (item: HistoryListItem) => void;
  showDelete?: boolean;
}) {
  if (loading) {
    return (
      <div className="history-list" aria-busy="true">
        {[0, 1, 2, 3].map((idx) => (
          <div className="history-row skeleton-row" key={idx}>
            <span className="skeleton-box sk-icon" />
            <div className="history-source">
              <span className="skeleton-box sk-line" />
              <span className="skeleton-box sk-sub" />
            </div>
            <span className="skeleton-box sk-pill" />
            <span className="skeleton-box sk-score" />
            <span />
          </div>
        ))}
      </div>
    );
  }

  if (items.length === 0) {
    return <div className="empty-state">{emptyMessage}</div>;
  }

  return (
    <div className="history-list">
      {items.map((item) => (
        <div className="history-row" key={item.id}>
          <span className={`type-icon ${item.type}`}>
            <Icon
              name={
                item.type === "website"
                  ? "globe"
                  : item.type === "message"
                    ? "message"
                    : "mail"
              }
              size={18}
            />
          </span>
          <div className="history-source">
            <strong>
              {item.source}
              {item.isDemo && <span className="demo-pill inline-demo">Demo</span>}
            </strong>
            <small>
              {typeLabel(item.type)} · {item.relativeTime}
              {item.verificationStatus === "unverified" ? " · Unverified" : ""}
            </small>
          </div>
          <span className={`risk-tag ${riskClass(item.riskLevel)}`}>
            <i />
            {item.riskLevel}
          </span>
          <span className="score">
            {item.riskScore}
            <small>/100</small>
          </span>
          <div className="row-actions">
            {showDelete && onDelete && !item.isDemo && (
              <button
                type="button"
                className="row-delete-btn"
                onClick={() => onDelete(item)}
                aria-label={`Delete scan ${item.source}`}
                title="Delete scan"
              >
                <Icon name="trash" size={15} />
              </button>
            )}
            <button
              type="button"
              onClick={() => onSelect?.(item.id)}
              aria-label={`View scan details for ${item.source}`}
              title="View details"
            >
              <Icon name="arrow" size={17} />
            </button>
          </div>
        </div>
      ))}
    </div>
  );
}
