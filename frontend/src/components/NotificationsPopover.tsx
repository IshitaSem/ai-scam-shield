import { getFriendlyErrorMessage } from "@/services/api";
import type { NotificationItem } from "@/types/api";
import { normalizeBrandCopy } from "./BrandLogo";
import { Icon } from "./Icon";

function formatNotifTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function NotificationsPopover({
  open,
  loading,
  error,
  items,
  markingId,
  onClose,
  onMarkRead,
  onRetry,
}: {
  open: boolean;
  loading: boolean;
  error: string | null;
  items: NotificationItem[];
  markingId: string | null;
  onClose: () => void;
  onMarkRead: (id: string) => void;
  onRetry: () => void;
}) {
  if (!open) return null;

  return (
    <div className="notif-popover" role="dialog" aria-label="Notifications">
      <div className="notif-head">
        <strong>Notifications</strong>
        <button
          type="button"
          className="modal-close-sm"
          onClick={onClose}
          aria-label="Close notifications"
        >
          <Icon name="x" size={15} />
        </button>
      </div>

      <div className="notif-body">
        {loading && items.length === 0 ? (
          <div className="empty-state">Loading notifications...</div>
        ) : error ? (
          <div className="inline-alert error">
            <Icon name="alert" size={14} />
            <span>{getFriendlyErrorMessage(error)}</span>
            <button type="button" className="text-link-btn" onClick={onRetry}>
              Retry
            </button>
          </div>
        ) : items.length === 0 ? (
          <div className="empty-state">No Threatora alerts yet.</div>
        ) : (
          items.map((item) => (
            <div
              key={item.id}
              className={`notif-item ${item.read ? "read" : "unread"} sev-${item.severity}`}
            >
              <div className="notif-item-top">
                <span className="notif-title">
                  {!item.read && <i className="unread-dot" />}
                  {normalizeBrandCopy(item.title)}
                </span>
                {item.isDemo && <span className="demo-pill">Demo</span>}
              </div>
              <p>{normalizeBrandCopy(item.body)}</p>
              <div className="notif-foot">
                <small>{formatNotifTime(item.createdAt)}</small>
                {!item.read && (
                  <button
                    type="button"
                    className="text-link-btn"
                    onClick={() => onMarkRead(item.id)}
                    disabled={markingId === item.id}
                  >
                    {markingId === item.id ? "Marking..." : "Mark as read"}
                  </button>
                )}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
