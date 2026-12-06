import { useState } from "react";
import { getFriendlyErrorMessage } from "@/services/api";
import { scanEmail, scanMessage, scanWebsite } from "@/services/scans";
import type { ScanResult, ScanType } from "@/types/api";
import { Icon } from "./Icon";

export function validateScanInput(
  mode: ScanType,
  value: string,
): string | null {
  const trimmed = value.trim();
  if (!trimmed) {
    if (mode === "website") return "Please enter a website URL to scan.";
    if (mode === "email") return "Please paste the email content to analyze.";
    return "Please paste a message to analyze.";
  }
  if (mode === "message") {
    if (trimmed.length < 5) return "Message must be at least 5 characters.";
    if (trimmed.length > 5000) return "Message cannot exceed 5,000 characters.";
  } else if (mode === "website") {
    if (trimmed.length > 2048) return "URL cannot exceed 2,048 characters.";
    if (/\s/.test(trimmed)) return "URL cannot contain spaces.";
    const lowered = trimmed.toLowerCase();
    if (
      lowered.startsWith("javascript:") ||
      lowered.startsWith("data:") ||
      lowered.startsWith("file:")
    ) {
      return "Unsupported URL scheme. Only http:// and https:// URLs are allowed.";
    }
  } else if (mode === "email") {
    if (trimmed.length < 10) return "Email content must be at least 10 characters.";
    if (trimmed.length > 10000) return "Email content cannot exceed 10,000 characters.";
  }
  return null;
}

export function Scanner({ onResult }: { onResult: (result: ScanResult) => void }) {
  const [mode, setMode] = useState<ScanType>("message");
  const [value, setValue] = useState("");
  const [emailSender, setEmailSender] = useState("");
  const [emailSubject, setEmailSubject] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const maxLimit = mode === "website" ? 2048 : mode === "email" ? 10000 : 5000;
  const placeholders: Record<ScanType, string> = {
    message: "Paste a suspicious text message, social media DM or chat here...",
    website: "Enter a website address, e.g. https://example.com",
    email: "Paste the full email content, including the subject and sender...",
  };

  const handleModeChange = (nextMode: ScanType) => {
    if (loading) return;
    setMode(nextMode);
    setError(null);
  };

  const handleScan = async () => {
    if (loading) return;
    const validationError = validateScanInput(mode, value);
    if (validationError) {
      setError(validationError);
      return;
    }

    setError(null);
    setLoading(true);
    try {
      let res: ScanResult;
      if (mode === "message") {
        res = await scanMessage({ content: value.trim() });
      } else if (mode === "website") {
        res = await scanWebsite({ url: value.trim() });
      } else {
        res = await scanEmail({
          content: value.trim(),
          sender: emailSender.trim() || undefined,
          subject: emailSubject.trim() || undefined,
        });
      }
      onResult(res);
    } catch (err) {
      setError(getFriendlyErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="scanner-card">
      <div className="scanner-head">
        <div>
          <span className="eyebrow">
            <Icon name="spark" size={15} /> THREATORA THREAT ANALYSIS
          </span>
          <h2>Check something suspicious</h2>
          <p>Threatora Shield checks for scam patterns, deceptive links and social engineering.</p>
        </div>
        <span className="private-badge">
          <Icon name="shield" size={15} /> Redacted preview storage
        </span>
      </div>
      <div className="scan-tabs" role="tablist" aria-label="Scanner type">
        {(["message", "website", "email"] as const).map((item) => (
          <button
            type="button"
            role="tab"
            aria-selected={mode === item}
            key={item}
            onClick={() => handleModeChange(item)}
            className={mode === item ? "active" : ""}
            disabled={loading}
          >
            <Icon
              name={
                item === "message" ? "message" : item === "website" ? "globe" : "mail"
              }
              size={18}
            />
            {item === "message"
              ? "Message"
              : item === "website"
                ? "Website / URL"
                : "Email"}
          </button>
        ))}
      </div>

      {mode === "email" && (
        <div className="email-meta-row">
          <input
            type="text"
            value={emailSender}
            onChange={(e) => setEmailSender(e.target.value)}
            placeholder="Sender (optional), e.g. billing@example.com"
            maxLength={320}
            disabled={loading}
            aria-label="Email sender optional"
          />
          <input
            type="text"
            value={emailSubject}
            onChange={(e) => setEmailSubject(e.target.value)}
            placeholder="Subject (optional)"
            maxLength={500}
            disabled={loading}
            aria-label="Email subject optional"
          />
        </div>
      )}

      <div className={`input-shell ${mode === "website" ? "url-shell" : ""}`}>
        {mode === "website" && (
          <span className="url-icon">
            <Icon name="globe" size={18} />
          </span>
        )}
        {mode === "website" ? (
          <input
            type="url"
            value={value}
            onChange={(e) => {
              setValue(e.target.value);
              if (error) setError(null);
            }}
            placeholder={placeholders[mode]}
            maxLength={2048}
            disabled={loading}
          />
        ) : (
          <textarea
            value={value}
            onChange={(e) => {
              setValue(e.target.value);
              if (error) setError(null);
            }}
            placeholder={placeholders[mode]}
            maxLength={maxLimit}
            disabled={loading}
          />
        )}
        <div className="input-foot">
          <span>
            {value.length.toLocaleString()} / {maxLimit.toLocaleString()}
          </span>
          <span>Don’t include passwords or sensitive personal information.</span>
        </div>
      </div>

      {error && (
        <div className="inline-alert error" role="alert">
          <Icon name="alert" size={15} />
          <span>{error}</span>
        </div>
      )}

      <button
        type="button"
        className="primary-button"
        onClick={handleScan}
        disabled={loading}
      >
        <Icon name={loading ? "loader" : "spark"} size={18} className={loading ? "spin" : undefined} />
        {loading
          ? mode === "website"
            ? "Inspecting URL..."
            : "Analyzing..."
          : "Analyze for threats"}
      </button>
    </section>
  );
}
