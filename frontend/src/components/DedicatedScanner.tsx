import { useState } from "react";
import { getFriendlyErrorMessage } from "@/services/api";
import { scanEmail, scanMessage, scanWebsite } from "@/services/scans";
import type { ScanResult, ScanType } from "@/types/api";
import { Icon } from "./Icon";
import { RiskPanel } from "./RiskPanel";
import { validateScanInput } from "./Scanner";

export function DedicatedScanner({
  type,
  onScanComplete,
}: {
  type: ScanType;
  onScanComplete: (result: ScanResult) => void;
}) {
  const [value, setValue] = useState("");
  const [emailSender, setEmailSender] = useState("");
  const [emailSubject, setEmailSubject] = useState("");
  const [result, setResult] = useState<ScanResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const maxLimit = type === "website" ? 2048 : type === "email" ? 10000 : 5000;
  const inputId = `dedicated-input-${type}`;
  const copy = {
    message: [
      "Message Scanner",
      "Check texts, DMs and chat messages for manipulation or fraud.",
      "Paste the suspicious message here...",
      "Analyze message",
    ],
    website: [
      "Website & URL Scanner",
      "Inspect a link before you visit it. We check reputation, redirects and impersonation.",
      "https://suspicious-website.com",
      "Scan website",
    ],
    email: [
      "Email Analyzer",
      "Uncover spoofed senders, dangerous links and social-engineering tactics.",
      "Paste the email subject, sender and full message here...",
      "Analyze email",
    ],
  }[type];

  const handleAnalyze = async () => {
    if (loading) return;
    const validationError = validateScanInput(type, value);
    if (validationError) {
      setError(validationError);
      return;
    }

    setError(null);
    setLoading(true);
    try {
      let res: ScanResult;
      if (type === "message") {
        res = await scanMessage({ content: value.trim() });
      } else if (type === "website") {
        res = await scanWebsite({ url: value.trim() });
      } else {
        res = await scanEmail({
          content: value.trim(),
          sender: emailSender.trim() || undefined,
          subject: emailSubject.trim() || undefined,
        });
      }
      setResult(res);
      onScanComplete(res);
    } catch (err) {
      setError(getFriendlyErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  if (result) {
    return <RiskPanel result={result} clear={() => setResult(null)} />;
  }

  return (
    <section className="dedicated">
      <div className="dedicated-intro">
        <span className={`large-icon ${type}`}>
          <Icon
            name={
              type === "message" ? "message" : type === "website" ? "globe" : "mail"
            }
            size={28}
          />
        </span>
        <h2>{copy[0]}</h2>
        <p>{copy[1]}</p>
      </div>
      <div className="dedicated-card">
        {type === "email" && (
          <div className="email-meta-row dedicated-email-meta">
            <div>
              <label htmlFor="dedicated-email-sender">Sender (optional)</label>
              <input
                id="dedicated-email-sender"
                type="text"
                value={emailSender}
                onChange={(e) => setEmailSender(e.target.value)}
                placeholder="e.g. billing@example.com"
                maxLength={320}
                disabled={loading}
              />
            </div>
            <div>
              <label htmlFor="dedicated-email-subject">Subject (optional)</label>
              <input
                id="dedicated-email-subject"
                type="text"
                value={emailSubject}
                onChange={(e) => setEmailSubject(e.target.value)}
                placeholder="Email subject line"
                maxLength={500}
                disabled={loading}
              />
            </div>
          </div>
        )}

        <label htmlFor={inputId}>
          {type === "website"
            ? "Website address"
            : `${type[0].toUpperCase() + type.slice(1)} content`}
        </label>
        {type === "website" ? (
          <input
            id={inputId}
            type="url"
            value={value}
            onChange={(e) => {
              setValue(e.target.value);
              if (error) setError(null);
            }}
            placeholder={copy[2]}
            maxLength={2048}
            disabled={loading}
          />
        ) : (
          <textarea
            id={inputId}
            value={value}
            onChange={(e) => {
              setValue(e.target.value);
              if (error) setError(null);
            }}
            placeholder={copy[2]}
            maxLength={maxLimit}
            disabled={loading}
          />
        )}

        {error && (
          <div className="inline-alert error" role="alert">
            <Icon name="alert" size={15} />
            <span>{error}</span>
          </div>
        )}

        <div className="dedicated-foot">
          <span>
            <Icon name="shield" size={15} /> Only redacted previews & hashes saved when history is enabled ({value.length.toLocaleString()} / {maxLimit.toLocaleString()})
          </span>
          <button type="button" onClick={handleAnalyze} disabled={loading}>
            <Icon name={loading ? "loader" : "spark"} size={17} className={loading ? "spin" : undefined} />
            {loading ? (type === "website" ? "Inspecting..." : "Analyzing...") : copy[3]}
          </button>
        </div>
      </div>
      <div className="checks">
        <h3>What Threatora checks</h3>
        <div>
          <span>
            <Icon name="check" />
            Manipulative language
          </span>
          <span>
            <Icon name="check" />
            Suspicious & unverified links
          </span>
          <span>
            <Icon name="check" />
            Sender impersonation
          </span>
          <span>
            <Icon name="check" />
            Requests for sensitive data
          </span>
        </div>
      </div>
    </section>
  );
}
