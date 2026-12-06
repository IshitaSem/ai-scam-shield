import type { CSSProperties } from "react";
import type { RiskLevel, ScanResult, VerificationStatus } from "@/types/api";
import { Icon } from "./Icon";

function riskToneClass(riskLevel: RiskLevel): "safe" | "suspicious" | "high" {
  if (riskLevel === "SAFE") return "safe";
  if (riskLevel === "SUSPICIOUS") return "suspicious";
  return "high";
}

function verificationLabel(status: VerificationStatus): string {
  if (status === "verified") return "Verified";
  if (status === "partial") return "Partial verification";
  return "Unverified";
}

function aiStatusLabel(result: ScanResult): string {
  if (result.aiStatus === "available") return "Hybrid AI + Rules";
  if (result.aiStatus === "failed") return "Rule-based fallback (AI failed)";
  return "Rule-based only (AI unavailable)";
}

function formatCategory(raw: string): string {
  return raw
    .replace(/_/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function RiskPanel({
  result,
  clear,
  compact = false,
}: {
  result: ScanResult;
  clear?: () => void;
  compact?: boolean;
}) {
  const tone = riskToneClass(result.riskLevel);
  const meta = (result.technicalMetadata ?? {}) as Record<string, unknown>;
  const hasTechDetails =
    result.type === "website" ||
    result.type === "email" ||
    result.extractedUrls.length > 0;

  return (
    <section className={`result-card tone-${tone} ${compact ? "result-compact" : ""}`}>
      <div className="result-top">
        <div
          className={`risk-ring tone-${tone}`}
          style={{ "--risk": `${result.riskScore * 3.6}deg` } as CSSProperties}
        >
          <div>
            <strong>{result.riskScore}</strong>
            <small>/ 100</small>
          </div>
        </div>
        <div className="risk-summary">
          <div className="result-badges">
            <span className={`risk-pill tone-${tone}`}>
              <Icon
                name={
                  result.riskLevel === "SAFE"
                    ? "check"
                    : result.riskLevel === "SUSPICIOUS"
                      ? "info"
                      : "alert"
                }
                size={14}
              />{" "}
              {result.riskLevel}
            </span>
            <span className={`meta-pill verify-${result.verificationStatus}`}>
              {verificationLabel(result.verificationStatus)}
            </span>
            <span className={`meta-pill ai-${result.aiStatus}`}>
              {aiStatusLabel(result)}
            </span>
            {result.scamCategory && result.scamCategory !== "none_detected" && (
              <span className="meta-pill neutral">
                {formatCategory(result.scamCategory)}
              </span>
            )}
            {result.isDemo && <span className="demo-pill">Demo Sample</span>}
            {!result.persisted && (
              <span className="meta-pill neutral">Not saved to history</span>
            )}
          </div>
          <h2>{result.headline}</h2>
          <p>{result.explanation}</p>
          <p className="advisory-line">
            Confidence: {Math.round(result.confidence * 100)}% · {result.advisoryNote}
          </p>
        </div>
        {clear && (
          <button
            type="button"
            className="result-close"
            onClick={clear}
            aria-label="Close scan result"
          >
            <Icon name="x" size={18} />
          </button>
        )}
      </div>

      {result.verificationStatus === "unverified" && (
        <div className="unverified-notice" role="status">
          <Icon name="alert" size={16} />
          <span>
            This target could not be fully verified (e.g., DNS/HTTP unreachable or timed out).
            Unverified results are never treated as SAFE.
          </span>
        </div>
      )}

      <div className="signals">
        <h3>
          {result.riskLevel === "SAFE" ? "Checks & indicators" : "Warning signs detected"}
        </h3>
        <div className="signal-grid">
          {result.signals.map((sig) => (
            <div key={sig.id}>
              <span className={`signal-icon sev-${sig.severity}`}>
                <Icon name={sig.icon} />
              </span>
              <p>
                <strong>{sig.title}</strong>
                <small>{sig.description}</small>
              </p>
            </div>
          ))}
        </div>
      </div>

      {hasTechDetails && (
        <div className="tech-strip">
          <div className="tech-grid">
            {result.type === "website" && (
              <>
                {typeof meta.normalizedHost === "string" && (
                  <span>
                    <b>Host:</b> {meta.normalizedHost}
                  </span>
                )}
                {typeof meta.https === "boolean" && (
                  <span>
                    <b>Protocol:</b> {meta.https ? "HTTPS" : "HTTP (unencrypted)"}
                  </span>
                )}
                {typeof meta.httpStatus === "number" && (
                  <span>
                    <b>HTTP Status:</b> {meta.httpStatus}
                  </span>
                )}
                {typeof meta.redirectCount === "number" && (
                  <span>
                    <b>Redirects:</b> {meta.redirectCount}
                    {meta.crossDomainRedirect ? " (cross-domain)" : ""}
                  </span>
                )}
                {typeof meta.pageTitle === "string" && meta.pageTitle && (
                  <span>
                    <b>Page Title:</b> {meta.pageTitle}
                  </span>
                )}
                {typeof meta.fetchError === "string" && meta.fetchError && (
                  <span>
                    <b>Inspection Note:</b> {meta.fetchError}
                  </span>
                )}
              </>
            )}

            {result.type === "email" && (
              <>
                {typeof meta.senderAddress === "string" && (
                  <span>
                    <b>Parsed Sender:</b> {meta.senderAddress}
                  </span>
                )}
                {typeof meta.replyToAddress === "string" && (
                  <span>
                    <b>Reply-To:</b> {meta.replyToAddress}
                    {meta.replyToMismatch ? " (mismatch)" : ""}
                  </span>
                )}
                {typeof meta.displayNameSpoofed === "boolean" && meta.displayNameSpoofed && (
                  <span>
                    <b>Sender Check:</b> Display name / domain impersonation detected
                  </span>
                )}
                {typeof meta.authHeaderFailed === "boolean" && meta.authHeaderFailed && (
                  <span>
                    <b>Header Auth:</b> SPF/DKIM/DMARC failure indicator found
                  </span>
                )}
              </>
            )}

            {result.extractedUrls.length > 0 && (
              <span className="tech-urls">
                <b>Extracted URLs (defanged):</b> {result.extractedUrls.join(", ")}
              </span>
            )}
          </div>
          {result.analysisStages.length > 0 && (
            <div className="stages-line">
              Stages run: {result.analysisStages.join(" → ")}
            </div>
          )}
        </div>
      )}

      <div className="recommendation">
        <span>
          <Icon name="shield" />
        </span>
        <div>
          <h3>{result.recommendationTitle || "What you should do"}</h3>
          <p>{result.recommendationSummary}</p>
          {result.actionSteps.length > 0 && (
            <ul className="action-steps">
              {result.actionSteps.map((step, idx) => (
                <li key={idx}>{step}</li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </section>
  );
}
