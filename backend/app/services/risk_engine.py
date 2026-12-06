"""Stage 3 Hybrid Risk Fusion & Policy Guardrail Engine."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.schemas import RiskLevel, ScanResult, ThreatSignal, VerificationStatus
from app.security.input_validation import build_safe_preview, redact_sensitive_text, sha256_hash
from app.services.ai_engine import AIAnalysisResult, GeminiAIEngine
from app.services.email_analyzer import analyze_email_deterministic
from app.services.message_scanner import RuleFinding, analyze_message_deterministic
from app.services.url_inspector import WebsiteInspectionResult, inspect_website_async


def score_to_risk_level(score: int) -> RiskLevel:
    """Enforce consistent mapping between 0-100 score and risk level label."""
    if score >= 70:
        return "HIGH RISK"
    if score >= 30:
        return "SUSPICIOUS"
    return "SAFE"


def _advisory_note(risk_level: RiskLevel, verification_status: VerificationStatus, ai_status: str) -> str:
    ai_note = (
        "Hybrid AI + rule-based evaluation completed."
        if ai_status == "available"
        else f"Rule-based evaluation only (Gemini AI {ai_status})."
    )
    if verification_status == "unverified":
        return f"{ai_note} Target could not be fully verified and is never marked SAFE."
    if risk_level == "SAFE":
        return (
            f"{ai_note} No common scam indicators were found, though SAFE is not a guarantee—"
            "always verify sensitive requests independently."
        )
    return f"{ai_note} Review the detected warning signs before taking any action."


def _findings_to_signals(findings: List[RuleFinding] | List[Dict[str, Any]], limit: int = 4) -> List[ThreatSignal]:
    result: List[ThreatSignal] = []
    seen_titles = set()
    for idx, item in enumerate(findings):
        if isinstance(item, RuleFinding):
            sig_id = item.id
            icon = item.icon
            title = item.title
            desc = item.description
            sev = item.severity
        else:
            sig_id = str(item.get("id") or f"sig_{idx + 1}")
            icon = str(item.get("icon") or "alert")
            title = str(item.get("title") or "Warning indicator")
            desc = str(item.get("description") or "Suspicious indicator detected")
            sev = str(item.get("severity") or "medium")

        if title.lower() in seen_titles:
            continue
        seen_titles.add(title.lower())
        if icon not in {"clock", "link", "card", "alert", "shield", "mail", "globe", "spark", "check"}:
            icon = "alert"
        if sev not in {"low", "medium", "high"}:
            sev = "medium"
        result.append(
            ThreatSignal(
                id=sig_id,
                icon=icon,  # type: ignore[arg-type]
                title=title[:90],
                description=desc[:220],
                severity=sev,  # type: ignore[arg-type]
            )
        )
        if len(result) >= limit:
            break
    return result


def _rule_based_copy(
    *,
    scan_type: str,
    score: int,
    risk_level: RiskLevel,
    verification_status: VerificationStatus,
    scam_category: str,
    ai_status: str,
    ai_reason: Optional[str],
    signals: List[ThreatSignal],
    fetch_error: Optional[str] = None,
) -> tuple[str, str, str, List[str]]:
    """Generate transparent, non-fabricated rule-based headline, explanation, and advice."""
    suffix = "Rule-based check" if ai_status == "unavailable" else "Rule-based fallback (AI check failed)"
    reason_tail = f" ({ai_reason})" if ai_reason else ""

    if verification_status == "unverified" and risk_level == "SUSPICIOUS":
        headline = f"Unverified {scan_type} — safety could not be confirmed"
        explanation = (
            f"{suffix}: {fetch_error or 'Target could not be safely verified.'} "
            f"Unverified items are treated as SUSPICIOUS rather than SAFE.{reason_tail}"
        )
        rec_summary = (
            "Proceed with caution and do not enter passwords or financial details until you verify "
            "the source independently through an official bookmark or app."
        )
        steps = [
            "Do not submit login credentials or payment information.",
            "Independently look up the official organization domain.",
        ]
        return headline, explanation, rec_summary, steps

    if risk_level == "HIGH RISK":
        headline = f"High-risk {scam_category.replace('_', ' ')} indicators detected"
        top_titles = ", ".join(s.title.lower() for s in signals[:3]) or "multiple threat patterns"
        explanation = f"{suffix}: Detected strong scam indicators including {top_titles}.{reason_tail}"
        rec_summary = (
            "Do not click links, reply, share OTPs/PINs, or send money. Delete or block the source "
            "and contact the organization directly via its verified official website."
        )
        steps = [
            "Do not click any links, download attachments, or reply.",
            "Never share OTPs, passwords, PINs, or payment details.",
            "If you already interacted or paid, freeze your card/account immediately.",
        ]
        return headline, explanation, rec_summary, steps

    if risk_level == "SUSPICIOUS":
        headline = f"Suspicious patterns found in {scan_type}"
        top_titles = ", ".join(s.title.lower() for s in signals[:2]) or "ambiguous or unverified indicators"
        explanation = f"{suffix}: Identified {top_titles}. Treat this cautiously until independently verified.{reason_tail}"
        rec_summary = (
            "Pause before acting. Independently verify the request using a trusted phone number or "
            "official website typed manually into your browser."
        )
        steps = [
            "Avoid clicking unverified links directly from the message or email.",
            "Confirm the request independently through official channels.",
        ]
        return headline, explanation, rec_summary, steps

    # SAFE (strictly non-guarantee phrasing)
    headline = f"No common scam patterns detected ({suffix.lower()})"
    explanation = (
        f"{suffix}: Deterministic checks found no common phishing, urgency, or credential-theft signals.{reason_tail}"
    )
    rec_summary = (
        "No obvious scam indicators were detected, though automated checks are not a 100% guarantee. "
        "Still stay alert if asked for payments, credentials, or unusual actions."
    )
    steps = [
        "Confirm the sender or website matches who you expect before sharing sensitive data.",
    ]
    return headline, explanation, rec_summary, steps


class HybridRiskEngine:
    """Coordinates Stage 1 deterministic rules, Stage 2 technical checks, and Stage 3 Gemini AI."""

    def __init__(self, ai_engine: Optional[GeminiAIEngine] = None) -> None:
        self.ai_engine = ai_engine or GeminiAIEngine()

    async def scan_message(
        self,
        *,
        content: str,
        channel_hint: Optional[str] = None,
        store_redacted_only: bool = True,
        persisted: bool = True,
    ) -> ScanResult:
        stages = ["deterministic_rules"]
        det = analyze_message_deterministic(content)

        # Stage 2: Embedded link extraction note (no blind crawling of message links)
        if det.extracted_urls:
            stages.append("url_extraction_lexical")

        tech_ctx: Dict[str, Any] = {
            "channelHint": channel_hint or "unknown",
            "deterministicScore": det.score,
            "deterministicCategory": det.scam_category,
            "signalTitles": [s.title for s in det.signals],
            "extractedUrls": det.defanged_urls,
            "promptInjectionDetected": det.prompt_injection_detected,
            "isShortAmbiguous": det.is_short_ambiguous,
        }

        ai_untrusted_content = redact_sensitive_text(content) if store_redacted_only else content
        ai_result: AIAnalysisResult = await self.ai_engine.analyze(
            scan_type="message",
            untrusted_content=ai_untrusted_content,
            technical_context=tech_ctx,
        )
        if ai_result.status == "available":
            stages.append("gemini_ai")

        stages.append("policy_guardrails")

        signals = _findings_to_signals(det.signals)
        final_score, confidence, verification_status, scam_category, headline, explanation, rec_summary, steps = (
            self._fuse_verdict(
                scan_type="message",
                det_score=det.score,
                det_category=det.scam_category,
                det_confidence=det.confidence,
                base_verification="partial" if (det.extracted_urls or ai_result.status != "available") else "verified",
                force_uncertain=det.is_short_ambiguous or det.prompt_injection_detected,
                prompt_injection=det.prompt_injection_detected,
                det_signals=signals,
                ai_result=ai_result,
            )
        )

        # If safe, ensure at least 1 positive signal card is present for RiskPanel
        if not signals:
            signals = [
                ThreatSignal(
                    id="no_scam_patterns",
                    icon="check",
                    title="No manipulation signals detected" if final_score < 30 else "Insufficient context to verify",
                    description=(
                        "No urgency, credential request, or scam lures matched"
                        if final_score < 30
                        else "Message is short or unverified; treat with caution"
                    ),
                    severity="low" if final_score < 30 else "medium",
                )
            ]

        risk_level = score_to_risk_level(final_score)
        preview = build_safe_preview("message", content, redacted_only=store_redacted_only)

        return ScanResult(
            id=f"scn_{uuid.uuid4().hex[:12]}",
            type="message",
            sourcePreview=preview,
            riskScore=final_score,
            riskLevel=risk_level,
            verificationStatus=verification_status,
            confidence=round(confidence, 2),
            scamCategory=scam_category,
            headline=headline,
            explanation=explanation,
            signals=signals[:4],
            recommendationTitle="What you should do",
            recommendationSummary=rec_summary,
            actionSteps=steps,
            extractedUrls=det.defanged_urls,
            technicalMetadata={
                "channelHint": channel_hint,
                "deterministicScore": det.score,
                "promptInjectionDetected": det.prompt_injection_detected,
                "aiModel": ai_result.model if ai_result.status == "available" else None,
                "aiError": ai_result.error_reason,
                "contentHash": sha256_hash(content),
            },
            aiStatus=ai_result.status,
            analysisMode="hybrid_ai" if ai_result.status == "available" else "rule_based_only",
            analysisStages=stages,
            advisoryNote=_advisory_note(risk_level, verification_status, ai_result.status),
            isDemo=False,
            persisted=persisted,
            createdAt=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        )

    async def scan_website(
        self,
        *,
        raw_url: str,
        http_client=None,
        persisted: bool = True,
    ) -> ScanResult:
        stages = ["deterministic_rules", "ssrf_guard", "url_inspection"]
        inspection: WebsiteInspectionResult = await inspect_website_async(raw_url, http_client=http_client)

        tech_ctx: Dict[str, Any] = {
            "normalizedHost": inspection.target.hostname,
            "https": inspection.target.scheme == "https",
            "dnsResolved": inspection.target.dns_resolved,
            "httpVerified": inspection.http_verified,
            "httpStatus": inspection.http_status,
            "redirectCount": inspection.redirect_count,
            "crossDomainRedirect": inspection.cross_domain_redirect,
            "ssrfRedirectBlocked": inspection.ssrf_redirect_blocked,
            "pageTitle": inspection.page_title,
            "fetchError": inspection.fetch_error,
            "deterministicScore": inspection.score,
            "verificationStatus": inspection.verification_status,
            "lexicalReasons": inspection.lexical.reasons,
        }

        ai_result = await self.ai_engine.analyze(
            scan_type="website",
            untrusted_content=f"URL: {inspection.target.normalized_url}\nPageTitle: {inspection.page_title or 'N/A'}",
            technical_context=tech_ctx,
        )
        if ai_result.status == "available":
            stages.append("gemini_ai")

        stages.append("policy_guardrails")

        signals = _findings_to_signals(inspection.signals)
        base_verification: VerificationStatus = (
            "unverified"
            if inspection.verification_status == "unverified"
            else ("verified" if ai_result.status == "available" else "partial")
        )

        final_score, confidence, verification_status, scam_category, headline, explanation, rec_summary, steps = (
            self._fuse_verdict(
                scan_type="website",
                det_score=inspection.score,
                det_category=inspection.scam_category,
                det_confidence=inspection.confidence,
                base_verification=base_verification,
                force_uncertain=(inspection.verification_status == "unverified"),
                prompt_injection=False,
                det_signals=signals,
                ai_result=ai_result,
                fetch_error=inspection.fetch_error,
                strict_unverified=(inspection.verification_status == "unverified"),
            )
        )

        risk_level = score_to_risk_level(final_score)
        preview = build_safe_preview("website", raw_url, normalized_host=inspection.target.hostname)

        return ScanResult(
            id=f"scn_{uuid.uuid4().hex[:12]}",
            type="website",
            sourcePreview=preview,
            riskScore=final_score,
            riskLevel=risk_level,
            verificationStatus=verification_status,
            confidence=round(confidence, 2),
            scamCategory=scam_category,
            headline=headline,
            explanation=explanation,
            signals=signals[:4],
            recommendationTitle="What you should do",
            recommendationSummary=rec_summary,
            actionSteps=steps,
            extractedUrls=inspection.defanged_urls,
            technicalMetadata={
                "normalizedHost": inspection.target.hostname,
                "https": inspection.target.scheme == "https",
                "dnsResolved": inspection.target.dns_resolved,
                "httpVerified": inspection.http_verified,
                "httpStatus": inspection.http_status,
                "redirectCount": inspection.redirect_count,
                "crossDomainRedirect": inspection.cross_domain_redirect,
                "ssrfRedirectBlocked": inspection.ssrf_redirect_blocked,
                "pageTitle": inspection.page_title,
                "fetchError": inspection.fetch_error,
                "deterministicScore": inspection.score,
                "aiModel": ai_result.model if ai_result.status == "available" else None,
                "aiError": ai_result.error_reason,
                "contentHash": sha256_hash(inspection.target.normalized_url),
            },
            aiStatus=ai_result.status,
            analysisMode="hybrid_ai" if ai_result.status == "available" else "rule_based_only",
            analysisStages=stages,
            advisoryNote=_advisory_note(risk_level, verification_status, ai_result.status),
            isDemo=False,
            persisted=persisted,
            createdAt=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        )

    async def scan_email(
        self,
        *,
        content: str,
        sender: Optional[str] = None,
        subject: Optional[str] = None,
        store_redacted_only: bool = True,
        persisted: bool = True,
    ) -> ScanResult:
        stages = ["deterministic_rules", "email_header_parsing"]
        det = analyze_email_deterministic(content, sender_override=sender, subject_override=subject)
        if det.extracted_urls:
            stages.append("url_extraction_lexical")

        tech_ctx: Dict[str, Any] = {
            "senderAddress": det.sender_address,
            "senderDomain": det.sender_domain,
            "replyToAddress": det.reply_to_address,
            "replyToMismatch": det.reply_to_mismatch,
            "displayNameSpoofed": det.display_name_spoofed,
            "authHeaderFailed": det.auth_header_failed,
            "deterministicScore": det.score,
            "deterministicCategory": det.scam_category,
            "extractedUrls": det.defanged_urls,
            "promptInjectionDetected": det.prompt_injection_detected,
        }

        ai_untrusted_content = redact_sensitive_text(content) if store_redacted_only else content
        ai_result = await self.ai_engine.analyze(
            scan_type="email",
            untrusted_content=ai_untrusted_content,
            technical_context=tech_ctx,
        )
        if ai_result.status == "available":
            stages.append("gemini_ai")

        stages.append("policy_guardrails")

        signals = _findings_to_signals(det.signals)
        base_verification: VerificationStatus = (
            "verified"
            if (det.verification_status == "verified" and ai_result.status == "available")
            else "partial"
        )

        final_score, confidence, verification_status, scam_category, headline, explanation, rec_summary, steps = (
            self._fuse_verdict(
                scan_type="email",
                det_score=det.score,
                det_category=det.scam_category,
                det_confidence=det.confidence,
                base_verification=base_verification,
                force_uncertain=det.prompt_injection_detected or len(content.strip()) < 25,
                prompt_injection=det.prompt_injection_detected,
                det_signals=signals,
                ai_result=ai_result,
            )
        )

        if not signals:
            signals = [
                ThreatSignal(
                    id="email_headers_note",
                    icon="mail",
                    title="No obvious email phishing triggers",
                    description="No spoofed domains, urgency lures, or credential demands found in text",
                    severity="low",
                )
            ]

        risk_level = score_to_risk_level(final_score)
        preview = build_safe_preview(
            "email",
            content,
            redacted_only=store_redacted_only,
            extracted_sender=det.sender_address,
            extracted_subject=det.subject,
        )

        return ScanResult(
            id=f"scn_{uuid.uuid4().hex[:12]}",
            type="email",
            sourcePreview=preview,
            riskScore=final_score,
            riskLevel=risk_level,
            verificationStatus=verification_status,
            confidence=round(confidence, 2),
            scamCategory=scam_category,
            headline=headline,
            explanation=explanation,
            signals=signals[:4],
            recommendationTitle="What you should do",
            recommendationSummary=rec_summary,
            actionSteps=steps,
            extractedUrls=det.defanged_urls,
            technicalMetadata={
                "senderAddress": det.sender_address,
                "senderDomain": det.sender_domain,
                "replyToAddress": det.reply_to_address,
                "replyToMismatch": det.reply_to_mismatch,
                "displayNameSpoofed": det.display_name_spoofed,
                "authHeaderFailed": det.auth_header_failed,
                "deterministicScore": det.score,
                "promptInjectionDetected": det.prompt_injection_detected,
                "aiModel": ai_result.model if ai_result.status == "available" else None,
                "aiError": ai_result.error_reason,
                "contentHash": sha256_hash(content),
            },
            aiStatus=ai_result.status,
            analysisMode="hybrid_ai" if ai_result.status == "available" else "rule_based_only",
            analysisStages=stages,
            advisoryNote=_advisory_note(risk_level, verification_status, ai_result.status),
            isDemo=False,
            persisted=persisted,
            createdAt=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        )

    def _fuse_verdict(
        self,
        *,
        scan_type: str,
        det_score: int,
        det_category: str,
        det_confidence: float,
        base_verification: VerificationStatus,
        force_uncertain: bool,
        prompt_injection: bool,
        det_signals: List[ThreatSignal],
        ai_result: AIAnalysisResult,
        fetch_error: Optional[str] = None,
        strict_unverified: bool = False,
    ) -> tuple[int, float, VerificationStatus, str, str, str, str, List[str]]:
        """Combine deterministic and AI findings while enforcing all safety invariants."""
        verification_status: VerificationStatus = base_verification

        if ai_result.status == "available" and ai_result.verdict is not None:
            ai = ai_result.verdict
            # Blend scores, but NEVER allow AI to silently downgrade a high-risk deterministic verdict!
            blended = round((det_score * 0.45) + (ai.riskScore * 0.55))
            if det_score >= 70:
                score = max(det_score, blended)
            elif prompt_injection:
                score = max(det_score, 45)
            elif det_score >= 30:
                score = max(blended, max(30, det_score - 10))
            else:
                score = blended

            confidence = max(det_confidence, ai.confidence) if det_score >= 70 else min(0.96, (det_confidence + ai.confidence) / 2.0)

            # Unverified URL or uncertainty guardrail: NEVER SAFE
            if strict_unverified or verification_status == "unverified":
                verification_status = "unverified"
                score = max(score, 44)
                confidence = min(confidence, 0.65 if score < 70 else confidence)
            elif force_uncertain or confidence < 0.70:
                score = max(score, 35)

            score = max(0, min(100, score))
            risk_level = score_to_risk_level(score)

            # Merge AI signals with deterministic signals (keeping deterministic high-severity items first)
            merged_signals = list(det_signals)
            seen = {s.title.lower() for s in merged_signals}
            for idx, s in enumerate(ai.signals):
                if s.title.lower() not in seen:
                    merged_signals.append(
                        ThreatSignal(
                            id=f"ai_sig_{idx + 1}",
                            icon=s.icon,
                            title=s.title,
                            description=s.description,
                            severity=s.severity,
                        )
                    )
                    seen.add(s.title.lower())
            det_signals[:] = merged_signals[:4]

            # Guard against AI claiming "safe" in headline if guardrails bumped score to SUSPICIOUS/HIGH RISK
            if risk_level != "SAFE" and ai.riskLevel == "SAFE":
                return (
                    score,
                    confidence,
                    verification_status,
                    det_category if det_category != "none_detected" else "uncertain",
                    *_rule_based_copy(
                        scan_type=scan_type,
                        score=score,
                        risk_level=risk_level,
                        verification_status=verification_status,
                        scam_category=det_category,
                        ai_status="available",
                        ai_reason="Security policy guardrail prevented an unsafe downgrade",
                        signals=det_signals,
                        fetch_error=fetch_error,
                    ),
                )

            scam_category = ai.scamCategory if ai.scamCategory != "none_detected" or risk_level == "SAFE" else det_category
            return (
                score,
                confidence,
                verification_status,
                scam_category,
                ai.headline,
                ai.explanation,
                ai.recommendationSummary,
                ai.actionSteps,
            )

        # Fallback: Gemini unavailable or failed -> strictly rule-based output (no fabricated AI narrative)
        score = det_score
        confidence = det_confidence
        if strict_unverified or verification_status == "unverified":
            verification_status = "unverified"
            score = max(score, 44)
        elif force_uncertain or confidence < 0.70:
            score = max(score, 35)

        score = max(0, min(100, score))
        risk_level = score_to_risk_level(score)

        headline, explanation, rec_summary, steps = _rule_based_copy(
            scan_type=scan_type,
            score=score,
            risk_level=risk_level,
            verification_status=verification_status,
            scam_category=det_category,
            ai_status=ai_result.status,
            ai_reason=ai_result.error_reason,
            signals=det_signals,
            fetch_error=fetch_error,
        )
        return (
            score,
            confidence,
            verification_status,
            det_category,
            headline,
            explanation,
            rec_summary,
            steps,
        )
