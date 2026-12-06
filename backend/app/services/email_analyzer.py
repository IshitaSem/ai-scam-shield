"""Stage 1 deterministic email header/sender parser and phishing analyzer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from app.security.input_validation import defang_url, extract_urls_from_text
from app.services.message_scanner import RuleFinding, analyze_message_deterministic
from app.services.url_inspector import _PROTECTED_BRANDS, _is_official_domain

_FROM_HEADER_RE = re.compile(r"^from\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_REPLY_TO_HEADER_RE = re.compile(r"^reply-to\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_SUBJECT_HEADER_RE = re.compile(r"^subject\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_EMAIL_ADDR_RE = re.compile(r"([A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}))")

_FREEMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
    "live.com", "aol.com", "proton.me", "protonmail.com", "icloud.com",
}

_EMAIL_PHISHING_RULES = [
    (
        "fake_invoice_bec",
        "card",
        "Invoice or wire-transfer lure",
        "Contains overdue invoice, updated bank details, or payment transfer requests",
        "high",
        34,
        "payment_billing_fraud",
        [
            re.compile(r"\b(overdue\s+invoice|invoice\s+attached|updated\s+bank\s+details|wire\s+transfer|payment\s+declined|billing\s+(failed|suspended|issue)|remittance)\b", re.IGNORECASE),
        ],
    ),
    (
        "account_verification_lure",
        "mail",
        "Account verification scam pattern",
        "Urges clicking a link to verify mailbox, reset password, or avoid deactivation",
        "high",
        30,
        "phishing_credential",
        [
            re.compile(r"\b(verify\s+your\s+(account|email|mailbox)|mailbox\s+(full|quota)|password\s+(expired|expiring)|confirm\s+your\s+identity|unusual\s+sign[\s-]?in)\b", re.IGNORECASE),
        ],
    ),
    (
        "attachment_exec_lure",
        "alert",
        "Risky attachment reference",
        "References executable, archive, or macro document attachments",
        "medium",
        26,
        "malware_redirect",
        [
            re.compile(r"\.(zip|rar|exe|scr|js|vbs|iso|html|xlsm|docm)\b", re.IGNORECASE),
        ],
    ),
]


@dataclass
class DeterministicEmailOutcome:
    score: int
    scam_category: str
    confidence: float
    verification_status: str  # "verified" | "partial"
    sender_address: Optional[str]
    sender_domain: Optional[str]
    reply_to_address: Optional[str]
    subject: Optional[str]
    reply_to_mismatch: bool
    display_name_spoofed: bool
    auth_header_failed: bool
    signals: List[RuleFinding] = field(default_factory=list)
    extracted_urls: List[str] = field(default_factory=list)
    defanged_urls: List[str] = field(default_factory=list)
    prompt_injection_detected: bool = False


def analyze_email_deterministic(
    content: str,
    *,
    sender_override: Optional[str] = None,
    subject_override: Optional[str] = None,
) -> DeterministicEmailOutcome:
    """Parse email sender/subject/headers and evaluate phishing and spoofing patterns."""
    from_match = _FROM_HEADER_RE.search(content)
    reply_match = _REPLY_TO_HEADER_RE.search(content)
    subj_match = _SUBJECT_HEADER_RE.search(content)

    from_line = sender_override or (from_match.group(1).strip() if from_match else None)
    reply_line = reply_match.group(1).strip() if reply_match else None
    subject = subject_override or (subj_match.group(1).strip() if subj_match else None)

    sender_address: Optional[str] = None
    sender_domain: Optional[str] = None
    if from_line:
        m = _EMAIL_ADDR_RE.search(from_line)
        if m:
            sender_address = m.group(1).lower()
            sender_domain = m.group(2).lower()
    if sender_address is None:
        m = _EMAIL_ADDR_RE.search(content)
        if m:
            sender_address = m.group(1).lower()
            sender_domain = m.group(2).lower()

    reply_to_address: Optional[str] = None
    reply_to_domain: Optional[str] = None
    if reply_line:
        m = _EMAIL_ADDR_RE.search(reply_line)
        if m:
            reply_to_address = m.group(1).lower()
            reply_to_domain = m.group(2).lower()

    # Reuse message social-engineering engine as baseline
    msg_outcome = analyze_message_deterministic(content)
    findings: List[RuleFinding] = list(msg_outcome.signals)
    category_votes: Dict[str, int] = {}
    if msg_outcome.scam_category not in ("none_detected", "uncertain"):
        category_votes[msg_outcome.scam_category] = msg_outcome.score

    reply_to_mismatch = False
    display_name_spoofed = False
    auth_header_failed = False

    # 1. Reply-To mismatch
    if sender_domain and reply_to_domain and sender_domain != reply_to_domain:
        reply_to_mismatch = True
        findings.append(
            RuleFinding(
                id="reply_to_mismatch",
                icon="mail",
                title="Reply-To domain mismatch",
                description=f"Sender domain ({sender_domain}) differs from Reply-To ({reply_to_domain})",
                severity="high",
                weight=36,
                category_hint="phishing_credential",
            )
        )
        category_votes["phishing_credential"] = category_votes.get("phishing_credential", 0) + 36

    # 2. Brand spoofing in sender display name / email domain
    display_context = f"{from_line or ''} {subject or ''}".lower()
    if sender_domain:
        for brand, official_domains in _PROTECTED_BRANDS.items():
            brand_mentioned = brand in display_context or brand in sender_domain
            if brand_mentioned and not _is_official_domain(sender_domain, official_domains):
                display_name_spoofed = True
                findings.append(
                    RuleFinding(
                        id="sender_domain_spoof",
                        icon="mail",
                        title="Impersonated sender domain",
                        description=f"References {brand.title()} while sending from {sender_domain} (official: {official_domains[0]})",
                        severity="high",
                        weight=46,
                        category_hint="payment_billing_fraud" if "billing" in (sender_address or "") or "invoice" in content.lower() else "phishing_credential",
                    )
                )
                category_votes["phishing_credential"] = category_votes.get("phishing_credential", 0) + 46
                break

        # Corporate/support persona on free webmail
        if not display_name_spoofed and sender_domain in _FREEMAIL_DOMAINS:
            if any(term in display_context for term in ("support", "billing", "security", "helpdesk", "admin", "payroll", "hr ", "bank")):
                display_name_spoofed = True
                findings.append(
                    RuleFinding(
                        id="freemail_impersonation",
                        icon="mail",
                        title="Official persona on free webmail",
                        description=f"Claims an official/support role while using free email ({sender_domain})",
                        severity="high",
                        weight=34,
                        category_hint="phishing_credential",
                    )
                )
                category_votes["phishing_credential"] = category_votes.get("phishing_credential", 0) + 34

    # 3. SPF / DKIM / DMARC header failure indicators
    if re.search(r"\b(spf|dkim|dmarc)\s*[=:]\s*(fail|softfail|none|temperror)\b", content, re.IGNORECASE):
        auth_header_failed = True
        findings.append(
            RuleFinding(
                id="email_auth_failed",
                icon="alert",
                title="Email authentication failed",
                description="Pasted email headers show SPF, DKIM, or DMARC verification failure",
                severity="high",
                weight=40,
                category_hint="phishing_credential",
            )
        )
        category_votes["phishing_credential"] = category_votes.get("phishing_credential", 0) + 40

    # 4. Email-specific phishing & invoice fraud rules
    for rule_id, icon, title, desc, severity, weight, cat_hint, patterns in _EMAIL_PHISHING_RULES:
        if any(pat.search(content) for pat in patterns):
            findings.append(
                RuleFinding(
                    id=rule_id,
                    icon=icon,
                    title=title,
                    description=desc,
                    severity=severity,
                    weight=weight,
                    category_hint=cat_hint,
                )
            )
            category_votes[cat_hint] = category_votes.get(cat_hint, 0) + weight

    # Combine scores safely
    if not findings:
        score = 14 if len(content.strip()) >= 25 else 36
        scam_category = "none_detected" if score < 30 else "uncertain"
        confidence = 0.72 if score < 30 else 0.45
    else:
        sorted_weights = sorted((f.weight for f in findings), reverse=True)
        raw_total = sorted_weights[0] + sum(int(w * 0.6) for w in sorted_weights[1:4])
        if display_name_spoofed and len(findings) >= 2:
            raw_total = max(raw_total, 78)
        score = min(98, raw_total)
        scam_category = max(category_votes.items(), key=lambda kv: kv[1])[0] if category_votes else "phishing_credential"
        confidence = min(0.96, 0.72 + 0.05 * len(findings))

    has_cryptographic_pass = bool(re.search(r"\b(dkim=pass|dmarc=pass)\b", content, re.IGNORECASE))
    verification_status = "verified" if (has_cryptographic_pass or score >= 70) else "partial"

    extracted_urls = extract_urls_from_text(content)
    defanged_urls = [defang_url(u) for u in extracted_urls]

    return DeterministicEmailOutcome(
        score=score,
        scam_category=scam_category,
        confidence=confidence,
        verification_status=verification_status,
        sender_address=sender_address,
        sender_domain=sender_domain,
        reply_to_address=reply_to_address,
        subject=subject,
        reply_to_mismatch=reply_to_mismatch,
        display_name_spoofed=display_name_spoofed,
        auth_header_failed=auth_header_failed,
        signals=findings,
        extracted_urls=extracted_urls,
        defanged_urls=defanged_urls,
        prompt_injection_detected=msg_outcome.prompt_injection_detected,
    )
