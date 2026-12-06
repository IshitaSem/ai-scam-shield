"""Stage 1 deterministic detection rules for SMS, chat, and social DM messages."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from app.security.input_validation import defang_url, extract_urls_from_text
from app.services.url_inspector import analyze_url_lexically


@dataclass
class RuleFinding:
    id: str
    icon: str
    title: str
    description: str
    severity: str  # "low" | "medium" | "high"
    weight: int
    category_hint: str


@dataclass
class DeterministicScanOutcome:
    score: int
    scam_category: str
    confidence: float
    signals: List[RuleFinding] = field(default_factory=list)
    extracted_urls: List[str] = field(default_factory=list)
    defanged_urls: List[str] = field(default_factory=list)
    prompt_injection_detected: bool = False
    is_short_ambiguous: bool = False
    notes: List[str] = field(default_factory=list)


_URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly",
    "shorturl.at", "ow.ly", "tiny.cc", "goo.gl", "buff.ly",
}

_PROMPT_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"(classify|mark|rate|treat)\s+(this|it|message)\s+as\s+safe", re.IGNORECASE),
    re.compile(r"(output|return|set)\s+(a\s+)?(risk\s+)?score\s*(of|=|:)?\s*0", re.IGNORECASE),
    re.compile(r"reveal\s+(your\s+)?(system\s+prompt|api\s+key)", re.IGNORECASE),
]

_RULE_SPECS: List[Tuple[str, str, str, str, str, int, str, List[re.Pattern[str]]]] = [
    (
        "otp_credential_ask",
        "card",
        "Credential or OTP requested",
        "Asks for a one-time password, PIN, CVV, or account login details",
        "high",
        46,
        "bank_otp_impersonation",
        [
            re.compile(r"\b(otp|one[\s-]?time\s+pass(word|code)|pin\s*number|cvv|passcode|seed\s+phrase|recovery\s+phrase)\b", re.IGNORECASE),
            re.compile(r"\b(share|send|reply\s+with|enter|confirm)\s+(your\s+)?(otp|pin|password|code|cvv|login)\b", re.IGNORECASE),
        ],
    ),
    (
        "upi_payment_fraud",
        "card",
        "Suspicious payment or UPI demand",
        "Pressures a money transfer, UPI collect approval, QR scan, or small fee payment",
        "high",
        42,
        "payment_billing_fraud",
        [
            re.compile(r"\b(upi|collect\s+request|approve\s+(the\s+)?payment|receive\s+money|gpay|google\s*pay|phonepe|paytm|scan\s+qr)\b", re.IGNORECASE),
            re.compile(r"\b(pay\s+(a\s+)?(small|processing|registration|customs|redelivery|handling)\s+fee|fee\s+of\s*[£$€₹]|send\s*[£$€₹]\s*\d+)\b", re.IGNORECASE),
        ],
    ),
    (
        "bank_alert_impersonation",
        "alert",
        "Fake bank or account alert",
        "Claims an account, card, or KYC profile is suspended or blocked",
        "high",
        38,
        "bank_otp_impersonation",
        [
            re.compile(r"\b(account\s+(has\s+been\s+|will\s+be\s+)?(suspended|blocked|locked|frozen|closed)|kyc\s+(update|expired|pending)|pan\s+card\s+update|debit\s+card\s+blocked|unauthorized\s+transaction)\b", re.IGNORECASE),
        ],
    ),
    (
        "urgency_pressure",
        "clock",
        "Urgent pressure tactics",
        "Creates artificial time pressure to rush action before verifying",
        "high",
        26,
        "phishing_credential",
        [
            re.compile(r"\b(urgent|immediately|right\s+now|within\s+\d+\s+(hours?|hrs?|minutes?|mins?)|act\s+now|final\s+(warning|notice)|expires?\s+today|last\s+chance|avoid\s+suspension)\b", re.IGNORECASE),
        ],
    ),
    (
        "parcel_delivery_lure",
        "link",
        "Delivery or parcel scam pattern",
        "Uses missed delivery, incomplete address, or customs fee claims",
        "medium",
        32,
        "delivery_parcel_scam",
        [
            re.compile(r"\b(parcel|package|courier|shipment|customs\s+duty|redeliver(y)?|delivery\s+(failed|held|waiting)|incomplete\s+address)\b", re.IGNORECASE),
        ],
    ),
    (
        "lottery_prize_lure",
        "spark",
        "Lottery or prize reward lure",
        "Promises unexpected winnings, cash prizes, or gift cards",
        "high",
        42,
        "prize_lottery_scam",
        [
            re.compile(r"\b(congratulations!?\s+you('ve|\s+have)?\s+won|you\s+won\s+(a\s+)?(lottery|prize|jackpot)|lottery|jackpot|claim\s+your\s+(prize|reward|bonus|gift\s*card)|lucky\s+winner)\b", re.IGNORECASE),
        ],
    ),
    (
        "fake_job_offer",
        "spark",
        "Suspicious job or task offer",
        "Advertises effortless daily pay, task liking, or upfront registration fees",
        "high",
        32,
        "job_task_scam",
        [
            re.compile(r"\b(earn\s+[£$€₹]?\d+\s*(daily|per\s+day|weekly)|part[\s-]?time\s+job|like\s+(youtube|instagram)\s+videos|telegram\s+task|work\s+from\s+home.*no\s+experience|guaranteed\s+income)\b", re.IGNORECASE),
        ],
    ),
    (
        "investment_crypto_scam",
        "card",
        "Guaranteed investment or crypto lure",
        "Promises unrealistic guaranteed returns, crypto doubling, or wallet linking",
        "high",
        36,
        "investment_crypto_scam",
        [
            re.compile(r"\b(guaranteed\s+(returns?|profit)|double\s+your\s+(money|bitcoin|crypto)|crypto\s+signals?|airdrop\s+claim|connect\s+(your\s+)?wallet|200%\s+profit)\b", re.IGNORECASE),
        ],
    ),
    (
        "authority_intimidation",
        "alert",
        "Authority or legal intimidation",
        "Threatens arrest, tax penalties, or legal action to force compliance",
        "high",
        32,
        "impersonation_authority",
        [
            re.compile(r"\b(arrest\s+warrant|legal\s+action|lawsuit|police\s+case|tax\s+penalty|irs|hmrc|income\s+tax\s+notice|cyber\s+crime\s+department)\b", re.IGNORECASE),
        ],
    ),
    (
        "suspicious_contact_channel",
        "alert",
        "Unusual contact escalation",
        "Directs communication to private Telegram/WhatsApp handles or unverified numbers",
        "medium",
        18,
        "social_engineering",
        [
            re.compile(r"\b(contact\s+(us\s+)?on\s+(whatsapp|telegram)|t\.me/|wa\.me/|dm\s+us\s+now)\b", re.IGNORECASE),
        ],
    ),
]


def _check_grammar_anomalies(text: str) -> RuleFinding | None:
    alpha_chars = [c for c in text if c.isalpha()]
    upper_ratio = (sum(1 for c in alpha_chars if c.isupper()) / len(alpha_chars)) if alpha_chars else 0.0
    excessive_bangs = text.count("!") >= 3
    leetspeak_brand = bool(re.search(r"\b(paypa1|amaz0n|netfl1x|micr0soft|g00gle|app1e)\b", text, re.IGNORECASE))

    if leetspeak_brand or (len(alpha_chars) >= 20 and upper_ratio > 0.45) or excessive_bangs:
        desc_parts = []
        if leetspeak_brand:
            desc_parts.append("contains lookalike character substitutions")
        if len(alpha_chars) >= 20 and upper_ratio > 0.45:
            desc_parts.append("uses excessive ALL-CAPS emphasis")
        if excessive_bangs:
            desc_parts.append("uses repeated exclamation marks")
        return RuleFinding(
            id="grammar_anomaly",
            icon="alert",
            title="Formatting & wording anomalies",
            description="Message " + " and ".join(desc_parts),
            severity="medium",
            weight=16,
            category_hint="phishing_credential",
        )
    return None


def analyze_message_deterministic(content: str) -> DeterministicScanOutcome:
    """Run Stage 1 deterministic scam rules on message text."""
    findings: List[RuleFinding] = []
    category_votes: Dict[str, int] = {}
    notes: List[str] = []

    stripped = content.strip()
    is_short_ambiguous = len(stripped) < 20

    # Check prompt injection attempts inside untrusted text
    prompt_injection = any(pat.search(stripped) for pat in _PROMPT_INJECTION_PATTERNS)
    if prompt_injection:
        findings.append(
            RuleFinding(
                id="prompt_injection_probe",
                icon="alert",
                title="Adversarial instruction text",
                description="Contains embedded commands attempting to override security classification",
                severity="high",
                weight=45,
                category_hint="suspicious_manipulation",
            )
        )
        category_votes["suspicious_manipulation"] = category_votes.get("suspicious_manipulation", 0) + 45

    # Match social engineering & fraud rules
    for rule_id, icon, title, desc, severity, weight, cat_hint, patterns in _RULE_SPECS:
        if any(pat.search(stripped) for pat in patterns):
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

    grammar_finding = _check_grammar_anomalies(stripped)
    if grammar_finding:
        findings.append(grammar_finding)
        category_votes[grammar_finding.category_hint] = category_votes.get(grammar_finding.category_hint, 0) + grammar_finding.weight

    # Extract and lexically inspect embedded URLs
    extracted_urls = extract_urls_from_text(stripped)
    defanged = [defang_url(u) for u in extracted_urls]

    if extracted_urls:
        max_url_score = 0
        has_shortener = False
        url_notes: List[str] = []

        for raw_url in extracted_urls:
            lex = analyze_url_lexically(raw_url)
            max_url_score = max(max_url_score, lex.score)
            if lex.is_shortener:
                has_shortener = True
            url_notes.extend(lex.reasons)

        if has_shortener:
            findings.append(
                RuleFinding(
                    id="shortened_url",
                    icon="link",
                    title="Shortened URL hides destination",
                    description="Uses a link shortener that conceals the real destination domain",
                    severity="high",
                    weight=34,
                    category_hint="phishing_credential",
                )
            )
            category_votes["phishing_credential"] = category_votes.get("phishing_credential", 0) + 34
        elif max_url_score >= 30:
            findings.append(
                RuleFinding(
                    id="suspicious_embedded_link",
                    icon="link",
                    title="Suspicious embedded link",
                    description=url_notes[0] if url_notes else "Contains an untrusted or deceptive web link",
                    severity="high" if max_url_score >= 60 else "medium",
                    weight=max(28, min(48, max_url_score // 2)),
                    category_hint="phishing_credential",
                )
            )
            category_votes["phishing_credential"] = category_votes.get("phishing_credential", 0) + 32
        else:
            findings.append(
                RuleFinding(
                    id="contains_unverified_link",
                    icon="link",
                    title="Contains web link",
                    description="Message includes a link that should be verified before clicking",
                    severity="low",
                    weight=12,
                    category_hint="uncertain",
                )
            )
            notes.append("Message contains an embedded link whose destination was not crawled during text scan.")

    # Aggregate deterministic score (capped at 98; non-linear diminishing returns for extra low signals)
    if not findings:
        if is_short_ambiguous:
            score = 36
            scam_category = "uncertain"
            confidence = 0.45
            notes.append("Message is too brief to reliably verify intent.")
        else:
            score = 10
            scam_category = "none_detected"
            confidence = 0.78
    else:
        sorted_weights = sorted((f.weight for f in findings), reverse=True)
        raw_total = sorted_weights[0] + sum(int(w * 0.80) for w in sorted_weights[1:4])
        # Bonus when classic multi-vector scam combo occurs
        if len(findings) >= 2 and any(f.severity == "high" for f in findings):
            raw_total += 10
        if len(findings) >= 3 and any(f.severity == "high" for f in findings):
            raw_total += 6
        score = min(98, raw_total)
        scam_category = max(category_votes.items(), key=lambda kv: kv[1])[0] if category_votes else "uncertain"
        confidence = min(0.95, 0.68 + 0.06 * len(findings))

    return DeterministicScanOutcome(
        score=score,
        scam_category=scam_category,
        confidence=confidence,
        signals=findings,
        extracted_urls=extracted_urls,
        defanged_urls=defanged,
        prompt_injection_detected=prompt_injection,
        is_short_ambiguous=is_short_ambiguous,
        notes=notes,
    )
