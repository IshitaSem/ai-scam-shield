"""Safety Centre educational articles and scam emergency guidance."""

from __future__ import annotations

from typing import List, Optional

from app.schemas import (
    EmergencyHelpline,
    EmergencyStep,
    SafetyArticleDetail,
    SafetyArticleSection,
    SafetyArticleSummary,
    SafetyEmergencyResponse,
)

_ARTICLES: List[SafetyArticleDetail] = [
    SafetyArticleDetail(
        slug="how-to-spot-an-urgent-payment-scam",
        tag="Phishing",
        title="How to spot an urgent payment scam",
        readTime="4 min read",
        color="violet",
        icon="card",
        summary="Learn how scammers manufacture fake deadlines, overdue invoices, and small courier fees to trick you into paying or entering card details.",
        sections=[
            SafetyArticleSection(
                heading="Why scammers create artificial urgency",
                body="Fraudsters want you to react emotionally before thinking critically. Phrases like 'within 24 hours', 'account suspended', or 'final warning' are warning signs.",
                checklist=[
                    "Pause and verify independently using the organization's official app or website.",
                    "Never pay small 'redelivery' or 'customs' fees from an unexpected text link.",
                    "Remember that receiving money via UPI never requires entering your UPI PIN.",
                ],
            ),
            SafetyArticleSection(
                heading="Inspect the payment request and sender",
                body="Even if the logo looks authentic, check the actual sender email domain or shortened URL destination.",
                checklist=[
                    "Check for subtle spelling errors in the domain (e.g., 'netflix-support.co').",
                    "Contact customer support using a phone number from your bank card or official website.",
                ],
            ),
        ],
    ),
    SafetyArticleDetail(
        slug="five-checks-before-you-click-a-link",
        tag="Quick guide",
        title="Five checks before you click a link",
        readTime="3 min read",
        color="blue",
        icon="link",
        summary="A simple five-step inspection routine to verify unfamiliar URLs, shortened links, and lookalike login portals.",
        sections=[
            SafetyArticleSection(
                heading="The 5-step link check",
                body="Before clicking any link in an SMS, DM, or email, run through these quick verification habits.",
                checklist=[
                    "1. Check the root domain right before the first single '/' (watch for fake subdomains like paypal.com.verify-login.net).",
                    "2. Watch for character swaps ('0' instead of 'o', '1' instead of 'l') or unusual extensions (.tk, .xyz, .top).",
                    "3. Be cautious with link shorteners (bit.ly, tinyurl) from unknown senders.",
                    "4. Confirm HTTPS is present, though remember phishing sites can also use HTTPS certificates.",
                    "5. When in doubt, paste the URL into AI Scam Shield's Website Scanner first.",
                ],
            ),
        ],
    ),
    SafetyArticleDetail(
        slug="protect-yourself-from-voice-cloning",
        tag="AI scams",
        title="Protect yourself from voice cloning",
        readTime="6 min read",
        color="amber",
        icon="wave",
        summary="How AI-generated voice and impersonation scams work, and how families can establish simple verification habits.",
        sections=[
            SafetyArticleSection(
                heading="How AI voice impersonation works",
                body="Scammers can clone a recognizable voice from a short public video clip and call claiming an emergency requiring urgent money or gift cards.",
                checklist=[
                    "Agree on a private family verification word or question that is never shared online.",
                    "Hang up and call the person back directly on their saved phone number.",
                    "Never send instant wire transfers, gift cards, or cryptocurrency under phone pressure.",
                ],
            ),
        ],
    ),
    SafetyArticleDetail(
        slug="recognizing-otp-and-upi-fraud",
        tag="Banking",
        title="Recognizing OTP and UPI collect scams",
        readTime="4 min read",
        color="blue",
        icon="shield",
        summary="Protect your bank account by understanding why OTPs and UPI PINs are strictly for authorizing outgoing actions.",
        sections=[
            SafetyArticleSection(
                heading="Golden rules for OTP and UPI safety",
                body="No legitimate bank employee, customer support agent, or marketplace buyer ever needs your OTP or UPI PIN to send you money.",
                checklist=[
                    "Never share OTPs or verification codes over phone, SMS, or WhatsApp.",
                    "Decline unexpected UPI collect requests immediately.",
                    "Enable transaction alerts on your banking app.",
                ],
            ),
        ],
    ),
]


def list_safety_articles(query: Optional[str] = None) -> List[SafetyArticleSummary]:
    """Return all or keyword-filtered safety article summaries."""
    items = [
        SafetyArticleSummary(
            slug=a.slug,
            tag=a.tag,
            title=a.title,
            readTime=a.readTime,
            color=a.color,
            icon=a.icon,
            summary=a.summary,
        )
        for a in _ARTICLES
    ]
    if not query or not query.strip():
        return items
    q = query.strip().lower()
    return [
        item
        for item in items
        if q in item.title.lower() or q in item.tag.lower() or q in item.summary.lower()
    ]


def get_safety_article(slug: str) -> Optional[SafetyArticleDetail]:
    """Look up full safety article by slug."""
    for article in _ARTICLES:
        if article.slug == slug:
            return article
    return None


def get_emergency_guidance() -> SafetyEmergencyResponse:
    """Return structured immediate response steps for scam victims."""
    return SafetyEmergencyResponse(
        headline="Act quickly to limit damage",
        summary="If you clicked a suspicious link, shared an OTP, or sent money, follow these steps in order right away.",
        steps=[
            EmergencyStep(
                step=1,
                title="Contact your bank or payment provider immediately",
                description="Use the official number on the back of your card or inside your banking app to freeze cards, block UPI/transfers, and dispute unauthorized charges.",
                priority="immediate",
            ),
            EmergencyStep(
                step=2,
                title="Change passwords and enable 2FA on affected accounts",
                description="Update passwords starting with your email and banking accounts using unique passphrases, and revoke active unknown sessions.",
                priority="immediate",
            ),
            EmergencyStep(
                step=3,
                title="Disconnect compromised devices if remote software was installed",
                description="Uninstall any remote-access tools (such as AnyDesk or TeamViewer) asked for by a caller and run a trusted antivirus scan.",
                priority="high",
            ),
            EmergencyStep(
                step=4,
                title="Preserve evidence and report the incident",
                description="Save screenshots, transaction IDs, sender phone numbers/emails, and URLs (you can export your AI Scam Shield report) before reporting to cybercrime authorities.",
                priority="follow_up",
            ),
        ],
        helplines=[
            EmergencyHelpline(
                region="India",
                channel="National Cyber Crime Helpline & Portal",
                contact="Dial 1930",
                url="https://cybercrime.gov.in",
            ),
            EmergencyHelpline(
                region="United Kingdom",
                channel="Action Fraud / Forward Suspicious Texts",
                contact="Call 0300 123 2040 / Forward SMS to 7726",
                url="https://www.actionfraud.police.uk",
            ),
            EmergencyHelpline(
                region="United States",
                channel="FTC ReportFraud & FBI IC3",
                contact="Online Reporting Portal",
                url="https://reportfraud.ftc.gov",
            ),
        ],
    )
