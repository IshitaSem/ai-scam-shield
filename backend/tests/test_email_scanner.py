"""Unit tests for email header parsing and phishing rules."""

from __future__ import annotations

from app.services.email_analyzer import analyze_email_deterministic


def test_detects_spoofed_brand_sender_and_billing_scam():
    email_text = (
        "From: Netflix Support <billing@netflix-support.co>\n"
        "Subject: Payment declined - act immediately\n\n"
        "Your billing failed. Update your credit card within 24 hours at https://netflix-support.co/pay"
    )
    out = analyze_email_deterministic(email_text)
    assert out.sender_address == "billing@netflix-support.co"
    assert out.display_name_spoofed is True
    assert out.score >= 70
    ids = {s.id for s in out.signals}
    assert "sender_domain_spoof" in ids
    assert "fake_invoice_bec" in ids


def test_detects_reply_to_mismatch_and_auth_failure():
    email_text = (
        "From: Payroll Dept <payroll@company-portal.com>\n"
        "Reply-To: attacker@evil-domain.xyz\n"
        "Authentication-Results: spf=fail dkim=fail\n"
        "Subject: Overdue invoice\n\n"
        "Please process updated bank details for wire transfer today."
    )
    out = analyze_email_deterministic(email_text)
    assert out.reply_to_mismatch is True
    assert out.auth_header_failed is True
    assert out.score >= 75


def test_benign_meeting_email():
    email_text = (
        "From: Sarah <sarah@university.edu>\n"
        "Subject: Meeting reminder - Tuesday\n\n"
        "Hi Alex, reminder that our weekly engineering sync is on Tuesday at 10am in Room 4."
    )
    out = analyze_email_deterministic(email_text)
    assert out.score < 30
    assert out.scam_category == "none_detected"
