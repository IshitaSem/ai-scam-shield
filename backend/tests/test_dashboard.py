"""Dashboard summary & demo-data separation tests."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_dashboard_separates_demo_data_from_real_stats(client: TestClient):
    # Initially 0 real scans exist, while 5 demo samples are seeded separately
    initial = client.get("/api/dashboard/summary")
    assert initial.status_code == 200
    d0 = initial.json()
    assert d0["totalScans"] == 0
    assert d0["threatsBlocked"] == 0
    assert d0["statsScope"] == "real_user_scans_only"
    assert d0["demoStats"]["demoRecordsCount"] == 5
    assert d0["user"]["fullName"] == "Alex Morgan"
    assert d0["user"]["initials"] == "AM"
    assert len(d0["recentScans"]) == 4
    assert all(item["isDemo"] is True for item in d0["recentScans"])

    # Run 2 real scans: 1 HIGH RISK scam, 1 SAFE normal message
    r_scam = client.post(
        "/api/scans/message",
        json={"content": "URGENT bank KYC blocked! Share OTP 445566 at http://bit.ly/fix-kyc now!"},
    )
    assert r_scam.status_code == 200

    r_safe = client.post(
        "/api/scans/message",
        json={"content": "Hi Alex, our engineering design sync is confirmed for Thursday afternoon."},
    )
    assert r_safe.status_code == 200

    after = client.get("/api/dashboard/summary")
    assert after.status_code == 200
    d1 = after.json()
    # Real stats strictly reflect ONLY the 2 user scans, never mixed with the 5 demo records
    assert d1["totalScans"] == 2
    assert d1["scansThisWeek"] == 2
    assert d1["threatsBlocked"] == 1
    assert d1["threatsPercentage"] == 50
    assert d1["demoStats"]["demoRecordsCount"] == 5
    assert d1["recentScans"][0]["isDemo"] is False
    assert d1["recentScans"][1]["isDemo"] is False
