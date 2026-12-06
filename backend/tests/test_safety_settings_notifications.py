"""Tests for Safety Centre, Notifications, and User Settings endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_safety_articles_search_detail_and_emergency(client: TestClient):
    res = client.get("/api/safety/articles")
    assert res.status_code == 200
    articles = res.json()["articles"]
    assert len(articles) >= 3

    filtered = client.get("/api/safety/articles?q=voice%20cloning")
    assert filtered.status_code == 200
    assert len(filtered.json()["articles"]) == 1
    slug = filtered.json()["articles"][0]["slug"]

    detail = client.get(f"/api/safety/articles/{slug}")
    assert detail.status_code == 200
    assert len(detail.json()["sections"]) >= 1

    assert client.get("/api/safety/articles/nonexistent-slug").status_code == 404

    emergency = client.get("/api/safety/emergency")
    assert emergency.status_code == 200
    assert len(emergency.json()["steps"]) >= 3
    assert len(emergency.json()["helplines"]) >= 1


def test_notifications_auto_created_on_high_risk_and_mark_read(client: TestClient):
    before = client.get("/api/notifications")
    assert before.status_code == 200
    initial_unread = before.json()["unreadCount"]

    # High-risk scan creates an alert notification automatically
    scan_res = client.post(
        "/api/scans/message",
        json={"content": "URGENT: Bank account suspended! Send OTP 554433 immediately at http://bit.ly/bank"},
    )
    assert scan_res.status_code == 200

    after = client.get("/api/notifications")
    assert after.status_code == 200
    assert after.json()["unreadCount"] == initial_unread + 1
    newest_id = after.json()["items"][0]["id"]

    mark = client.patch(f"/api/notifications/{newest_id}/read")
    assert mark.status_code == 200
    assert mark.json() == {"id": newest_id, "read": True}


def test_settings_get_patch_and_disable_history_saving(client: TestClient):
    get_res = client.get("/api/settings")
    assert get_res.status_code == 200
    assert get_res.json()["user"]["fullName"] == "Alex Morgan"
    assert get_res.json()["saveScanHistory"] is True

    patch_res = client.patch("/api/settings", json={"saveScanHistory": False})
    assert patch_res.status_code == 200
    assert patch_res.json()["saveScanHistory"] is False

    # Scanning now runs cleanly without saving to history
    scan_res = client.post(
        "/api/scans/message",
        json={"content": "Hi Alex, confirming lunch tomorrow at 1pm."},
    )
    assert scan_res.status_code == 200
    assert scan_res.json()["persisted"] is False

    history = client.get("/api/scans?include_demo=false")
    assert history.json()["pagination"]["total"] == 0
