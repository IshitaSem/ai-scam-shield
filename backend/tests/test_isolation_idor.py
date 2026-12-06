"""Authorization and multi-user IDOR isolation tests."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_anonymous_requests_rejected_on_all_private_endpoints(anon_client: TestClient):
    private_requests = [
        ("GET", "/api/auth/me"),
        ("GET", "/api/dashboard/summary"),
        ("POST", "/api/scans/message"),
        ("POST", "/api/scans/website"),
        ("POST", "/api/scans/email"),
        ("GET", "/api/scans"),
        ("GET", "/api/scans/export"),
        ("GET", "/api/scans/demo-scan-001"),
        ("DELETE", "/api/scans/demo-scan-001"),
        ("GET", "/api/notifications"),
        ("PATCH", "/api/notifications/demo-notif-001/read"),
        ("GET", "/api/settings"),
        ("PATCH", "/api/settings"),
    ]
    for method, path in private_requests:
        kwargs = {"json": {"content": "hello world"}} if method == "POST" else {}
        res = anon_client.request(method, path, **kwargs)
        assert res.status_code == 401, f"{method} {path} returned {res.status_code} instead of 401"

    # Public routes remain accessible
    assert anon_client.get("/api/health").status_code == 200
    assert anon_client.get("/api/safety/articles").status_code == 200
    assert anon_client.get("/api/safety/emergency").status_code == 200


def test_strict_user_isolation_idor_and_demo_separation(user_client_factory):
    client_a, user_a = user_client_factory(full_name="Alice User", email="alice.iso@example.com")
    client_b, user_b = user_client_factory(full_name="Bob User", email="bob.iso@example.com")

    # Neither real user sees Alex Morgan demo records or demo stats even if ?include_demo=true
    dash_a0 = client_a.get("/api/dashboard/summary?include_demo=true").json()
    assert dash_a0["user"]["fullName"] == "Alice User"
    assert client_a.get("/api/auth/me").json()["email"] == "alice.iso@example.com"
    assert dash_a0["user"]["isDemo"] is False
    assert dash_a0["demoStats"]["demoRecordsCount"] == 0
    assert dash_a0["recentScans"] == []
    assert client_a.get("/api/scans?include_demo=true").json()["items"] == []

    # User A creates a HIGH RISK scan (which also triggers an alert notification for User A)
    scan_res = client_a.post(
        "/api/scans/message",
        json={"content": "URGENT: Bank account blocked! Share OTP 994422 at http://bit.ly/bank-fix"},
    )
    assert scan_res.status_code == 200
    scan_id = scan_res.json()["id"]

    # User A sees it in dashboard, history, export, and notifications
    assert client_a.get("/api/dashboard/summary").json()["totalScans"] == 1
    assert client_a.get("/api/scans").json()["pagination"]["total"] == 1
    notifs_a = client_a.get("/api/notifications").json()["items"]
    high_notif = next(n for n in notifs_a if n["severity"] == "high")

    # User B CANNOT see User A's scan, details, delete it, export it, or touch User A's notification
    assert client_b.get("/api/dashboard/summary").json()["totalScans"] == 0
    assert client_b.get("/api/scans").json()["pagination"]["total"] == 0
    assert client_b.get(f"/api/scans/{scan_id}").status_code == 404
    assert client_b.delete(f"/api/scans/{scan_id}").status_code == 404
    assert client_b.get("/api/scans/export?format=json").json()["exportedCount"] == 0
    assert client_b.patch(f"/api/notifications/{high_notif['id']}/read").status_code == 404

    # User B notifications only show Bob's welcome notification (not Alice's high-risk alert)
    notifs_b = client_b.get("/api/notifications").json()["items"]
    assert all(n["id"] != high_notif["id"] for n in notifs_b)

    # User B changing settings does NOT affect User A
    client_b.patch("/api/settings", json={"fullName": "Bob Updated", "saveScanHistory": False})
    settings_a = client_a.get("/api/settings").json()
    assert settings_a["user"]["fullName"] == "Alice User"
    assert settings_a["saveScanHistory"] is True

    # Confirm Alice's scan was NOT deleted by Bob's IDOR attempt
    assert client_a.get(f"/api/scans/{scan_id}").status_code == 200
