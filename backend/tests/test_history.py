"""Scan history pagination, search, filtering, detail, deletion, and export tests."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_history_pagination_search_filters_and_demo_toggle(client: TestClient):
    # Seeded 5 demo records initially
    all_res = client.get("/api/scans?page=1&limit=2")
    assert all_res.status_code == 200
    p1 = all_res.json()
    assert len(p1["items"]) == 2
    assert p1["pagination"]["total"] == 5
    assert p1["pagination"]["totalPages"] == 3
    assert p1["demoRecordsIncluded"] == 2

    # Exclude demo records -> 0 real scans
    real_only = client.get("/api/scans?include_demo=false")
    assert real_only.status_code == 200
    assert real_only.json()["pagination"]["total"] == 0

    # Create a real scan and verify filter combinations
    created = client.post(
        "/api/scans/message",
        json={"content": "Congratulations! You won a lottery jackpot prize! Claim reward at http://bit.ly/win"},
    )
    assert created.status_code == 200
    scan_id = created.json()["id"]

    search_res = client.get("/api/scans?q=lottery&include_demo=false")
    assert search_res.status_code == 200
    assert search_res.json()["pagination"]["total"] == 1
    assert search_res.json()["items"][0]["id"] == scan_id

    type_filter = client.get("/api/scans?type=message&risk=HIGH%20RISK&include_demo=false")
    assert type_filter.status_code == 200
    assert type_filter.json()["pagination"]["total"] == 1

    # Detail lookup
    detail = client.get(f"/api/scans/{scan_id}")
    assert detail.status_code == 200
    assert detail.json()["id"] == scan_id

    # Delete scan
    deleted = client.delete(f"/api/scans/{scan_id}")
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "id": scan_id}
    assert client.get(f"/api/scans/{scan_id}").status_code == 404


def test_history_export_csv_with_formula_injection_protection_and_json(client: TestClient):
    # Insert a message beginning with a spreadsheet formula character '='
    r = client.post(
        "/api/scans/message",
        json={"content": "=CMD('calc') URGENT send OTP 1234 to claim prize now!"},
    )
    assert r.status_code == 200

    csv_res = client.get("/api/scans/export?format=csv&include_demo=false")
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.headers["content-type"]
    assert "attachment;" in csv_res.headers["content-disposition"]
    # Formula prefix neutralized with leading single quote
    assert "'=CMD('calc')" in csv_res.text

    json_res = client.get("/api/scans/export?format=json&include_demo=false")
    assert json_res.status_code == 200
    data = json_res.json()
    assert data["exportedCount"] == 1
