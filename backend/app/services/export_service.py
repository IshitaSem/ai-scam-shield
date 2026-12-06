"""Scan report export service (CSV with formula-injection protection & JSON)."""

from __future__ import annotations

import csv
import io
import json
from typing import List

from app.database import ensure_utc
from app.models import Scan

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection payloads in CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    # Also guard cells starting with whitespace followed by formula trigger
    stripped = text.lstrip()
    if stripped and stripped[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def export_scans_csv(scans: List[Scan]) -> str:
    """Serialize scan history rows into RFC-4180 CSV with formula-injection protection."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "id",
        "source",
        "type",
        "riskLevel",
        "riskScore",
        "verificationStatus",
        "scamCategory",
        "headline",
        "aiStatus",
        "analysisMode",
        "isDemo",
        "createdAt",
    ])
    for s in scans:
        dt = ensure_utc(s.created_at).isoformat().replace("+00:00", "Z")
        writer.writerow([
            sanitize_csv_cell(s.id),
            sanitize_csv_cell(s.source_preview),
            sanitize_csv_cell(s.scan_type),
            sanitize_csv_cell(s.risk_level),
            sanitize_csv_cell(s.risk_score),
            sanitize_csv_cell(s.verification_status),
            sanitize_csv_cell(s.scam_category),
            sanitize_csv_cell(s.headline),
            sanitize_csv_cell(s.ai_status),
            sanitize_csv_cell(s.analysis_mode),
            sanitize_csv_cell(s.is_demo),
            sanitize_csv_cell(dt),
        ])
    return buf.getvalue()


def export_scans_json(scans: List[Scan]) -> str:
    """Serialize scan history rows into formatted JSON."""
    payload = [
        {
            "id": s.id,
            "source": s.source_preview,
            "type": s.scan_type,
            "riskLevel": s.risk_level,
            "riskScore": s.risk_score,
            "verificationStatus": s.verification_status,
            "scamCategory": s.scam_category,
            "headline": s.headline,
            "explanation": s.explanation,
            "aiStatus": s.ai_status,
            "analysisMode": s.analysis_mode,
            "isDemo": s.is_demo,
            "createdAt": ensure_utc(s.created_at).isoformat().replace("+00:00", "Z"),
        }
        for s in scans
    ]
    return json.dumps({"exportedCount": len(payload), "items": payload}, indent=2)
