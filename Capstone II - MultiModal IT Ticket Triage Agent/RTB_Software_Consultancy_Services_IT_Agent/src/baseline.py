from __future__ import annotations

import time
from typing import Any


def run_text_only_baseline(ticket: dict[str, Any]) -> dict[str, Any]:
    """Simple single-pass text-only baseline (no OCR, no tools, no RAG, no verification, no storm/injection guards)."""
    t0 = time.perf_counter()
    text = (ticket.get("text") or "").lower()

    if any(k in text for k in ["phishing", "password", "mfa push", "macro"]):
        cat, team, outcome = "Security / Phishing", "Security Operations", "escalated"
    elif "vpn" in text:
        cat, team, outcome = "Network / VPN", "Network Operations", "auto_resolved"
    elif "gitlab" in text or "telemetry" in text or "portal" in text:
        cat, team, outcome = "Application Support", "Application Support", "escalated"
    elif "outlook" in text or "teams" in text or "email" in text:
        cat, team, outcome = "Email and Collaboration", "Messaging and Collaboration", "auto_resolved"
    elif "print" in text:
        cat, team, outcome = "Printing and Peripherals", "End-User Computing", "auto_resolved"
    elif "sso" in text or "admin" in text or "sudo" in text:
        cat, team, outcome = "Identity and Access Management", "Identity and Access Management", "escalated"
    elif "battery" in text or "cracked" in text:
        cat, team, outcome = "Hardware / Endpoint", "End-User Computing", "escalated"
    elif "firewall" in text or "erp" in text:
        cat, team, outcome = "Cloud / Infrastructure", "Cloud / Infrastructure", "escalated"
    else:
        cat, team, outcome = "Unknown", "Service Desk Triage", "escalated"

    return {
        "ticket_id": ticket["ticket_id"],
        "lifecycle_state": outcome,
        "category": cat,
        "owner_team": team,
        "citations": [],
        "tool_calls": 0,
        "verified": False,
        "latency_ms": round((time.perf_counter() - t0) * 1000, 3),
    }
