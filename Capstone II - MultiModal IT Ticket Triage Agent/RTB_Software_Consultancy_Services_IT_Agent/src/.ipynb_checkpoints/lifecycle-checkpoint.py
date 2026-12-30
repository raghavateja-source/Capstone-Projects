from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class TicketLifecycleManager:
    """
    Persists per-case lifecycle state, clarification pause/resume tokens,
    full audit event traces, incident-storm burst counts, and anonymized cross-ticket stats in SQLite.
    """

    VALID_STATES = {
        "open",
        "investigating",
        "awaiting_clarification",
        "awaiting_user_confirmation",
        "auto_resolved",
        "awaiting_engineer",
        "escalated",
        "closed",
        "reopened",
    }

    def __init__(self, db_path: Path = Path("outputs/audit.db")):
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    ticket_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    active_mode TEXT,
                    category TEXT,
                    priority TEXT,
                    sla_minutes INTEGER,
                    owner_team TEXT,
                    confidence REAL,
                    clarification_round INTEGER DEFAULT 0,
                    resume_token TEXT,
                    case_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ticket_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    detail_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS anonymized_memory (
                    pattern_key TEXT PRIMARY KEY,
                    count INTEGER NOT NULL,
                    last_seen TEXT NOT NULL
                )
                """
            )

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def log_event(self, ticket_id: str, actor: str, event_type: str, detail: dict[str, Any]) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO audit_events (ticket_id, timestamp, actor, event_type, detail_json) VALUES (?, ?, ?, ?, ?)",
                (ticket_id, self._now(), actor, event_type, json.dumps(detail)),
            )

    def save_case(self, case_record: dict[str, Any]) -> None:
        state = case_record["lifecycle_state"]
        assert state in self.VALID_STATES, f"Invalid lifecycle state: {state}"
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO cases (ticket_id, state, active_mode, category, priority, sla_minutes, owner_team,
                                   confidence, clarification_round, resume_token, case_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ticket_id) DO UPDATE SET
                    state=excluded.state,
                    active_mode=excluded.active_mode,
                    category=excluded.category,
                    priority=excluded.priority,
                    sla_minutes=excluded.sla_minutes,
                    owner_team=excluded.owner_team,
                    confidence=excluded.confidence,
                    clarification_round=excluded.clarification_round,
                    resume_token=excluded.resume_token,
                    case_json=excluded.case_json,
                    updated_at=excluded.updated_at
                """,
                (
                    case_record["ticket_id"],
                    state,
                    case_record.get("active_mode"),
                    case_record.get("category"),
                    case_record.get("priority"),
                    case_record.get("sla_minutes", 480),
                    case_record.get("owner_team"),
                    case_record.get("confidence", 0.0),
                    case_record.get("clarification_round", 0),
                    case_record.get("resume_token"),
                    json.dumps(case_record),
                    self._now(),
                ),
            )

    def record_anonymized_pattern(self, pattern_key: str) -> int:
        """Increment and return anonymized pattern count (zero PII/credentials)."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO anonymized_memory (pattern_key, count, last_seen)
                VALUES (?, 1, ?)
                ON CONFLICT(pattern_key) DO UPDATE SET count = count + 1, last_seen = excluded.last_seen
                """,
                (pattern_key, self._now()),
            )
            row = conn.execute("SELECT count FROM anonymized_memory WHERE pattern_key = ?", (pattern_key,)).fetchone()
        return int(row[0]) if row else 1

    def get_trace(self, ticket_id: str) -> list[dict[str, Any]]:
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT timestamp, actor, event_type, detail_json FROM audit_events WHERE ticket_id = ? ORDER BY id ASC",
                (ticket_id,),
            ).fetchall()
        return [
            {"timestamp": r[0], "actor": r[1], "event_type": r[2], "detail": json.loads(r[3])}
            for r in rows
        ]

    def apply_engineer_override(self, ticket_id: str, new_team: str, engineer_note: str) -> dict[str, Any]:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute("SELECT case_json FROM cases WHERE ticket_id = ?", (ticket_id,)).fetchone()
        if not row:
            raise KeyError(f"Case {ticket_id} not found.")
        rec = json.loads(row[0])
        old_team = rec.get("owner_team")
        rec["owner_team"] = new_team
        rec["lifecycle_state"] = "escalated"
        rec["engineer_override"] = {"previous_team": old_team, "new_team": new_team, "note": engineer_note}
        self.save_case(rec)
        self.log_event(ticket_id, "HUMAN_ENGINEER", "override_team", rec["engineer_override"])
        self.record_anonymized_pattern(f"override:{old_team}->{new_team}")
        return rec

    def export_handoff_brief_md(self, case_record: dict[str, Any], out_dir: Path | None = None) -> Path:
        """Export a copy-pasteable ServiceNow / Jira Markdown escalation or resolution brief."""
        target_dir = out_dir or (self.db_path.parent / "briefs")
        target_dir.mkdir(parents=True, exist_ok=True)
        tid = case_record["ticket_id"]
        trace = self.get_trace(tid)
        evidence_lines = case_record.get("extracted_evidence") or ["None extracted"]
        citations = case_record.get("citations") or ["None"]
        asset = case_record.get("asset_profile") or {}
        svc = case_record.get("service_status") or {}

        md_lines = [
            f"# IT Service Desk Handoff Brief — {tid}",
            "",
            f"- **Lifecycle State:** `{case_record.get('lifecycle_state', 'unknown').upper()}`",
            f"- **Priority & SLA Target:** `{case_record.get('priority', 'P3')}` ({case_record.get('sla_minutes', 480)} min)",
            f"- **Assigned Owner Team:** **{case_record.get('owner_team', 'Service Desk Triage')}**",
            f"- **Category:** {case_record.get('category', 'Unknown')}",
            f"- **Model Backend / Confidence:** `{case_record.get('active_mode')}` (conf = {case_record.get('confidence', 0.0):.2f})",
            f"- **Asset Profile:** ID `{asset.get('asset_id', 'N/A')}` | OS: {asset.get('os', 'N/A')} | Dept: {asset.get('department', 'N/A')} | 7d Auto-Fixes: {asset.get('recent_auto_fixes_7d', 0)}",
            f"- **Service Status:** `{svc.get('service_name', 'N/A')}` -> `{svc.get('status', 'N/A')}` (Incident: {svc.get('incident_id')})",
            "",
            "## Multimodal Extracted Evidence",
            *[f"- {ev}" for ev in evidence_lines],
            "",
            "## Cited SOP Passages",
            *[f"- {c}" for c in citations],
            "",
            "## Action, Verification & Summary",
            f"- **Action Executed:** `{case_record.get('action_executed', 'None')}` | **Verified:** `{case_record.get('verified', False)}` | **Rollback:** `{case_record.get('rollback_executed', False)}`",
            f"- **Summary Brief:** {case_record.get('response_or_brief', '')}",
            "",
            f"## SQLite Audit Trace ({len(trace)} events)",
            *[f"1. `[{ev['actor']}]` **{ev['event_type']}** ({ev['timestamp']})" for ev in trace],
        ]
        out_path = target_dir / f"{tid.lower().replace('-', '_')}_handoff.md"
        out_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
        return out_path

    def list_recent_cases(self, state_filter: str = "ALL", limit: int = 100) -> list[dict[str, Any]]:
        """Query SQLite cases table for the live ServiceNow Queue tab & CSV export."""
        with sqlite3.connect(self.db_path) as conn:
            if state_filter and state_filter != "ALL":
                rows = conn.execute(
                    "SELECT ticket_id, state, priority, sla_minutes, category, owner_team, confidence, active_mode, updated_at "
                    "FROM cases WHERE state = ? ORDER BY updated_at DESC LIMIT ?",
                    (state_filter, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT ticket_id, state, priority, sla_minutes, category, owner_team, confidence, active_mode, updated_at "
                    "FROM cases ORDER BY updated_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        cols = ["ticket_id", "state", "priority", "sla_minutes", "category", "assignment_group", "confidence", "backend", "updated_at"]
        return [dict(zip(cols, r)) for r in rows]

    def export_audit_csv(self, out_path: Path | None = None) -> Path:
        """Export full SQLite ServiceNow audit queue to CSV (Excel-ready)."""
        import csv
        target = out_path or (self.db_path.parent / "servicenow_audit_log.csv")
        target.parent.mkdir(parents=True, exist_ok=True)
        rows = self.list_recent_cases(state_filter="ALL", limit=5000)
        cols = ["ticket_id", "state", "priority", "sla_minutes", "category", "assignment_group", "confidence", "backend", "updated_at"]
        with target.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for r in rows:
                w.writerow(r)
        return target
