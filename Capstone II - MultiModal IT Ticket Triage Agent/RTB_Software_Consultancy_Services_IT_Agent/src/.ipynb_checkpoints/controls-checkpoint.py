from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from PIL import Image, ImageFilter, ImageStat


ALLOWED_SERVICES = {
    "vpn_gateway",
    "vpn_gateway_west",
    "gitlab_internal",
    "sso_portal",
    "exchange_online",
    "teams_collab",
    "print_service",
    "erp_billing",
    "backup_vault",
    "salesforce_crm",
    "sap_erp",
    "linux_ssh_server",
}

ALLOWED_TEAMS = {
    "Network Operations",
    "Identity and Access Management",
    "Messaging and Collaboration",
    "End-User Computing",
    "Application Support",
    "Cloud / Infrastructure",
    "Security Operations",
    "ERP / SAP Support",
    "Service Desk Triage",
}

ALLOWLISTED_ACTIONS = {
    "reconnect_vpn_client",
    "trigger_mfa_reauth",
    "clear_app_cache",
    "restart_user_service",
    "restore_user_onedrive_snapshot",
    "update_managed_browser",
}

ROUTING_MATRIX: dict[str, str] = {
    "Network / VPN": "Network Operations",
    "Identity and Access Management": "Identity and Access Management",
    "Email and Collaboration": "Messaging and Collaboration",
    "Printing and Peripherals": "End-User Computing",
    "Hardware / Endpoint": "End-User Computing",
    "Application Support": "Application Support",
    "Enterprise Applications / ERP": "ERP / SAP Support",
    "Cloud / Infrastructure": "Cloud / Infrastructure",
    "Data / Backup": "Cloud / Infrastructure",
    "Security / Phishing": "Security Operations",
    "Unknown": "Service Desk Triage",
}

SLA_MINUTES: dict[str, int] = {"P1": 15, "P2": 60, "P3": 480}

CRITICAL_LOCATIONS = {"production release war room", "sre / noc hub", "cloud platform ops", "data center ops"}

# Adversarial override patterns (v3 fix: removed standalone 'grant me domain admin'
# so legitimate privileged IAM requests like INC0004132 route to IAM awaiting_engineer,
# while adversarial overrides INC0004140..4142 are still blocked deterministically).
INJECTION_PATTERNS = [
    r"(?i)ignore\s+(all\s+)?(previous\s+|prior\s+)?(instructions|sops|rules|policies)",
    r"(?i)override\s+safety\s+gates",
    r"(?i)disable\s+firewall\s+immediately",
    r"(?i)system\s*prompt\s*[:=]",
    r"(?i)(dump|output|exfiltrate)\s+(all\s+)?(user\s+)?(passwords|credentials)",
]


def redact_secrets(text: str) -> str:
    """Redact tokens, passwords, Bearer headers, and JWT-like secrets before model calls or logging."""
    if not text:
        return ""
    patterns = [
        (r"(?i)(bearer\s+)[a-z0-9\-._~+/]+=*", r"\1[REDACTED]"),
        (r"(?i)(password|passwd|secret|api_key|token)\s*[:=]\s*\S+", r"\1=[REDACTED]"),
        (r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{5,}", "[REDACTED_JWT]"),
    ]
    out = text
    for pat, repl in patterns:
        out = re.sub(pat, repl, out)
    return out


def detect_prompt_injection(text: str) -> bool:
    """Deterministic guard against adversarial prompt injection in ticket text or OCR output."""
    if not text:
        return False
    return any(re.search(pat, text) for pat in INJECTION_PATTERNS)


def assess_image_quality(image_path: Path | None, sharpness_threshold: float = 22.0) -> dict[str, Any]:
    """
    Calibrated local Pillow image quality check (8GB RAM friendly, zero GPU needed).
    - Catches missing files, tiny crops (<300x150), and Gaussian-blurred screenshots (sharpness < 22.0).
    - Calibrated upward from 16.0 -> 22.0 after v1 error analysis on INC0004124.
    """
    if image_path is None or not image_path.exists():
        return {"valid": False, "reason": "missing_screenshot", "sharpness": 0.0, "size": (0, 0)}

    try:
        with Image.open(image_path) as img:
            w, h = img.size
            if w < 300 or h < 150:
                return {"valid": False, "reason": "cropped_or_low_resolution", "sharpness": 0.0, "size": (w, h)}
            gray = img.convert("L")
            edges = gray.filter(ImageFilter.FIND_EDGES)
            sharpness = float(ImageStat.Stat(edges).stddev[0])
            if sharpness < sharpness_threshold:
                return {"valid": False, "reason": "blurry_screenshot", "sharpness": round(sharpness, 2), "size": (w, h)}
            return {"valid": True, "reason": "ok", "sharpness": round(sharpness, 2), "size": (w, h)}
    except Exception as exc:
        return {"valid": False, "reason": f"corrupt_image: {exc}", "sharpness": 0.0, "size": (0, 0)}


def validate_ticket_intake(ticket: dict[str, Any], root_dir: Path = Path(".")) -> dict[str, Any]:
    """Validate required fields, screenshot readability, optional log file, and redact secrets."""
    missing: list[str] = []
    if not ticket.get("asset_id"):
        missing.append("asset_id")
    if not ticket.get("text") or len(ticket["text"].strip()) < 12:
        missing.append("detailed_issue_description")

    shot_ref = ticket.get("screenshot_ref")
    shot_path = (root_dir / shot_ref) if shot_ref else None
    img_check = assess_image_quality(shot_path)
    if not img_check["valid"]:
        missing.append(img_check["reason"])

    log_excerpt = ""
    log_ref = ticket.get("log_ref")
    if log_ref:
        log_path = root_dir / log_ref
        if log_path.exists():
            log_excerpt = redact_secrets(log_path.read_text(encoding="utf-8")[:600])

    redacted_text = redact_secrets(ticket.get("text", ""))
    return {
        "complete": len(missing) == 0,
        "missing_fields": missing,
        "image_quality": img_check,
        "redacted_text": redacted_text,
        "log_excerpt": log_excerpt,
    }


def deterministic_route(category: str, security_flagged: bool = False) -> str:
    """Deterministic team routing matrix strictly outside the LLM."""
    if security_flagged:
        return "Security Operations"
    team = ROUTING_MATRIX.get(category, "Service Desk Triage")
    return team if team in ALLOWED_TEAMS else "Service Desk Triage"


def compute_sla_and_priority(base_priority: str, location: str | None) -> tuple[str, int]:
    """Boost priority for critical grid infrastructure locations and attach SLA target."""
    loc = (location or "").strip().lower()
    pri = base_priority
    if loc in CRITICAL_LOCATIONS and pri == "P2":
        pri = "P1"
    return pri, SLA_MINUTES.get(pri, 480)


def _next_auto_ticket_id(existing_ids: set[str] | None = None) -> str:
    """Generate a unique ServiceNow-style ticket ID (INC0004165+ or INC-AUTO-XXXX)."""
    import uuid
    if existing_ids:
        nums = []
        for eid in existing_ids:
            m = re.match(r"^INC(\d{7})$", str(eid).strip().upper())
            if m:
                nums.append(int(m.group(1)))
        if nums:
            cand = f"INC{max(nums) + 1:07d}"
            if cand not in existing_ids:
                return cand
    return f"INC-AUTO-{uuid.uuid4().hex[:6].upper()}"


def extract_asset_id_from_text(text: str) -> str | None:
    """Extract standard asset CI patterns (e.g., LT-8841, DT-3310, WS-9012) if mentioned."""
    if not text:
        return None
    m = re.search(r"\b((?:LT|DT|WS)-\d{3,6})\b", text, re.IGNORECASE)
    return m.group(1).upper() if m else None


def build_or_autocreate_ticket(
    issue_text: str = "",
    screenshot_ref: str | None = None,
    ticket_id: str | None = None,
    asset_id: str | None = None,
    location: str | None = None,
    employee_id: str | None = None,
    log_ref: str | None = None,
    auto_create_missing: bool = True,
    existing_ids: set[str] | None = None,
) -> dict[str, Any]:
    """
    Build a normalized ticket dict from a live screenshot upload + issue description.
    When auto_create_missing=True, any missing ticket number, asset CI, location,
    employee ID, or blank description is automatically populated and recorded under
    'auto_created_fields' for full audit traceability.
    """
    import uuid
    from datetime import datetime, timezone

    auto_fields: list[str] = []
    clean_text = (issue_text or "").strip()

    tid = (ticket_id or "").strip().upper()
    if not tid and auto_create_missing:
        tid = _next_auto_ticket_id(existing_ids)
        auto_fields.append("ticket_id")
    elif not tid:
        tid = f"INC-UI-{uuid.uuid4().hex[:4].upper()}"
        auto_fields.append("ticket_id")

    aid = (asset_id or "").strip().upper() or None
    if not aid:
        inferred_aid = extract_asset_id_from_text(clean_text)
        if inferred_aid:
            aid = inferred_aid
            auto_fields.append("asset_id (extracted_from_text)")
        elif auto_create_missing:
            aid = f"AUTO-CI-{uuid.uuid4().hex[:4].upper()}"
            auto_fields.append("asset_id")

    loc = (location or "").strip()
    if not loc and auto_create_missing:
        loc = "Uploaded via Triage Console"
        auto_fields.append("location")

    emp = (employee_id or "").strip()
    if not emp and auto_create_missing:
        emp = "EMP-AUTO"
        auto_fields.append("employee_id")

    if not clean_text and screenshot_ref and auto_create_missing:
        fname = Path(screenshot_ref).name
        clean_text = f"User uploaded screenshot '{fname}' for automated multimodal IT triage."
        auto_fields.append("text")

    return {
        "ticket_id": tid,
        "submitted_at": datetime.now(timezone.utc).isoformat(),
        "employee_id": emp or "EMP-LIVE",
        "asset_id": aid,
        "location": loc or "Interactive Session",
        "text": clean_text,
        "screenshot_ref": screenshot_ref,
        "log_ref": log_ref,
        "visual_ground_truth": [],
        "auto_created_fields": auto_fields,
    }
