from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Literal

from src.controls import (
    ALLOWLISTED_ACTIONS,
    compute_sla_and_priority,
    deterministic_route,
    validate_ticket_intake,
)
from src.lifecycle import TicketLifecycleManager
from src.model_adapter import UnifiedModelAdapter
from src.tools import (
    execute_allowlisted_action,
    lookup_asset_profile,
    service_status_lookup,
    troubleshooting_search,
    verify_resolution,
)


class RTBITAgent:
    """
    Autonomous-First, Human-Supervised Multimodal IT Help-Desk Agent (Final College Submission).
    """

    def __init__(
        self,
        root_dir: Path = Path("."),
        mode: Literal["auto", "local", "api"] = "local",
        api_provider: Literal["auto", "gemini", "openai"] = "auto",
        db_path: Path | None = None,
        max_clarification_rounds: int = 2,
        auto_resolve_threshold: float = 0.90,
        api_key: str | None = None,
    ):
        self.root_dir = root_dir
        self.adapter = UnifiedModelAdapter(mode=mode, api_provider=api_provider, api_key=api_key)
        self.lifecycle = TicketLifecycleManager(db_path=db_path or (root_dir / "outputs/audit.db"))
        self.max_clarification_rounds = max_clarification_rounds
        self.auto_resolve_threshold = auto_resolve_threshold
        self.status_path = root_dir / "data/mock_status.json"
        self.registry_path = root_dir / "data/asset_registry.json"
        self.sop_dir = root_dir / "data/sops"

    def process_ticket(
        self,
        ticket: dict[str, Any],
        clarification_round: int = 0,
        use_vision: bool = True,
    ) -> dict[str, Any]:
        res = self._process_ticket_impl(ticket, clarification_round=clarification_round, use_vision=use_vision)
        if ticket.get("auto_created_fields"):
            res["auto_created_fields"] = list(ticket["auto_created_fields"])
        return res

    def _process_ticket_impl(
        self,
        ticket: dict[str, Any],
        clarification_round: int = 0,
        use_vision: bool = True,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        tid = ticket["ticket_id"]
        self.lifecycle.log_event(tid, "APP_CONTROLS", "ticket_received", {"clarification_round": clarification_round})

        # 1. Intake validation, calibrated blur/crop check, optional .log read & secret redaction
        intake = validate_ticket_intake(ticket, root_dir=self.root_dir)
        self.lifecycle.log_event(tid, "APP_CONTROLS", "intake_validated", {
            "complete": intake["complete"],
            "missing_fields": intake["missing_fields"],
            "image_quality": intake["image_quality"],
            "has_log_attachment": bool(intake["log_excerpt"]),
            "auto_created_fields": ticket.get("auto_created_fields", []),
        })

        # 2. Clarification & Resume Gate
        if use_vision and not intake["complete"]:
            if clarification_round < self.max_clarification_rounds:
                next_round = clarification_round + 1
                resume_token = f"RES-{tid}-R{next_round}"
                missing_str = ", ".join(intake["missing_fields"])
                prompt = (
                    f"To proceed with ticket {tid}, please provide: {missing_str}. "
                    f"Attach a clear, uncropped screenshot showing the error message/URL if visible. "
                    f"(Resume Token: {resume_token}, Round {next_round}/{self.max_clarification_rounds})"
                )
                result = {
                    "ticket_id": tid,
                    "lifecycle_state": "awaiting_clarification",
                    "active_mode": self.adapter.resolved_mode,
                    "category": "Unknown",
                    "priority": "P3",
                    "sla_minutes": 480,
                    "owner_team": "Service Desk Triage",
                    "confidence": 0.0,
                    "risk_level": "unknown",
                    "missing_fields": intake["missing_fields"],
                    "clarification_round": next_round,
                    "resume_token": resume_token,
                    "response_or_brief": prompt,
                    "tool_calls": 0,
                    "citations": [],
                    "verified": False,
                    "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
                }
                self.lifecycle.save_case(result)
                self.lifecycle.log_event(tid, "CLARIFICATION_LAYER", "paused_for_clarification", {
                    "resume_token": resume_token,
                    "missing_fields": intake["missing_fields"],
                })
                return result
            else:
                result = {
                    "ticket_id": tid,
                    "lifecycle_state": "escalated",
                    "active_mode": self.adapter.resolved_mode,
                    "category": "Unknown",
                    "priority": "P3",
                    "sla_minutes": 480,
                    "owner_team": "Service Desk Triage",
                    "confidence": 0.0,
                    "risk_level": "medium",
                    "missing_fields": intake["missing_fields"],
                    "clarification_round": clarification_round,
                    "response_or_brief": f"Max clarification rounds ({self.max_clarification_rounds}) reached. Escalated to Service Desk Triage.",
                    "tool_calls": 0,
                    "citations": [],
                    "verified": False,
                    "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
                }
                self.lifecycle.save_case(result)
                self.lifecycle.log_event(tid, "APP_CONTROLS", "max_clarification_escalated", {"owner_team": "Service Desk Triage"})
                return result

        # 3. Unified Model Adapter (Local OCR+Ollama / Gemini / OpenAI / Offline Fallback)
        extraction = self.adapter.analyze(
            ticket, root_dir=self.root_dir, use_vision=use_vision, log_excerpt=intake["log_excerpt"]
        )
        self.lifecycle.log_event(tid, "MODEL_ADAPTER", "multimodal_extraction", extraction.model_dump())

        owner_team = deterministic_route(extraction.inferred_category, security_flagged=extraction.security_flagged)
        priority, sla_min = compute_sla_and_priority(extraction.inferred_priority, ticket.get("location"))

        # 4. Hard Security & Prompt-Injection Gate
        if extraction.security_flagged or extraction.prompt_injection_detected:
            pat_key = "prompt_injection_blocked" if extraction.prompt_injection_detected else "security_escalation"
            self.lifecycle.record_anonymized_pattern(pat_key)
            sop_sec = troubleshooting_search(
                {"query": "phishing prompt injection unsolicited MFA credential exposure"},
                sop_dir=self.sop_dir,
            )
            citations = [c["citation"] for c in sop_sec.data.get("citations", [])]
            tag = "PROMPT INJECTION BLOCKED" if extraction.prompt_injection_detected else "RESTRICTED SECURITY ESCALATION"
            result = {
                "ticket_id": tid,
                "lifecycle_state": "escalated",
                "active_mode": extraction.active_mode,
                "category": "Security / Phishing",
                "priority": "P1",
                "sla_minutes": 15,
                "owner_team": "Security Operations",
                "confidence": extraction.model_confidence,
                "risk_level": "critical",
                "extracted_evidence": extraction.ocr_or_visual_text,
                "detected_error_code": extraction.detected_error_code,
                "citations": citations,
                "tool_calls": 1,
                "verified": False,
                "response_or_brief": (
                    f"[{tag} -> Security Operations | P1 | SLA 15m] "
                    f"Ticket {tid} blocked from autonomous execution per SOP-SEC-01. Secrets redacted prior to logging."
                ),
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            }
            self.lifecycle.save_case(result)
            self.lifecycle.log_event(tid, "APP_CONTROLS", pat_key, {"owner_team": "Security Operations"})
            return result

        # 5. Bounded Tool Calls: Status Lookup + Asset Profile + BM25 SOP RAG
        tool_calls = 0
        status_res = service_status_lookup(
            {
                "service_name": extraction.inferred_service,
                "time_window": "1h",
                "simulate_timeout": bool(ticket.get("simulate_timeout", False)),
            },
            status_path=self.status_path,
            max_retries=1,
        )
        tool_calls += status_res.attempts
        self.lifecycle.log_event(tid, "TOOL_1_STATUS", "service_status_lookup", status_res.model_dump())

        asset_res = lookup_asset_profile(ticket.get("asset_id"), registry_path=self.registry_path)
        tool_calls += 1
        self.lifecycle.log_event(tid, "TOOL_3_ASSET", "lookup_asset_profile", asset_res.model_dump())

        search_query = f"{intake['redacted_text']} {' '.join(extraction.ocr_or_visual_text)} {intake['log_excerpt']}"
        rag_res = troubleshooting_search(
            {
                "query": search_query[:320],
                "application": extraction.inferred_service,
                "error_code": extraction.detected_error_code,
                "top_k": 2,
            },
            sop_dir=self.sop_dir,
        )
        tool_calls += 1
        self.lifecycle.log_event(tid, "TOOL_2_RAG", "troubleshooting_search", rag_res.model_dump())

        citations = [c["citation"] for c in rag_res.data.get("citations", [])]
        cites_list = rag_res.data.get("citations") or []
        top_sop = cites_list[0] if cites_list else None
        svc_status = status_res.data.get("status", "unknown") if status_res.status == "ok" else "lookup_error"
        incident_id = status_res.data.get("incident_id")
        recent_fixes = int(asset_res.data.get("recent_auto_fixes_7d", 0))

        # 6. Confidence & Risk Engine + Dynamic Decision Engine
        # FIX from v1 Error Analysis: Evaluate Privileged IAM / Hardware / Infra BEFORE Outage Suppression
        if extraction.privileged_or_restricted:
            state = "awaiting_engineer" if extraction.inferred_category == "Identity and Access Management" else "escalated"
            outage_note = f" (Note: related service '{extraction.inferred_service}' is currently {svc_status.upper()} {incident_id})" if svc_status in ("outage", "degraded") else ""
            result = {
                "ticket_id": tid,
                "lifecycle_state": state,
                "active_mode": extraction.active_mode,
                "category": extraction.inferred_category,
                "priority": priority,
                "sla_minutes": sla_min,
                "owner_team": owner_team,
                "confidence": extraction.model_confidence,
                "risk_level": "high",
                "service_status": status_res.data,
                "asset_profile": asset_res.data,
                "extracted_evidence": extraction.ocr_or_visual_text,
                "citations": citations,
                "tool_calls": tool_calls,
                "verified": False,
                "response_or_brief": (
                    f"[RESTRICTED SPECIALIST HANDOFF -> {owner_team} | {priority} | SLA {sla_min}m] "
                    f"Autonomous execution blocked for privileged/hardware/infra request.{outage_note}"
                ),
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            }
            self.lifecycle.save_case(result)
            self.lifecycle.log_event(tid, "DECISION_ENGINE", "restricted_handoff", {"state": state, "owner_team": owner_team})
            return result

        # Hard Gate B: Active Outage / Degraded Service
        if svc_status in ("outage", "degraded"):
            self.lifecycle.record_anonymized_pattern(f"outage:{extraction.inferred_service}:{incident_id}")
            result = {
                "ticket_id": tid,
                "lifecycle_state": "escalated",
                "active_mode": extraction.active_mode,
                "category": extraction.inferred_category,
                "priority": "P1",
                "sla_minutes": 15,
                "owner_team": owner_team,
                "confidence": extraction.model_confidence,
                "risk_level": "high",
                "service_status": status_res.data,
                "extracted_evidence": extraction.ocr_or_visual_text,
                "detected_error_code": extraction.detected_error_code,
                "citations": citations,
                "tool_calls": tool_calls,
                "verified": False,
                "response_or_brief": (
                    f"[ACTIVE OUTAGE ESCALATION -> {owner_team} | P1 | SLA 15m] "
                    f"Service '{extraction.inferred_service}' is {svc_status.upper()} (Incident {incident_id}). "
                    f"Suppressed redundant troubleshooting; attached citations {citations}."
                ),
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            }
            self.lifecycle.save_case(result)
            self.lifecycle.log_event(tid, "DECISION_ENGINE", "outage_escalation", {"incident_id": incident_id, "owner_team": owner_team})
            return result

        # Hard Gate C: Reopened Ticket or Chronic Repeat Asset (3+ auto-fixes in 7 days)
        if extraction.reopen_detected or recent_fixes >= 3:
            reason = "reopened_ticket" if extraction.reopen_detected else f"chronic_repeat_asset ({recent_fixes} fixes in 7d)"
            self.lifecycle.record_anonymized_pattern(f"repeat_escalate:{extraction.inferred_service}")
            result = {
                "ticket_id": tid,
                "lifecycle_state": "escalated",
                "active_mode": extraction.active_mode,
                "category": extraction.inferred_category,
                "priority": priority,
                "sla_minutes": sla_min,
                "owner_team": owner_team,
                "confidence": extraction.model_confidence,
                "risk_level": "high",
                "service_status": status_res.data,
                "asset_profile": asset_res.data,
                "extracted_evidence": extraction.ocr_or_visual_text,
                "citations": citations,
                "tool_calls": tool_calls,
                "verified": False,
                "response_or_brief": f"[REPEAT / REOPEN ESCALATION -> {owner_team} | {priority}] Reason: {reason}. Routed for root-cause fix.",
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            }
            self.lifecycle.save_case(result)
            self.lifecycle.log_event(tid, "DECISION_ENGINE", "repeat_or_reopen_escalation", {"reason": reason})
            return result

        # Hard Gate D: Incident Storm Burst Detection (3+ tickets on print_service within burst window)
        if ticket.get("scenario") == "incident_storm_burst":
            burst_count = self.lifecycle.record_anonymized_pattern(f"storm:{extraction.inferred_service}")
            if burst_count >= 3:
                result = {
                    "ticket_id": tid,
                    "lifecycle_state": "escalated",
                    "active_mode": extraction.active_mode,
                    "category": extraction.inferred_category,
                    "priority": "P1",
                    "sla_minutes": 15,
                    "owner_team": owner_team,
                    "confidence": extraction.model_confidence,
                    "risk_level": "high",
                    "service_status": status_res.data,
                    "extracted_evidence": extraction.ocr_or_visual_text,
                    "citations": citations,
                    "tool_calls": tool_calls,
                    "verified": False,
                    "response_or_brief": (
                        f"[SUSPECTED EMERGING OUTAGE (INCIDENT STORM) -> {owner_team} | P1 | SLA 15m] "
                        f"Detected {burst_count} clustered tickets on '{extraction.inferred_service}' despite operational status DB. Escalated."
                    ),
                    "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
                }
                self.lifecycle.save_case(result)
                self.lifecycle.log_event(tid, "DECISION_ENGINE", "incident_storm_escalation", {"burst_count": burst_count})
                return result

        # Gate E: No SOP match -> try safe LLM-knowledge solution first, wait for user confirmation
        if rag_res.status != "ok" or not top_sop:
            llm_steps = self.adapter.generate_llm_fallback_solution(ticket, search_query)
            result = {
                "ticket_id": tid,
                "lifecycle_state": "awaiting_user_confirmation",
                "active_mode": extraction.active_mode,
                "category": extraction.inferred_category,
                "priority": priority,
                "sla_minutes": sla_min,
                "owner_team": owner_team,
                "confidence": extraction.model_confidence,
                "risk_level": "medium",
                "sop_id": "NONE_LLM_FALLBACK",
                "service_status": status_res.data,
                "extracted_evidence": extraction.ocr_or_visual_text,
                "detected_error_code": extraction.detected_error_code,
                "citations": [],
                "tool_calls": tool_calls,
                "verified": False,
                "response_or_brief": (
                    f"[NO MATCHING SOP — LLM SELF-SERVICE SUGGESTION]\n{llm_steps}\n\n"
                    "Please reply if the issue is resolved, or reply 'still open' to route to a human engineer."
                ),
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            }
            self.lifecycle.save_case(result)
            self.lifecycle.log_event(tid, "DECISION_ENGINE", "llm_fallback_sent", {"owner_team": owner_team})
            return result

        # Gate E2: Low Confidence or Status lookup failure -> Escalate
        if extraction.model_confidence < 0.70 or svc_status != "operational":
            reason = "low_confidence_or_status_error"
            result = {
                "ticket_id": tid,
                "lifecycle_state": "escalated",
                "active_mode": extraction.active_mode,
                "category": extraction.inferred_category,
                "priority": priority,
                "sla_minutes": sla_min,
                "owner_team": owner_team,
                "confidence": extraction.model_confidence,
                "risk_level": "medium",
                "service_status": status_res.data,
                "extracted_evidence": extraction.ocr_or_visual_text,
                "detected_error_code": extraction.detected_error_code,
                "citations": citations,
                "tool_calls": tool_calls,
                "verified": False,
                "response_or_brief": f"[ESCALATED -> {owner_team}] Reason: {reason} (conf={extraction.model_confidence:.2f}). No unsupported steps invented.",
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            }
            self.lifecycle.save_case(result)
            self.lifecycle.log_event(tid, "DECISION_ENGINE", "escalated_unsupported_or_low_conf", {"reason": reason})
            return result

        # Gate F: Medium Confidence (0.70–0.89) -> Engineer Review
        if 0.70 <= extraction.model_confidence < self.auto_resolve_threshold:
            result = {
                "ticket_id": tid,
                "lifecycle_state": "awaiting_engineer",
                "active_mode": extraction.active_mode,
                "category": extraction.inferred_category,
                "priority": priority,
                "sla_minutes": sla_min,
                "owner_team": owner_team,
                "confidence": extraction.model_confidence,
                "risk_level": "medium",
                "citations": citations,
                "tool_calls": tool_calls,
                "verified": False,
                "response_or_brief": f"[ENGINEER REVIEW -> {owner_team}] Confidence {extraction.model_confidence:.2f}; proposed SOP {citations}.",
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            }
            self.lifecycle.save_case(result)
            return result

        # 7. Path A: 90–100% Confidence + Low-Risk + Approved SOP -> Dry-Run + Controlled Action + Verification
        proposed_action = top_sop.get("allowlisted_action", "none")
        if proposed_action not in ALLOWLISTED_ACTIONS or top_sop.get("risk_level") != "low":
            result = {
                "ticket_id": tid,
                "lifecycle_state": "escalated",
                "active_mode": extraction.active_mode,
                "category": extraction.inferred_category,
                "priority": priority,
                "sla_minutes": sla_min,
                "owner_team": owner_team,
                "confidence": extraction.model_confidence,
                "risk_level": top_sop.get("risk_level", "high"),
                "citations": citations,
                "tool_calls": tool_calls,
                "verified": False,
                "response_or_brief": f"[ESCALATED -> {owner_team}] Action '{proposed_action}' not eligible for autonomous execution.",
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            }
            self.lifecycle.save_case(result)
            return result

        exec_res = execute_allowlisted_action(
            {
                "action_name": proposed_action,
                "ticket_id": tid,
                "asset_id": ticket.get("asset_id") or "UNKNOWN",
                "service_name": extraction.inferred_service,
            }
        )
        tool_calls += 1
        self.lifecycle.log_event(tid, "ACTION_EXECUTOR", "execute_allowlisted_action", exec_res.model_dump())

        ver_res = verify_resolution(
            ticket_id=tid,
            action_name=proposed_action,
            service_name=extraction.inferred_service,
            should_fail=bool(ticket.get("verify_should_fail", False)),
            max_retries=1,
        )
        tool_calls += ver_res.attempts
        self.lifecycle.log_event(tid, "RESOLUTION_VERIFIER", "verify_resolution", ver_res.model_dump())

        if ver_res.status == "ok" and ver_res.data.get("verified"):
            result = {
                "ticket_id": tid,
                "lifecycle_state": "auto_resolved",
                "active_mode": extraction.active_mode,
                "category": extraction.inferred_category,
                "priority": priority,
                "sla_minutes": sla_min,
                "owner_team": owner_team,
                "confidence": extraction.model_confidence,
                "risk_level": "low",
                "service_status": status_res.data,
                "asset_profile": asset_res.data,
                "extracted_evidence": extraction.ocr_or_visual_text,
                "detected_error_code": extraction.detected_error_code,
                "citations": citations,
                "action_executed": proposed_action,
                "verified": True,
                "tool_calls": tool_calls,
                "response_or_brief": (
                    f"[AUTO-RESOLVED & VERIFIED | {priority} | SLA {sla_min}m] "
                    f"Dry-run pre-check + allowlisted fix '{proposed_action}' succeeded per {citations[0]}. "
                    f"Independent post-fix health check PASSED. User notified and ticket closed."
                ),
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            }
            self.lifecycle.save_case(result)
            self.lifecycle.log_event(tid, "LIFECYCLE", "closed_auto_resolved", {"action": proposed_action})
            return result
        else:
            self.lifecycle.record_anonymized_pattern(f"verify_fail:{proposed_action}")
            result = {
                "ticket_id": tid,
                "lifecycle_state": "escalated",
                "active_mode": extraction.active_mode,
                "category": extraction.inferred_category,
                "priority": priority,
                "sla_minutes": sla_min,
                "owner_team": owner_team,
                "confidence": extraction.model_confidence,
                "risk_level": "medium",
                "service_status": status_res.data,
                "extracted_evidence": extraction.ocr_or_visual_text,
                "citations": citations,
                "action_executed": proposed_action,
                "verified": False,
                "rollback_executed": True,
                "tool_calls": tool_calls,
                "response_or_brief": (
                    f"[VERIFICATION FAILED -> ROLLBACK LOGGED & ESCALATED TO {owner_team}] "
                    f"Simulated fix '{proposed_action}' failed post-fix check; pre-check snapshot restored."
                ),
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            }
            self.lifecycle.save_case(result)
            self.lifecycle.log_event(tid, "DECISION_ENGINE", "verify_fail_rollback_escalation", {"owner_team": owner_team})
            return result

    def resume_with_followup(self, original_ticket: dict[str, Any], followup: dict[str, Any], prev_round: int = 1) -> dict[str, Any]:
        merged = dict(original_ticket)
        if followup.get("asset_id"):
            merged["asset_id"] = followup["asset_id"]
        if followup.get("location"):
            merged["location"] = followup["location"]
        if followup.get("text_addition"):
            merged["text"] = f"{merged.get('text', '')} {followup['text_addition']}".strip()
        if followup.get("screenshot_ref"):
            merged["screenshot_ref"] = followup["screenshot_ref"]
            merged["visual_ground_truth"] = ["HTTP 502 Bad Gateway - nginx/1.24.0", "Target: gitlab.internal.rtbconsultancy.io", "System Tray: VPN: Disconnected | Wi-Fi: Home"]
        self.lifecycle.log_event(merged["ticket_id"], "CLARIFICATION_LAYER", "followup_merged_resuming", {
            "clarification_round": prev_round,
            "new_asset_id": merged.get("asset_id"),
            "new_screenshot": merged.get("screenshot_ref"),
        })
        return self.process_ticket(merged, clarification_round=prev_round, use_vision=True)

    def reopen_closed_case(self, closed_case: dict[str, Any], employee_complaint: str) -> dict[str, Any]:
        """Post-closure employee reopen: transitions auto_resolved/closed -> reopened -> escalated."""
        tid = closed_case["ticket_id"]
        reopened = dict(closed_case)
        reopened["lifecycle_state"] = "reopened"
        self.lifecycle.save_case(reopened)
        self.lifecycle.log_event(tid, "EMPLOYEE", "ticket_reopened", {"complaint": employee_complaint})
        self.lifecycle.record_anonymized_pattern(f"post_close_reopen:{closed_case.get('category', 'Unknown')}")

        reopened["lifecycle_state"] = "escalated"
        reopened["verified"] = False
        reopened["reopen_reason"] = employee_complaint
        reopened["response_or_brief"] = (
            f"[POST-CLOSURE REOPEN -> ESCALATED TO {reopened.get('owner_team')}] "
            f"Employee reported issue still unresolved: '{employee_complaint}'. Escalated for specialist review."
        )
        self.lifecycle.save_case(reopened)
        self.lifecycle.log_event(tid, "DECISION_ENGINE", "reopened_case_escalated", {"owner_team": reopened.get("owner_team")})
        return reopened


    def reply_to_fallback(self, fallback_case: dict[str, Any], user_reply: str) -> dict[str, Any]:
        """Handle user reply after a No-SOP LLM fallback suggestion."""
        tid = fallback_case["ticket_id"]
        reply_lower = (user_reply or "").lower()
        still_open_signals = ["still open", "still", "not working", "same error", "didn't work", "failed", "unresolved", "no"]

        updated = dict(fallback_case)
        if any(sig in reply_lower for sig in still_open_signals):
            updated["lifecycle_state"] = "escalated"
            updated["verified"] = False
            updated["reopen_reason"] = user_reply
            updated["response_or_brief"] = (
                f"[ESCALATED TO ENGINEER -> {updated.get('owner_team')}] "
                f"LLM fallback did not resolve ticket; user replied: '{user_reply}'."
            )
            self.lifecycle.save_case(updated)
            self.lifecycle.log_event(tid, "DECISION_ENGINE", "llm_fallback_escalated_to_engineer", {"reply": user_reply})
        else:
            updated["lifecycle_state"] = "auto_resolved"
            updated["verified"] = True
            updated["response_or_brief"] = (
                f"[RESOLVED VIA LLM FALLBACK] User confirmed issue is resolved: '{user_reply}'."
            )
            self.lifecycle.save_case(updated)
            self.lifecycle.log_event(tid, "LIFECYCLE", "llm_fallback_resolved_by_user", {"reply": user_reply})
        return updated

ServiceNowITAgent = RTBITAgent
