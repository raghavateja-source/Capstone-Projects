from __future__ import annotations

import getpass
import os
from pathlib import Path
from src.agent import RTBITAgent
from src.controls import build_or_autocreate_ticket


def run_interactive_ticket() -> None:
    root = Path(".").resolve()

    print("=== RTB Software Consultancy Services — ServiceNow IT Help-Desk Agent (CLI) ===")
    print("[Note] Default mode is 'local' (supports local Ollama or offline fallback).")
    mode = input("Select mode [local / api / auto] (default: local): ").strip().lower() or "local"
    if mode not in {"local", "api", "auto"}:
        mode = "local"

    api_provider = "auto"
    session_api_key: str | None = None
    if mode in {"api", "auto"}:
        api_provider = input("Select API provider [auto / gemini / openai] (default: auto): ").strip().lower() or "auto"
        if api_provider not in {"auto", "gemini", "openai"}:
            api_provider = "auto"

        print("\nAPI Key Configuration:")
        print("  1. Console entry (hidden password input — in-memory only, never displayed or saved)")
        print("  2. Environment variables (GEMINI_API_KEY / OPENAI_API_KEY)")
        key_choice = input("Select option [1 / 2] (default: 2): ").strip() or "2"
        if key_choice == "1":
            entered = getpass.getpass("Enter API key (input hidden): ").strip()
            if entered:
                session_api_key = entered
                print("[Info] Console API key accepted for this session (not displayed or saved to disk).")
            else:
                print("[Info] Blank key entered; checking environment variables or falling back to local mode.")
        if not session_api_key and mode == "api" and not (os.environ.get("GEMINI_API_KEY") or os.environ.get("OPENAI_API_KEY")):
            print("[Info] No API key found in console input or environment variables; safely falling back to local mode.")
            mode = "local"

    agent = RTBITAgent(root_dir=root, mode=mode, api_provider=api_provider, api_key=session_api_key)
    print(f"\n[System] Active backend: {agent.adapter.resolved_mode} | Env: {agent.adapter.capabilities}\n")

    issue_text = input("Describe your IT issue (or leave blank if uploading a screenshot): ").strip()
    screenshot_input = input("Enter screenshot path (e.g., data/screenshots/inc0004092.png, or blank): ").strip() or None
    ticket_id_in = input("Enter Ticket Number (optional — auto-created if blank): ").strip() or None
    asset_id_in = input("Enter Asset ID / CI (optional — auto-created if blank): ").strip() or None
    location_in = input("Enter Location (optional — auto-filled if blank): ").strip() or None

    screenshot_ref = None
    if screenshot_input:
        p = Path(screenshot_input).expanduser()
        screenshot_ref = str(p.relative_to(root)) if p.is_absolute() and root in p.parents else str(p)

    existing_ids = {r["ticket_id"] for r in agent.lifecycle.list_recent_cases(state_filter="ALL", limit=5000)}
    ticket = build_or_autocreate_ticket(
        issue_text=issue_text,
        screenshot_ref=screenshot_ref,
        ticket_id=ticket_id_in,
        asset_id=asset_id_in,
        location=location_in,
        auto_create_missing=True,
        existing_ids=existing_ids,
    )
    if ticket.get("auto_created_fields"):
        print(f"\n[Auto-Create] Populated missing fields: {ticket['auto_created_fields']} -> Ticket {ticket['ticket_id']}, CI {ticket['asset_id']}")

    result = agent.process_ticket(ticket, clarification_round=0, use_vision=True)

    while result["lifecycle_state"] == "awaiting_clarification":
        print("\n[AGENT PAUSED — CLARIFICATION REQUIRED]")
        print(result["response_or_brief"])
        missing = result.get("missing_fields", [])
        followup: dict[str, str] = {}
        if "asset_id" in missing:
            followup["asset_id"] = input("  -> Provide Asset ID: ").strip()
        if "detailed_issue_description" in missing:
            followup["text_addition"] = input("  -> Add more issue details: ").strip()
        if any(m in missing for m in ("missing_screenshot", "blurry_screenshot", "cropped_or_low_resolution")):
            new_shot = input("  -> Provide clear screenshot path (e.g., data/screenshots/inc0004092.png): ").strip()
            if new_shot:
                followup["screenshot_ref"] = new_shot
        result = agent.resume_with_followup(ticket, followup, prev_round=result.get("clarification_round", 1))

    if result["lifecycle_state"] == "awaiting_user_confirmation":
        print("\n[NO MATCHING SOP — LLM FALLBACK SUGGESTION PROVIDED]")
        print(result["response_or_brief"])
        user_reply = input("\nDid this resolve the issue? (type 'resolved' or 'still open'): ").strip()
        result = agent.reply_to_fallback(result, user_reply)

    print("\n================ FINAL RESULT ================")
    print(f"Ticket ID       : {result['ticket_id']}")
    print(f"Auto-Created    : {result.get('auto_created_fields') or 'None'}")
    print(f"Lifecycle State : {result['lifecycle_state'].upper()} | SLA: {result.get('sla_minutes')}m")
    print(f"Category / Pri  : {result.get('category')} ({result.get('priority')})")
    print(f"Owner Team      : {result.get('owner_team')}")
    print(f"Confidence      : {result.get('confidence', 0.0):.2f} | Verified: {result.get('verified')}")
    print(f"Action Executed : {result.get('action_executed', 'None')}")
    print(f"SOP Citations   : {result.get('citations') or 'None'}")
    print(f"Solution / Brief: {result.get('response_or_brief')}")
    print("==============================================")
    if input("\nExport copy-pasteable Markdown handoff brief? [y/N]: ").strip().lower() == "y":
        bpath = agent.lifecycle.export_handoff_brief_md(result)
        print(f"Exported handoff brief to: {bpath}")


if __name__ == "__main__":
    run_interactive_ticket()
