# Stage 2 Hardening & Final Submission Changelog

## RTB Software Consultancy Services / ServiceNow ITSM Alignment
- Standardized all branding, ticket IDs (`INC0004092`–`INC0004164`), docs, and diagrams to **RTB Software Consultancy Services / ServiceNow**.
- Expanded dataset from 56 to **65 tickets** by integrating 9 real-world issue screenshots (`INC0004156`–`INC0004164`).
- Added 2 new SOPs (`SOP-ERP-08`, `SOP-EUC-08`), 3 services (`salesforce_crm`, `sap_erp`, `linux_ssh_server`), team `ERP / SAP Support`, and allowlisted action `update_managed_browser`.
- Implemented **No-SOP LLM Fallback** with `"awaiting_user_confirmation"` state and `reply_to_fallback()` escalation.
- Redacted visible username, hostname, and IP addresses inside `data/screenshots/inc0004158.png`.
- Aligned `local` mode as the default across `agent.py`, `model_adapter.py`, `app.py`, `interactive_demo.py`, and the notebook; enforced env-var-only API credentials.
- Updated `tests/test_suite.py` to 8 automated tests including full 65-ticket regression and `reply_to_fallback`.
- Explicitly labeled offline fallback mode as *curated offline visual cues (demo mode)* for evaluator transparency.
- Added standalone college submission documents in both `.md` and `.pdf` formats under `docs/`.

## Safety Boundary
All remediation actions and post-fix health checks are simulated against synthetic/local data. Zero production infrastructure is contacted or modified.
