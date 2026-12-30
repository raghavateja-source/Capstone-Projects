---
doc_id: SOP-EUC-05
title: Local Print Spooler and Endpoint Hardware Triage
owner_team: End-User Computing
allowlisted_action: restart_user_service
risk_level: low
version: 1.1
---

## Section 2.0: Stuck Print Queue (ERROR_SPOOLER_STUCK / 0x00000709)
If print_service is operational and the employee reports stuck print jobs with ERROR_SPOOLER_STUCK, run the allowlisted low-risk user-level action `restart_user_service` and verify queue health.

## Section 3.2: Physical Hardware Faults (Restricted)
Cracked displays, swollen batteries, thermal shutdowns, or docking station hardware failures require physical intervention and must be routed to End-User Computing without automated fixes.
