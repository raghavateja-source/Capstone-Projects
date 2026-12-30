---
doc_id: SOP-EUC-08
title: Windows BSOD Crashes, Blocked Admin Tools and Unsupported Browsers
owner_team: End-User Computing
allowlisted_action: update_managed_browser
risk_level: low
version: 1.0
---

## Section 1.0: Critical Windows Stop Errors (BSOD)
For `CRITICAL_PROCESS_DIED`, `IRQL_GT_ZERO_AT_SYSTEM_SERVICE` (`0x0000004A`), or `MEMORY_MANAGEMENT` (`0x0000001A`):
1. Escalate immediately to Tier 2 End-User Computing (P1).
2. Request minidump files (`C:\Windows\Minidump\`) and an uncropped screenshot if any edge of the stop code is cut off.

## Section 2.0: Blocked Administrative Tool (mmc.exe / compmgmt.msc)
When Windows reports "This app has been blocked for your protection" on `mmc.exe`:
1. Never advise bypassing Group Policy or AppLocker.
2. Escalate to End-User Computing / SecOps for temporary elevation review.

## Section 3.0: Unsupported Browser Warning
When a portal reports "This browser is too old" (Chrome v120+, Firefox v121+, Safari v17+):
1. Run the low-risk allowlisted action `update_managed_browser` or guide the user to update via Software Center.
