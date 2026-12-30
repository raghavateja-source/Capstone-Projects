---
doc_id: SOP-ERP-08
title: SAP Authorization, ABAP Dumps and Enterprise SaaS MFA
owner_team: ERP / SAP Support
allowlisted_action: none
risk_level: high
version: 1.0
---

## Section 1.0: SAP SU53 Authorization Failure (S_RFC / RFCPING)
When a screenshot shows "No authorization in user master record" with `S_RFC` or `RFCPING`:
1. Do not auto-grant roles or permissions.
2. Extract User ID, Object (`S_RFC`), Activity, and RFC name, then escalate to ERP / SAP Support / IAM Security.

## Section 2.0: SAP ST22 ABAP Runtime Error (OBJECTS_OBJREF_NOT_ASSIGNED)
When a screenshot shows an ABAP Runtime Error / Short Dump (`OBJECTS_OBJREF_NOT_ASSIGNED`, `CX_SY_REF_IS_INITIAL`):
1. Escalate immediately to ERP / SAP Support (P1) with the program name, component, and dump timestamp.

## Section 3.0: Salesforce Insufficient Privileges / MFA Setup
If the error states an authenticator app must be connected before accessing the page, guide the user to log out, log back in, and connect their authenticator app. Escalate to IAM if the issue persists.
