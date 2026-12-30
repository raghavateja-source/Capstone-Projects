---
doc_id: SOP-IAM-02
title: SSO Timeouts, MFA Re-Authentication and Access Requests
owner_team: Identity and Access Management
allowlisted_action: trigger_mfa_reauth
risk_level: low
version: 2.2
---

## Section 1.2: Active SSO Outage Handling
When sso_portal status is outage or degraded, suppress local troubleshooting loops, attach the active incident ID, and escalate to Identity and Access Management.

## Section 3.1: Post-Rotation MFA Re-Prompt (AADSTS50076)
For routine post-password-rotation modern authentication errors (AADSTS50076) when sso_portal is operational, execute the allowlisted low-risk action `trigger_mfa_reauth` to refresh the user session token and verify login health.

## Section 4.0: Privileged Access & Role Changes (Restricted)
Requests for admin privileges, AD group elevation, or production role grants are strictly restricted and must be routed for Identity and Access Management engineer approval (even if an active outage exists).
