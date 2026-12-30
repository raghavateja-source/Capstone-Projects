---
doc_id: SOP-NET-04
title: VPN Drops and Internal Application 502 Triage
owner_team: Network Operations
allowlisted_action: reconnect_vpn_client
risk_level: low
version: 1.5
---

## Section 2.1: Disconnected VPN Before Internal Gateway Errors
When a remote employee reports 502 Bad Gateway or unreachable internal web apps (such as gitlab.internal.rtbconsultancy.io) and visual/log evidence shows the VPN client is Disconnected:
1. Verify vpn_gateway operational status and recent asset history before escalating the target internal application.
2. If vpn_gateway is operational and no emerging incident storm is detected, run the allowlisted low-risk action `reconnect_vpn_client` and perform independent post-fix health verification.
3. Never modify firewall rules, routing tables, or production gateway certificates autonomously.

## Section 2.4: Escalation Criteria
Escalate immediately to Network Operations if vpn_gateway is degraded/outage, if an emerging incident storm (3+ tickets on the same service) is detected, if the same asset had 3+ repeated VPN failures in 7 days, or if post-fix verification fails after bounded retry.
