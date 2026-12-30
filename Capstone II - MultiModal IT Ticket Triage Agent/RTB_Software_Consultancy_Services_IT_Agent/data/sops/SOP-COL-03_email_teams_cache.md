---
doc_id: SOP-COL-03
title: Collaboration Client Cache and Sync Errors
owner_team: Messaging and Collaboration
allowlisted_action: clear_app_cache
risk_level: low
version: 1.2
---

## Section 1.1: Teams / Outlook Local Cache Corruption (ERR_CACHE_CORRUPT / 0x8004010F)
If exchange_online or teams_collab is operational and the screenshot shows local profile/cache errors (ERR_CACHE_CORRUPT, 0x8004010F, white screen freeze):
1. Execute the allowlisted low-risk action `clear_app_cache` with pre-check snapshot.
2. Run independent post-fix verification to confirm client sync recovery before closing.
