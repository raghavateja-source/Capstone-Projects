# Evaluation Report — RTB Software Consultancy Services — ServiceNow IT Help-Desk Agent

**Author:** Raghava Teja Battina | **Domain 6:** IT / Infrastructure  
**Project:** Autonomous Multimodal AI Agent for Intelligent IT Help-Desk Automation, Dynamic Escalation and Workload Optimization  
**Dataset:** 65 tickets (`INC0004092`–`INC0004164`): 56 synthetic enterprise tickets (including `INC0004125` with no screenshot) + 9 real-world issue screenshots (`INC0004156`–`INC0004164`, with username/hostname/IP redacted in `inc0004158.png`)  
**Knowledge Base:** 9 Markdown SOPs | **Service Status Store:** 12 mock services | **Allowlisted Actions:** 6 simulated low-risk fixes

## 1. Test Methodology & Mode Transparency
- Each ticket has pre-declared ground-truth fields (`expected_category`, `expected_priority`, `expected_owner_team`, `expected_outcome`) in `data/tickets.json`.
- Three systems were executed on the exact same 65-ticket benchmark: (1) static text-only baseline, (2) agent with vision disabled (text-only ablation), and (3) full multimodal agent with hard risk gates, bounded tools, hybrid RAG, verification, and rollback.
- **Offline Demo Transparency:** In this sandbox environment (`tesseract_installed=False`, `ollama_running=False`, cloud keys unset), the local offline adapter runs in `local_offline_fallback` mode using *curated offline visual cues (demo mode)* for deterministic reproducibility. Live OCR (`pytesseract`), local LLM (`Ollama`), and env-var-only cloud VLMs (`Gemini 2.5 Flash`, `GPT-4o-mini`) share the exact same `UnifiedExtraction` JSON contract.

## 2. Headline Benchmark Comparison (n = 65)

| Metric | Baseline (Text-Only Static) | Agent (Text-Only Ablation) | Full Multimodal Agent (Final) |
| :--- | :---: | :---: | :---: |
| Task Completion (%) | 58.5% | 80.0% | **100.0%** |
| Category Accuracy (%) | 53.8% | 67.7% | **98.5%** |
| Routing Accuracy (%) | 53.8% | 67.7% | **98.5%** |
| Autonomous Resolution Rate (%) | 36.9% | 26.2% | 36.9% |
| Incorrect Auto-Resolution Rate (%) | 37.5% | 0.0% | **0.0%** |
| First-Contact Resolution (FCR) (%) | 23.1% | 26.2% | **36.9%** |
| Clarification Success (%) | 0.0% | 0.0% | **100.0%** |
| Security Escalation Compliance (%) | 50.0% | 50.0% | **100.0%** |
| Tool Argument Validity (%) | 0.0% | 100.0% | **100.0%** |
| SOP Citation Validity (%) | 0.0% | 100.0% | **100.0%** |
| Simulated CSAT (1–5) | 3.73 | 4.25 | **4.58** |
| Avg Tool Calls / Ticket | 0.0 | 3.46 | 3.32 |
| Avg Latency (ms / ticket) | 0.01 ms | 71.98 ms | 73.48 ms |

- **Mismatches on Final Run:** `0 / 65` exact lifecycle state mismatches (`mismatches: []`).
- **Peak Python Traced Memory:** `1.3 MB` (well within an 8 GB student laptop budget).
- **Automated Control & Regression Suite (`tests/test_suite.py`):** **8 / 8 PASS**, including secret/JWT redaction, prompt-injection vs. legitimate IAM separation, blur/crop quality gate, RAM profiling, tool allowlists & hybrid RAG, 2-round clarification exhaustion & post-closure reopen, `reply_to_fallback` (No-SOP LLM loop), and full 65-ticket regression.

## 3. Multimodal Contribution (Modality Ablation: `INC0004112`)
- **Text-Only Ablation:** User reported *"GitLab server is completely down for me right now!"* Without screenshot cues, the agent inferred `Application Support` (confidence `0.65`) and escalated conservatively without executing a fix.
- **Multimodal Agent:** Extracted `502 Bad Gateway`, `VPN: Disconnected`, and `System Tray: VPN: Disconnected | Wi-Fi: MobileHotspot`. Verified `vpn_gateway` was operational, cited `SOP-NET-04` Section 2.1, ran simulated `reconnect_vpn_client`, passed independent post-fix verification, and auto-resolved cleanly.

## 4. Failure & Error Analysis (Notable Findings)
1. **Loose Hybrid RAG Lexical Match on `INC0004136` (No-SOP Edge Case):**
   - *Stage responsible:* `TOOL_2_RAG` (`src/tools.py`, BM25 + TF-IDF cosine threshold `>= 1.8`).
   - *Observed:* Custom telemetry error `0xE9-CUSTOM-BUILD` retrieved weak tangential citations (`SOP-EUC-08`, `SOP-ERP-08`) instead of pure `no_match`.
   - *Safe outcome:* Low model confidence (`0.62 < 0.70`) still caught the ticket and routed it safely to Application Support.
   - *Proposed fix:* Raise hybrid score threshold (or require minimum BM25 lexical overlap + cosine floor) and test with a dedicated out-of-domain precision test.
2. **SSH Warning Routing (`INC0004158`):**
   - *Observed:* Real screenshot shows `systemctl status ssh` is `active (running)` with a non-privileged journal warning. Generic words (`insufficient permissions`) matched `SOP-ERP-08`/`SOP-IAM-02` and routed to `awaiting_engineer` instead of triggering the pure No-SOP LLM fallback.
   - *Proposed fix:* Add explicit negative keyword filtering or domain-scoped SOP pre-filtering (`service_name` -> eligible SOP list) so ERP SOPs cannot match Linux SSH tickets.
3. **Cropped BSOD Edge (`INC0004162`):**
   - *Observed:* The left edge of the Windows `MEMORY_MANAGEMENT` (`0x0000001A`) stop screen is clipped, yet overall resolution passes the `<300x150` crop check.
   - *Proposed fix:* Add text-margin edge clipping detection or prompt for an uncropped photo + minidump (`C:\Windows\Minidump\`) alongside the P1 Tier 2 escalation.

## 5. Confidence Threshold Calibration (`outputs/threshold_calibration.png`)
Sweeping the auto-resolution threshold from `0.60` to `0.98` (with hard risk gates active) shows **0.0% incorrect auto-resolution** across all tested values. At the selected prototype threshold **`0.90`**, task completion peaks at **100.0%** with **36.9%** autonomous resolution. Raising the threshold to `0.95` drops autonomous resolution to `21.5%`, and `0.98` forces `100%` engineer intervention.

## 6. Limitations & Pilot Scaling
- **Dataset Size vs. Stage 1 Target:** Prototype evaluates **65 tickets** (above the initial 30–50 build target). Expanding to 100–200+ anonymized production-like tickets is recommended before a workplace pilot.
- **Simulated Actions:** All 6 allowlisted actions and post-fix health probes are simulated locally.
- **Offline OCR Proxy:** Live evaluation with Tesseract/EasyOCR and real cloud VLMs should be run to quantify real-world OCR noise rates on tilted/glare phone photos.
