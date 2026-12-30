# Deployment & Handover Note — RTB Software Consultancy Services — ServiceNow IT Agent

**Author:** Raghava Teja Battina | **Domain 6:** IT / Infrastructure  
**Version:** Final College Submission (65 Tickets, 9 SOPs, 12 Services, 6 Allowlisted Actions)

## 1. Environment & Dependencies
- **Python:** 3.10+ (tested on 3.11)
- **Hardware Profile:** Auto-detected in `src/model_adapter.py`.
  - **8 GB Compact Profile (`<14 GB RAM`):** Quantized `llama3.2:3b` via Ollama, bounded image dimension `1280px`.
  - **16 GB Extended Profile (`>=14 GB RAM`):** `qwen2.5:7b` via Ollama, bounded image dimension `1920px`.
- **Core Packages (`requirements.txt`):** `pillow`, `pydantic`, `jupyter`, `ipywidgets`, `pandas`, `matplotlib` (plus `streamlit` if running `app.py`).
- **Optional Local Enhancers:** `pytesseract` + Tesseract binary, local `ollama` server, or `faiss-cpu`.

## 2. Reproducible Run Instructions
```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run automated control & 65-ticket regression suite (8/8 tests)
python -m tests.test_suite

# 3. Regenerate evaluation report, calibration sweep & dashboard
python -m src.evaluate

# 4. Interactive demos
python -m src.interactive_demo      # CLI with clarification & No-SOP fallback loop
streamlit run app.py                # Web console & live SQLite queue
# Or open RTB_ServiceNow_IT_Agent.ipynb in Jupyter Notebook
```

## 3. Configuration, Access & Secrets Hygiene
- **Default Execution Mode:** `local` across `agent.py`, `model_adapter.py`, `app.py`, `interactive_demo.py`, and the notebook.
- **Cloud API Credentials (Optional, Env-Var-Only):** Do **not** hardcode keys or store them in `.env` commits. Export `GEMINI_API_KEY` or `OPENAI_API_KEY` in the shell only when testing `api` mode.
- **Pre-Call Secret Redaction:** `src/controls.py:redact_secrets()` strips Bearer headers, JWTs, and `password=/token=/secret=` patterns before model calls and audit logging.
- **Sample Data Privacy:** `data/screenshots/inc0004158.png` has visible usernames, hostnames, and IP addresses redacted prior to packaging.

## 4. Architecture Ownership & Key Files
| Component | File(s) | Responsibility |
| :--- | :--- | :--- |
| Intake & Safety Controls | `src/controls.py` | Blur/crop gate (`<22.0`), redaction, prompt-injection regex, SLA boost, deterministic routing |
| Model Adapter | `src/model_adapter.py` | RAM profiling, local/API/offline JSON contract, `generate_llm_fallback_solution()` |
| Bounded Tools & RAG | `src/tools.py` | Pydantic-validated status lookup (12 services), CMDB asset lookup, hybrid BM25+TF-IDF RAG (9 SOPs), simulated executor & verifier |
| Orchestration | `src/agent.py` | Hard risk gates, No-SOP LLM fallback, `resume_with_followup()`, `reply_to_fallback()`, `reopen_closed_case()` |
| Lifecycle & Audit | `src/lifecycle.py` | SQLite DB (`outputs/audit.db`), resume tokens, anonymized burst memory, Markdown brief & CSV exporters |
| Interfaces | `app.py`, `src/interactive_demo.py`, `*.ipynb` | Streamlit console, CLI runner, reproducible Jupyter Notebook |
| Tests & Eval | `tests/test_suite.py`, `src/evaluate.py` | 8 automated tests, baseline/ablation benchmark, threshold sweep & charts |

## 5. Monitoring, Recovery & Rollback
- **Audit Trace:** Every ticket event is persisted in `outputs/audit.db` (`cases`, `audit_events`, `anonymized_memory`). Export anytime via `outputs/servicenow_audit_log.csv` or `outputs/briefs/<ticket>_handoff.md`.
- **Clarification Exhaustion:** Tickets remaining incomplete after 2 clarification rounds escalate cleanly to `Service Desk Triage`.
- **Post-Fix Failure & Rollback:** Failed health probes trigger simulated rollback logging and escalate immediately to the owning assignment group.
- **No-SOP Fallback Escalation:** Any ticket sent through `awaiting_user_confirmation` escalates immediately to a human engineer if the user replies `'still open'`, `'not working'`, `'same error'`, or similar.
- **Incident Storm Guard:** 3+ clustered tickets on the same service trigger P1 escalation even when the mock status DB shows `operational`.

## 6. Readiness Gaps Before a Workplace Pilot
1. **ITSM & IAM Integration:** Replace local JSON/SQLite mocks with authenticated ServiceNow REST APIs and RBAC approval hooks (OAuth2 / service accounts).
2. **Real OCR/VLM Evaluation:** Benchmark Tesseract/EasyOCR and an approved enterprise VLM on 100–200+ anonymized real tickets.
3. **SOP Domain Scoping:** Add metadata filtering (`service_name` -> eligible SOPs) to eliminate cross-domain retrieval noise observed in `INC0004136` and `INC0004158`.
4. **Live Telemetry & Alerting:** Add Prometheus/OpenTelemetry metrics for escalation latency, reopen rate, false-positive prompt-injection rate, and rollback frequency.
5. **Security & Governance Sign-Off:** Complete SecOps review, service-owner sign-off for each allowlisted remediation script, and staged canary rollout with kill-switch.

## API Key Configuration Options (Gemini / OpenAI)
- **Option 1 — Console Entry (Hidden Password Input):** Enter the API key directly in the CLI (`getpass`), Streamlit sidebar (`type="password"`), or Jupyter widget (`widgets.Password`). Keys are kept strictly in session memory and never displayed or saved in project files.
- **Option 2 — Environment Variables:** Export `GEMINI_API_KEY` or `OPENAI_API_KEY` in your shell before launching.
- **Local Mode Compatibility:** Local Ollama and offline fallback modes remain fully supported without any API key.
