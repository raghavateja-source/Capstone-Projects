# RTB Software Consultancy Services — Autonomous Multimodal ServiceNow IT Help-Desk Agent

**Student:** Raghava Teja Battina | **Domain 6:** IT / Infrastructure  
**Title:** Autonomous Multimodal AI Agent for Intelligent IT Help-Desk Automation, Dynamic Escalation and Workload Optimization

## 1. Quick Start (Local-Default, 8GB/16GB Adaptive, Zero Paid APIs Required)
```bash
pip install -r requirements.txt
python -m tests.test_suite          # Run all 8 control & 65-ticket regression tests
python -m src.evaluate              # Regenerate benchmark report, calibration sweep & dashboard
python -m src.interactive_demo      # Interactive CLI demo
streamlit run app.py                # Streamlit triage console & live SQLite queue
```
Or open `RTB_ServiceNow_IT_Agent.ipynb` in Jupyter Notebook (Antigravity).

> **Cloud API Mode (Optional, Env-Var-Only):** Export `GEMINI_API_KEY` or `OPENAI_API_KEY` in your shell before selecting `api` mode.  
> **Offline Demo Transparency:** When Tesseract OCR, Ollama, and cloud API keys are absent, the local offline adapter uses *curated offline visual cues (demo mode)* for deterministic reproducibility.

## 2. Architecture & Dataset Summary
- **65 Multimodal Tickets & 64 Screenshots (`data/tickets.json`, `data/screenshots/`):** 56 synthetic Windows/enterprise tickets (`INC0004092`–`INC0004155`, with `INC0004125` intentionally missing a screenshot) plus 9 real-world issue screenshots (`INC0004156`–`INC0004164`: Salesforce MFA, blocked `mmc.exe`, redacted SSH status, SAP `SU53`/`ST22`, three Windows BSODs, and unsupported browser).
- **9 Markdown SOPs (`data/sops/`):** Security/Phishing (`SOP-SEC-01`), IAM/SSO (`SOP-IAM-02`), Email/Teams (`SOP-COL-03`), VPN/Internal Apps (`SOP-NET-04`), Print/Endpoint (`SOP-EUC-05`), Cloud/Infra (`SOP-INF-06`), Data/Backup (`SOP-BKP-07`), SAP & Enterprise Apps (`SOP-ERP-08`), and Windows BSOD/Policy Blocks (`SOP-EUC-08`).
- **12 Mock Services & 6 Allowlisted Low-Risk Actions:** Validated strictly via Pydantic schemas outside the LLM.
- **No-SOP LLM Fallback Loop:** Unmatched tickets attempt safe LLM-guided self-service (`awaiting_user_confirmation`) and escalate immediately to a human engineer if the user replies that the issue remains open.
- **Submission Documents (`docs/`):** Evaluation Report, Deployment & Handover Note, and Portfolio Summary (each provided in `.md` and `.pdf`), plus updated architecture/execution diagrams (`docs/diagrams/`).

## 3. Safety & Synthetic-Data Boundary
All ticket records, status checks, remediation actions, and post-fix verifications are simulated locally. No production systems or real credentials are accessed. The visible username, hostname, and IP in `data/screenshots/inc0004158.png` have been redacted prior to packaging.

## 4. Tesseract OCR & Auto-Create Ticket Upload Flow
- **Local OCR Setup:** Follow `docs/TESSERACT_SETUP.md` to install the Tesseract-OCR binary (`pytesseract` is included in `requirements.txt`). The adapter auto-detects `TESSERACT_CMD`, `PATH`, and standard Windows install paths.
- **Upload Screenshot & Describe Issue:** In `app.py` or `python -m src.interactive_demo`, ticket number, Asset ID, and location are optional. Leaving them blank automatically creates a unique ticket ID (`INC0004165+` or `INC-AUTO-XXXX`), extracts or generates an Asset CI (`LT-XXXX` or `AUTO-CI-XXXX`), logs `auto_created_fields` to SQLite, and processes the ticket immediately.

## API Key Configuration Options (Gemini / OpenAI)
- **Option 1 — Console Entry (Hidden Password Input):** Enter the API key directly in the CLI (`getpass`), Streamlit sidebar (`type="password"`), or Jupyter widget (`widgets.Password`). Keys are kept strictly in session memory and never displayed or saved in project files.
- **Option 2 — Environment Variables:** Export `GEMINI_API_KEY` or `OPENAI_API_KEY` in your shell before launching.
- **Local Mode Compatibility:** Local Ollama and offline fallback modes remain fully supported without any API key.
