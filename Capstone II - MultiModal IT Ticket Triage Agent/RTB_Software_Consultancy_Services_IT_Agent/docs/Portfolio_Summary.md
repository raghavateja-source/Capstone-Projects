# Portfolio Summary — Autonomous Multimodal IT Help-Desk Agent

**Raghava Teja Battina** | Capstone Project II (Domain 6: IT / Infrastructure)  
**Simulated Enterprise:** RTB Software Consultancy Services (ServiceNow ITSM)

## The Problem
Tier-1/Tier-2 IT support engineers manually open every ticket, inspect screenshots and logs, check service status dashboards, search internal SOPs, and route issues. This manual triage slows down resolution on routine fixes (disconnected VPNs, MFA re-prompts, cache corruption, stuck print queues) and risks missing critical discrepancies between what a user writes and what their screenshot actually shows.

## What I Built
An **autonomous-first, human-supervised multimodal IT help-desk agent** that runs locally on an 8 GB student laptop (with optional env-var-only cloud API support). It accepts ticket text, optional `.log` files, and screenshots across **65 tickets** (56 synthetic enterprise scenarios + 9 real-world screenshots), checks image quality and redacts secrets pre-call, queries **12 mock services**, retrieves cited passages from **9 Markdown SOPs** using hybrid BM25 + TF-IDF cosine RAG, applies deterministic risk gates outside the LLM, simulates **6 allowlisted low-risk fixes** with mandatory post-fix verification, and logs every step in SQLite (`outputs/audit.db`) with Markdown and CSV export.

## Key Design Decision
**Separation of Proposal vs. Policy Enforcement:** The model only extracts evidence and proposes classifications, tool queries, or fallback troubleshooting steps. Deterministic Python code enforces tool allowlists, secret/JWT redaction, prompt-injection blocking, confidence thresholds (`0.90`), mandatory specialist routing (SecOps, IAM, SAP, BSOD, policy-blocked `mmc.exe`, infra, active outages, chronic repeats, incident storms), and independent verification before auto-closure. When no SOP matches, a safe **No-SOP LLM fallback** offers non-destructive guidance (`awaiting_user_confirmation`) and escalates immediately to a human engineer if the user reports the issue is still open.

## Headline Measured Result
On the **65-ticket benchmark**, the full multimodal agent achieved **100.0% task completion** (vs. 58.5% static text-only baseline and 80.0% text-only ablation), **98.5% routing accuracy**, **100.0% SecOps compliance**, and **0.0% incorrect auto-resolution**, while auto-resolving **36.9%** of routine tickets at **73.48 ms/ticket** and **1.3 MB** peak Python memory. All **8/8** automated control and regression tests pass.

## Key Limitation Before Deployment
The prototype uses simulated remediation actions, local mock service status records, and *curated offline visual cues (demo mode)* when Tesseract/Ollama/cloud API keys are absent. Before a workplace pilot, it needs live OCR/VLM evaluation on 100–200+ anonymized production-like tickets, domain-scoped SOP filtering to prevent cross-domain RAG matches, authenticated ServiceNow/IAM integration, and service-owner approval for automated scripts.
