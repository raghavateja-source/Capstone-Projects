---
doc_id: SOP-BKP-07
title: User Data Restore and Backup Job Triage
owner_team: Cloud / Infrastructure
allowlisted_action: restore_user_onedrive_snapshot
risk_level: low
version: 1.0
---

## Section 1.1: Routine OneDrive / SharePoint Snapshot Restore (ERR_ONEDRIVE_DELETED)
When backup_vault is operational and an employee requests recovery of accidentally deleted personal/workstation files from the last 7 days (ERR_ONEDRIVE_DELETED):
1. Verify backup_vault status is operational.
2. Execute the allowlisted low-risk action `restore_user_onedrive_snapshot` with pre-check snapshot and verify file recovery.

## Section 2.0: Production Database Restore & Failed Backup Jobs (Restricted)
Production SaaS/ERP database point-in-time restores or failed nightly backup vault jobs (ERR_BACKUP_JOB_FAILED) must never be executed autonomously; route to Cloud / Infrastructure with logs and evidence.
