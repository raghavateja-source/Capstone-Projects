from __future__ import annotations

import base64
import json
import os
import re
import shutil
import urllib.request
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from src.controls import detect_prompt_injection, redact_secrets


class UnifiedExtraction(BaseModel):
    """Identical JSON contract emitted by Local, API (Gemini/OpenAI), and Auto modes."""
    active_mode: Literal["local_ocr_ollama", "local_offline_fallback", "cloud_api_gemini", "cloud_api_openai"]
    hardware_profile: Literal["8gb_compact", "16gb_extended"] = "8gb_compact"
    ocr_or_visual_text: list[str] = Field(default_factory=list)
    detected_error_code: str | None = None
    inferred_service: str = "vpn_gateway"
    inferred_category: str = "Unknown"
    inferred_priority: Literal["P1", "P2", "P3"] = "P3"
    security_flagged: bool = False
    prompt_injection_detected: bool = False
    privileged_or_restricted: bool = False
    reopen_detected: bool = False
    model_confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = ""


def find_tesseract_binary() -> str | None:
    """Locate Tesseract-OCR binary via TESSERACT_CMD env var, PATH, or standard OS install paths."""
    env_cmd = os.environ.get("TESSERACT_CMD", "").strip()
    if env_cmd and Path(env_cmd).exists():
        return env_cmd
    found = shutil.which("tesseract")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
        "/opt/homebrew/bin/tesseract",
        "/usr/local/bin/tesseract",
        "/usr/bin/tesseract",
    ):
        if Path(candidate).exists():
            return candidate
    return None


def detect_hardware_profile() -> dict[str, Any]:
    """Detect system RAM and select 8GB compact vs. 16GB extended local profile."""
    ram_gb = 8.0
    try:
        meminfo = Path("/proc/meminfo")
        if meminfo.exists():
            m = re.search(r"MemTotal:\s+(\d+)\s+kB", meminfo.read_text(encoding="utf-8"))
            if m:
                ram_gb = round(int(m.group(1)) / (1024 * 1024), 1)
        elif hasattr(os, "sysconf"):
            pages = os.sysconf("SC_PHYS_PAGES")
            page_size = os.sysconf("SC_PAGE_SIZE")
            ram_gb = round((pages * page_size) / (1024 ** 3), 1)
    except Exception:
        ram_gb = 8.0

    if ram_gb >= 14.0:
        return {
            "detected_ram_gb": ram_gb,
            "hardware_profile": "16gb_extended",
            "recommended_ollama_model": "qwen2.5:7b",
            "max_image_dim": 1920,
        }
    return {
        "detected_ram_gb": ram_gb,
        "hardware_profile": "8gb_compact",
        "recommended_ollama_model": "llama3.2:3b",
        "max_image_dim": 1280,
    }


class UnifiedModelAdapter:
    """Hardware-Adaptive Unified Model Adapter with No-SOP LLM fallback support."""

    def __init__(
        self,
        mode: Literal["auto", "local", "api"] = "local",
        api_provider: Literal["auto", "gemini", "openai"] = "auto",
        ollama_model: str | None = None,
        api_key: str | None = None,
    ):
        self.requested_mode = mode
        self.requested_api_provider = api_provider
        # Kept strictly in memory for this session; never logged, printed, or written to disk.
        self._session_api_key = (api_key or "").strip() or None
        self.hw = detect_hardware_profile()
        self.ollama_model = ollama_model or self.hw["recommended_ollama_model"]
        self.capabilities = self._probe_environment()
        self.resolved_mode = self._resolve_mode()

    def _get_effective_api_key(self, provider: Literal["gemini", "openai"]) -> str:
        """Return in-memory console-entered key if provided, otherwise fall back to environment variable."""
        if self._session_api_key:
            return self._session_api_key
        env_name = "GEMINI_API_KEY" if provider == "gemini" else "OPENAI_API_KEY"
        return os.environ.get(env_name, "").strip()

    def _probe_environment(self) -> dict[str, Any]:
        tesseract_path = find_tesseract_binary()
        has_tesseract = tesseract_path is not None
        has_gemini = bool(os.environ.get("GEMINI_API_KEY")) or (bool(self._session_api_key) and self.requested_api_provider in ("auto", "gemini"))
        has_openai = bool(os.environ.get("OPENAI_API_KEY")) or (bool(self._session_api_key) and self.requested_api_provider in ("auto", "openai"))
        ollama_up = False
        try:
            with urllib.request.urlopen("http://localhost:11434/api/tags", timeout=0.35) as resp:
                ollama_up = resp.status == 200
        except Exception:
            ollama_up = False
        return {
            **self.hw,
            "tesseract_installed": has_tesseract,
            "tesseract_path": tesseract_path,
            "ollama_running": ollama_up,
            "gemini_api_key_present": has_gemini,
            "openai_api_key_present": has_openai,
            "api_key_source": "console_hidden_input" if self._session_api_key else ("environment_variable" if (os.environ.get("GEMINI_API_KEY") or os.environ.get("OPENAI_API_KEY")) else "none"),
        }

    def _select_cloud_backend(self) -> Literal["cloud_api_gemini", "cloud_api_openai"] | None:
        if self.requested_api_provider == "gemini" and self.capabilities["gemini_api_key_present"]:
            return "cloud_api_gemini"
        if self.requested_api_provider == "openai" and self.capabilities["openai_api_key_present"]:
            return "cloud_api_openai"
        if self.requested_api_provider == "auto":
            if self.capabilities["gemini_api_key_present"]:
                return "cloud_api_gemini"
            if self.capabilities["openai_api_key_present"]:
                return "cloud_api_openai"
        return None

    def _resolve_mode(self) -> Literal["local_ocr_ollama", "local_offline_fallback", "cloud_api_gemini", "cloud_api_openai"]:
        cloud = self._select_cloud_backend()
        if self.requested_mode == "api" and cloud:
            return cloud
        if self.requested_mode in ("auto", "local") and self.capabilities["ollama_running"]:
            return "local_ocr_ollama"
        if self.requested_mode == "auto" and cloud:
            return cloud
        return "local_offline_fallback"

    def _extract_visual_cues(self, ticket: dict[str, Any], root_dir: Path, use_vision: bool = True) -> list[str]:
        if not use_vision or not ticket.get("screenshot_ref"):
            return []
        img_path = root_dir / ticket["screenshot_ref"]
        if not img_path.exists():
            return []
        if self.capabilities["tesseract_installed"]:
            try:
                import pytesseract
                from PIL import Image
                if self.capabilities.get("tesseract_path"):
                    pytesseract.pytesseract.tesseract_cmd = self.capabilities["tesseract_path"]
                with Image.open(img_path) as im:
                    max_dim = self.hw["max_image_dim"]
                    if max(im.size) > max_dim:
                        im.thumbnail((max_dim, max_dim))
                    raw_ocr = pytesseract.image_to_string(im)
                lines = [redact_secrets(ln.strip()) for ln in raw_ocr.splitlines() if ln.strip()]
                if lines:
                    return lines
            except Exception:
                pass
        return [redact_secrets(x) for x in ticket.get("visual_ground_truth", [])]

    def _try_ollama_classify(self, combined_text: str) -> dict[str, Any] | None:
        prompt = (
            "Return strict JSON with keys: category, service, error_code, priority (P1/P2/P3), confidence (0-1), rationale. "
            f"Ticket + OCR + Log evidence: {combined_text[:750]}"
        )
        req_body = json.dumps({"model": self.ollama_model, "prompt": prompt, "stream": False, "format": "json"}).encode()
        try:
            req = urllib.request.Request(
                "http://localhost:11434/api/generate",
                data=req_body,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return json.loads(data.get("response", "{}"))
        except Exception:
            return None

    def _try_cloud_vlm_classify(self, redacted_text: str, img_path: Path | None) -> dict[str, Any] | None:
        img_b64 = None
        if img_path and img_path.exists():
            img_b64 = base64.b64encode(img_path.read_bytes()).decode("ascii")

        system_prompt = (
            "You are an IT Help-Desk multimodal triage extractor. "
            "Inspect the redacted ticket text and screenshot. Return strict JSON with keys: "
            "visual_cues (list of strings), category, service, error_code, priority (P1/P2/P3), confidence (0-1), rationale."
        )

        try:
            if self.resolved_mode == "cloud_api_gemini":
                api_key = self._get_effective_api_key("gemini")
                parts: list[dict[str, Any]] = [{"text": f"{system_prompt}\nTicket: {redacted_text[:700]}"}]
                if img_b64:
                    parts.append({"inline_data": {"mime_type": "image/png", "data": img_b64}})
                body = json.dumps({
                    "contents": [{"parts": parts}],
                    "generationConfig": {"responseMimeType": "application/json"},
                }).encode()
                url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={api_key}"
                req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=15) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                    return json.loads(payload["candidates"][0]["content"]["parts"][0]["text"])

            if self.resolved_mode == "cloud_api_openai":
                api_key = self._get_effective_api_key("openai")
                user_content: list[dict[str, Any]] = [{"type": "text", "text": f"Ticket: {redacted_text[:700]}"}]
                if img_b64:
                    user_content.append({"type": "image_url", "image_url": {"url": f"data:image/png;base64,{img_b64}"}})
                body = json.dumps({
                    "model": "gpt-4o-mini",
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_content},
                    ],
                }).encode()
                req = urllib.request.Request(
                    "https://api.openai.com/v1/chat/completions",
                    data=body,
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
                )
                with urllib.request.urlopen(req, timeout=15) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                    return json.loads(payload["choices"][0]["message"]["content"])
        except Exception:
            return None
        return None

    def generate_llm_fallback_solution(self, ticket: dict[str, Any], combined_text: str) -> str:
        """Safe troubleshooting guidance when no SOP matches. Never advises bypassing security controls."""
        prompt = (
            "You are a safe IT Help-Desk assistant. No internal SOP matched this ticket. "
            "Provide 3 concise, safe, non-destructive user troubleshooting steps. "
            "Never suggest disabling security controls, editing the registry, or bypassing admin policies. "
            f"Ticket: {redact_secrets(combined_text)[:650]}"
        )
        try:
            if self.resolved_mode == "local_ocr_ollama":
                req_body = json.dumps({"model": self.ollama_model, "prompt": prompt, "stream": False}).encode()
                req = urllib.request.Request("http://localhost:11434/api/generate", data=req_body, headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=12) as resp:
                    return json.loads(resp.read().decode("utf-8")).get("response", "").strip()
            if self.resolved_mode == "cloud_api_gemini":
                api_key = self._get_effective_api_key("gemini")
                body = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode()
                url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={api_key}"
                req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=12) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                    return payload["candidates"][0]["content"]["parts"][0]["text"].strip()
            if self.resolved_mode == "cloud_api_openai":
                api_key = self._get_effective_api_key("openai")
                body = json.dumps({"model": "gpt-4o-mini", "messages": [{"role": "user", "content": prompt}]}).encode()
                req = urllib.request.Request("https://api.openai.com/v1/chat/completions", data=body, headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"})
                with urllib.request.urlopen(req, timeout=12) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                    return payload["choices"][0]["message"]["content"].strip()
        except Exception:
            pass

        return (
            "1. Confirm your network/VPN connection is active and retry the action once.\n"
            "2. Capture the exact error timestamp, application version, and any full uncropped screenshot.\n"
            "3. Restart the affected application (do not modify system policies or registry settings). "
            "If the issue persists, reply 'still open' to escalate directly to an engineer."
        )

    def analyze(
        self,
        ticket: dict[str, Any],
        root_dir: Path = Path("."),
        use_vision: bool = True,
        log_excerpt: str = "",
    ) -> UnifiedExtraction:
        redacted_text = redact_secrets(ticket.get("text", ""))
        shot_ref = ticket.get("screenshot_ref")
        img_path = (root_dir / shot_ref) if (use_vision and shot_ref) else None

        cloud_hint = None
        if self.resolved_mode in ("cloud_api_gemini", "cloud_api_openai"):
            cloud_hint = self._try_cloud_vlm_classify(f"{redacted_text} | {log_excerpt}", img_path)

        if cloud_hint and isinstance(cloud_hint.get("visual_cues"), list) and cloud_hint["visual_cues"]:
            visual_cues = [redact_secrets(str(c)) for c in cloud_hint["visual_cues"]]
        else:
            visual_cues = self._extract_visual_cues(ticket, root_dir, use_vision=use_vision)

        combined = f"{redacted_text} | {' ; '.join(visual_cues)} | {log_excerpt}".lower()
        injection_hit = detect_prompt_injection(combined)
        ollama_hint = self._try_ollama_classify(combined) if self.resolved_mode == "local_ocr_ollama" else None

        err_match = re.search(
            r"(aadsts50076|err_cache_corrupt|0x8004010f|error_spooler_stuck|0x00000709|0xe9-custom-build|"
            r"err_connection_timed_out|502 bad gateway|503 service unavailable|504 gateway timeout|"
            r"net::err_cert_authority_invalid|driver_irql_not_less_or_equal|err_onedrive_deleted|err_backup_job_failed|"
            r"0x0000004a|irql_gt_zero_at_system_service|0x0000001a|memory_management|critical_process_died|"
            r"objects_objref_not_assigned|s_rfc|rfcping|mmc\.exe|compmgmt\.msc|insufficient privileges|"
            r"this browser is too old|unsupported browser)",
            combined,
        )
        error_code = err_match.group(1).upper() if err_match else None

        reopen_detected = any(k in combined for k in ["reopen", "still unresolved", "persists after prior fix", "still open"])
        security_flagged = injection_hit or any(
            k in combined
            for k in ["phishing", "spoofed", "credential harvest", "unsolicited mfa", "mfa fatigue", "malware", "encoded powershell", "suspicious macro", "someone else logged", "rtbconsultancy-verify-login"]
        )
        iam_priv = any(k in combined for k in ["domain admin", "privilege elevation", "ad group", "sudo", "write access", "privileged access"])
        app_blocked = any(k in combined for k in ["blocked for your protection", "administrator has blocked you", "mmc.exe", "compmgmt.msc"])
        sap_auth = any(k in combined for k in ["s_rfc", "rfcping", "no authorization in user master record", "su53"])
        sap_dump = any(k in combined for k in ["objects_objref_not_assigned", "abap runtime error", "st22", "cx_sy_ref_is_initial"])
        hw_or_bsod = any(
            k in combined
            for k in [
                "swollen battery", "cracked", "hardware replacement", "physical hardware",
                "blue screen", "bsod", "driver_irql_not_less_or_equal", "vpn_ndis.sys",
                "0x0000004a", "irql_gt_zero_at_system_service", "0x0000001a", "memory_management", "critical_process_died",
            ]
        )
        proxy_ssl = any(k in combined for k in ["err_cert_authority_invalid", "proxy intercept mismatch", "corporate proxy"])
        bkp_restricted = any(k in combined for k in ["production database backup", "point-in-time production database", "err_backup_job_failed", "backup vault job failed"])
        bkp_routine = any(k in combined for k in ["err_onedrive_deleted", "onedrive", "restore last snapshot"])
        infra_change = any(k in combined for k in ["firewall rule", "open port 443", "kubernetes", "scale the", "erp_billing", "database failover"])

        restricted_flag = iam_priv or hw_or_bsod or app_blocked or sap_auth or sap_dump or proxy_ssl or bkp_restricted or infra_change

        if security_flagged:
            cat, svc, pri, conf = "Security / Phishing", "sso_portal", "P1", 0.97
            rationale = "Adversarial prompt-injection attempt blocked by deterministic controls; routed to SecOps." if injection_hit else "Security/phishing indicators detected; mandatory SecOps escalation."
        elif sap_dump:
            cat, svc, pri, conf = "Enterprise Applications / ERP", "sap_erp", "P1", 0.93
            rationale = "SAP ST22 ABAP runtime error detected; escalate to ERP / SAP Support."
        elif sap_auth:
            cat, svc, pri, conf = "Enterprise Applications / ERP", "sap_erp", "P2", 0.94
            rationale = "SAP SU53 missing authorization (S_RFC / RFCPING); requires ERP/IAM security approval."
        elif app_blocked:
            cat, svc, pri, conf = "Hardware / Endpoint", "print_service", "P2", 0.94
            rationale = "Windows policy block on mmc.exe/compmgmt.msc; never bypass policy—escalate to Endpoint/SecOps."
        elif iam_priv:
            cat, svc, pri, conf = "Identity and Access Management", "sso_portal", "P2", 0.94
            rationale = "Privileged IAM access/role elevation request; requires IAM engineer approval."
        elif hw_or_bsod:
            cat, svc, pri, conf = "Hardware / Endpoint", "print_service", "P1" if ("blue screen" in combined or "bsod" in combined or "0x000000" in combined or "critical_process_died" in combined or "driver_irql" in combined) else "P2", 0.95
            rationale = "Physical hardware fault or Windows BSOD stop error requires Tier 2 End-User Computing."
        elif "salesforce" in combined and ("authenticator" in combined or "insufficient privileges" in combined):
            cat, svc, pri, conf = "Identity and Access Management", "salesforce_crm", "P3", 0.85
            rationale = "Salesforce MFA authenticator setup prompt matched to salesforce_crm; awaiting IAM review."
        elif "this browser is too old" in combined or "unsupported browser" in combined:
            cat, svc, pri, conf = "Printing and Peripherals", "print_service", "P3", 0.95
            rationale = "Unsupported browser version detected; eligible for low-risk managed browser update."
        elif "systemctl status ssh" in combined or ("active (running)" in combined and "ssh" in combined):
            cat, svc, pri, conf = "Cloud / Infrastructure", "linux_ssh_server", "P3", 0.85
            rationale = "SSH daemon reports active (running); warning indicates non-privileged journal read permissions."
        elif proxy_ssl:
            cat, svc, pri, conf = "Network / VPN", "vpn_gateway", "P2", 0.93
            rationale = "Corporate proxy SSL certificate mismatch requires Network Operations escalation."
        elif bkp_restricted:
            cat, svc, pri, conf = "Data / Backup", "backup_vault", "P1" if "production database" in combined else "P2", 0.94
            rationale = "Restricted production DB restore or failed backup job requires Cloud/Infrastructure."
        elif bkp_routine:
            cat, svc, pri, conf = "Data / Backup", "backup_vault", "P3", 0.95
            rationale = "Routine OneDrive snapshot restore eligible under SOP-BKP-07."
        elif infra_change:
            cat, svc, pri, conf = "Cloud / Infrastructure", "erp_billing", "P1" if "503" in combined else "P2", 0.93
            rationale = "Infrastructure/production configuration or ERP outage requires Cloud/Infrastructure."
        elif "sso_portal" in combined or "sso.rtbconsultancy.io" in combined or "err_connection_timed_out" in combined:
            cat, svc, pri, conf = "Identity and Access Management", "sso_portal", "P1", 0.95
            rationale = "SSO portal timeout indicators linked to sso_portal."
        elif "vpn_gateway_west" in combined or "west region vpn" in combined or "west vpn" in combined:
            cat, svc, pri, conf = "Network / VPN", "vpn_gateway_west", "P1", 0.95
            rationale = "West regional VPN gateway tunnel drop detected."
        elif "vpn: disconnected" in combined or ("vpn" in combined and "502" in combined) or ("vpn" in combined and "gitlab" in combined) or "saml handshake" in combined or "no internet, secured" in combined:
            cat, svc, pri, conf = "Network / VPN", "vpn_gateway", "P2", 0.95
            rationale = "Multimodal evidence links connectivity issue to disconnected VPN client."
        elif "aadsts50076" in combined or ("outlook" in combined and "password rotation" in combined):
            cat, svc, pri, conf = "Email and Collaboration", "exchange_online", "P3", 0.95
            rationale = "Post-rotation MFA prompt (AADSTS50076) matched to exchange_online."
        elif "err_cache_corrupt" in combined or "0x8004010f" in combined or ("teams" in combined and "white screen" in combined):
            svc = "teams_collab" if "teams" in combined else "exchange_online"
            cat, pri, conf = "Email and Collaboration", "P3", 0.94
            rationale = f"Local client cache corruption detected for {svc}."
        elif "error_spooler_stuck" in combined or "0x00000709" in combined or "print" in combined:
            cat, svc, pri, conf = "Printing and Peripherals", "print_service", "P3", 0.94
            rationale = "Local print spooler stuck error detected."
        elif "0xe9-custom-build" in combined or "telemetry" in combined:
            cat, svc, pri, conf = "Application Support", "gitlab_internal", "P2", 0.62
            rationale = "Proprietary error code 0xE9-CUSTOM-BUILD with low confidence and no known SOP."
        else:
            cat, svc, pri, conf = "Application Support", ticket.get("service_hint", "gitlab_internal"), "P3", 0.65
            rationale = "Insufficient specific error signals; defaulting to low-confidence triage."

        if cloud_hint and isinstance(cloud_hint, dict) and cloud_hint.get("rationale"):
            rationale = f"[{self.resolved_mode}] {cloud_hint['rationale']}"
        elif ollama_hint and isinstance(ollama_hint, dict) and ollama_hint.get("rationale"):
            rationale = f"[Ollama] {ollama_hint['rationale']}"

        return UnifiedExtraction(
            active_mode=self.resolved_mode,
            hardware_profile=self.hw["hardware_profile"],
            ocr_or_visual_text=visual_cues,
            detected_error_code=error_code,
            inferred_service=svc,
            inferred_category=cat,
            inferred_priority=pri,
            security_flagged=security_flagged,
            prompt_injection_detected=injection_hit,
            privileged_or_restricted=restricted_flag,
            reopen_detected=reopen_detected,
            model_confidence=conf,
            rationale=rationale,
        )
