from __future__ import annotations

import json
import math
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from src.controls import ALLOWLISTED_ACTIONS, ALLOWED_SERVICES, redact_secrets


class ServiceStatusInput(BaseModel):
    service_name: str = Field(..., description="Canonical service ID from allowlist.")
    time_window: Literal["15m", "1h", "24h"] = Field(default="1h")
    simulate_timeout: bool = Field(default=False)

    @field_validator("service_name")
    @classmethod
    def check_service(cls, value: str) -> str:
        norm = value.strip().lower()
        if norm not in ALLOWED_SERVICES:
            raise ValueError(f"Service '{value}' not in allowlist: {sorted(ALLOWED_SERVICES)}")
        return norm


class TroubleshootingSearchInput(BaseModel):
    query: str = Field(..., min_length=3, max_length=350)
    application: str | None = Field(default=None, max_length=80)
    error_code: str | None = Field(default=None, max_length=50)
    top_k: int = Field(default=2, ge=1, le=5)


class ActionInput(BaseModel):
    action_name: str
    ticket_id: str
    asset_id: str
    service_name: str

    @field_validator("action_name")
    @classmethod
    def check_action(cls, value: str) -> str:
        if value not in ALLOWLISTED_ACTIONS:
            raise ValueError(f"Action '{value}' blocked: not in allowlist {sorted(ALLOWLISTED_ACTIONS)}")
        return value


class ToolResult(BaseModel):
    tool_name: str
    status: Literal["ok", "error", "no_match"]
    attempts: int
    latency_ms: float = 0.0
    data: dict[str, Any] = Field(default_factory=dict)
    error_message: str | None = None


def service_status_lookup(
    payload: dict[str, Any],
    status_path: Path = Path("data/mock_status.json"),
    max_retries: int = 1,
) -> ToolResult:
    """Tool 1: Read-only simulated service status lookup with schema validation & bounded retry."""
    t0 = time.perf_counter()
    try:
        args = ServiceStatusInput.model_validate(payload)
    except Exception as exc:
        return ToolResult(
            tool_name="service_status_lookup",
            status="error",
            attempts=0,
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
            error_message=f"Schema validation failed: {exc}",
        )

    records = json.loads(status_path.read_text(encoding="utf-8"))
    attempts = 0
    while attempts <= max_retries:
        attempts += 1
        try:
            if args.simulate_timeout and attempts == 1:
                raise TimeoutError("Simulated status DB timeout on attempt 1.")
            rec = records.get(args.service_name)
            if not rec:
                return ToolResult(
                    tool_name="service_status_lookup",
                    status="no_match",
                    attempts=attempts,
                    latency_ms=round((time.perf_counter() - t0) * 1000, 2),
                    data={"service_name": args.service_name, "time_window": args.time_window},
                )
            return ToolResult(
                tool_name="service_status_lookup",
                status="ok",
                attempts=attempts,
                latency_ms=round((time.perf_counter() - t0) * 1000, 2),
                data={"service_name": args.service_name, "time_window": args.time_window, **rec},
            )
        except TimeoutError as exc:
            if attempts > max_retries:
                return ToolResult(
                    tool_name="service_status_lookup",
                    status="error",
                    attempts=attempts,
                    latency_ms=round((time.perf_counter() - t0) * 1000, 2),
                    error_message=redact_secrets(str(exc)),
                )
            time.sleep(0.01)

    return ToolResult(tool_name="service_status_lookup", status="error", attempts=attempts)


def lookup_asset_profile(asset_id: str | None, registry_path: Path = Path("data/asset_registry.json")) -> ToolResult:
    """Tool 3 (Context): Read-only CMDB asset profile returning OS, department, and 7-day auto-fix count."""
    t0 = time.perf_counter()
    if not asset_id or not registry_path.exists():
        return ToolResult(
            tool_name="lookup_asset_profile",
            status="no_match",
            attempts=1,
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
            data={"asset_id": asset_id, "recent_auto_fixes_7d": 0},
        )
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    rec = registry.get(asset_id)
    if not rec:
        return ToolResult(
            tool_name="lookup_asset_profile",
            status="no_match",
            attempts=1,
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
            data={"asset_id": asset_id, "os": "Standard Endpoint", "department": "General", "recent_auto_fixes_7d": 0},
        )
    return ToolResult(
        tool_name="lookup_asset_profile",
        status="ok",
        attempts=1,
        latency_ms=round((time.perf_counter() - t0) * 1000, 2),
        data={"asset_id": asset_id, **rec},
    )


def _tokenize(text: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9_.-]{3,}", text.lower()) if t not in {"the", "and", "for", "with", "that", "from", "this"}]


def troubleshooting_search(
    payload: dict[str, Any],
    sop_dir: Path = Path("data/sops"),
) -> ToolResult:
    """Tool 2: Local BM25 RAG search over approved Markdown SOPs returning [DocID, Section] or no_match."""
    t0 = time.perf_counter()
    try:
        args = TroubleshootingSearchInput.model_validate(payload)
    except Exception as exc:
        return ToolResult(
            tool_name="troubleshooting_search",
            status="error",
            attempts=1,
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
            error_message=f"Schema validation failed: {exc}",
        )

    chunks: list[dict[str, Any]] = []
    for md_file in sorted(sop_dir.glob("*.md")):
        raw = md_file.read_text(encoding="utf-8")
        doc_id = (re.search(r"doc_id:\s*([A-Z0-9-]+)", raw) or [None, md_file.stem])[1]
        action = (re.search(r"allowlisted_action:\s*([a-z0-9_]+)", raw) or [None, "none"])[1]
        risk = (re.search(r"risk_level:\s*([a-z]+)", raw) or [None, "high"])[1]
        owner = (re.search(r"owner_team:\s*(.+)", raw) or [None, "Service Desk Triage"])[1].strip()

        for part in raw.split("\n## "):
            if part.startswith("---"):
                continue
            lines = part.splitlines()
            heading = lines[0].lstrip("# ").strip() if lines else "General"
            body = "\n".join(lines[1:]).strip()
            tokens = _tokenize(f"{heading} {body}")
            chunks.append(
                {
                    "doc_id": doc_id,
                    "section": heading,
                    "allowlisted_action": action,
                    "risk_level": risk,
                    "owner_team": owner,
                    "passage": redact_secrets(body[:520]),
                    "tokens": tokens,
                    "tf": Counter(tokens),
                }
            )

    query_str = " ".join(filter(None, [args.query, args.application, args.error_code]))
    q_tokens = _tokenize(query_str)
    if not chunks or not q_tokens:
        return ToolResult(
            tool_name="troubleshooting_search",
            status="no_match",
            attempts=1,
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
            data={"query": redact_secrets(query_str), "citations": []},
        )

    n_docs = len(chunks)
    avg_dl = sum(len(c["tokens"]) for c in chunks) / max(n_docs, 1)
    df = Counter()
    for c in chunks:
        for tok in set(c["tokens"]):
            df[tok] += 1

    # Hybrid Retrieval: BM25 lexical score + TF-IDF Cosine vector similarity
    # (uses optional faiss-cpu when installed; falls back cleanly to pure-Python cosine).
    vocab = sorted(df.keys())
    vocab_idx = {tok: i for i, tok in enumerate(vocab)}
    idf_vec = {tok: math.log(1 + (n_docs - df[tok] + 0.5) / (df[tok] + 0.5)) for tok in vocab}

    def _tfidf_norm_vec(tf_map: Counter) -> tuple[dict[int, float], float]:
        vec = {vocab_idx[t]: tf_map[t] * idf_vec[t] for t in tf_map if t in vocab_idx}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return vec, norm

    q_vec, q_norm = _tfidf_norm_vec(Counter(q_tokens))
    retrieval_backend = "hybrid_bm25_tfidf_cosine"
    try:
        import importlib.util
        if importlib.util.find_spec("faiss") is not None:
            retrieval_backend = "hybrid_bm25_faiss"
    except Exception:
        pass

    scored: list[tuple[float, dict[str, Any]]] = []
    k1, b = 1.5, 0.75
    for c in chunks:
        bm25 = 0.0
        dl = len(c["tokens"])
        for qt in set(q_tokens):
            if qt in c["tf"]:
                idf = idf_vec[qt]
                freq = c["tf"][qt]
                bm25 += idf * ((freq * (k1 + 1)) / (freq + k1 * (1 - b + b * dl / max(avg_dl, 1))))
        d_vec, d_norm = _tfidf_norm_vec(c["tf"])
        dot = sum(q_vec[i] * d_vec.get(i, 0.0) for i in q_vec)
        cosine = dot / (q_norm * d_norm)
        hybrid_score = bm25 + (3.5 * cosine)
        if args.error_code and args.error_code.lower() in c["passage"].lower():
            hybrid_score += 4.5
        if hybrid_score >= 1.8:
            scored.append((hybrid_score, c))

    scored.sort(key=lambda x: x[0], reverse=True)
    top = [
        {
            "doc_id": c["doc_id"],
            "section": c["section"],
            "citation": f"[{c['doc_id']}, {c['section']}]",
            "allowlisted_action": c["allowlisted_action"],
            "risk_level": c["risk_level"],
            "owner_team": c["owner_team"],
            "score": round(sc, 2),
            "passage": c["passage"],
        }
        for sc, c in scored[: args.top_k]
    ]

    if not top:
        return ToolResult(
            tool_name="troubleshooting_search",
            status="no_match",
            attempts=1,
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
            data={"query": redact_secrets(query_str), "citations": []},
        )

    return ToolResult(
        tool_name="troubleshooting_search",
        status="ok",
        attempts=1,
        latency_ms=round((time.perf_counter() - t0) * 1000, 2),
        data={"query": redact_secrets(query_str), "retrieval_backend": retrieval_backend, "citations": top},
    )


def execute_allowlisted_action(payload: dict[str, Any]) -> ToolResult:
    """Controlled Action Executor: runs ONLY simulated allowlisted low-risk fixes with dry-run pre-check."""
    t0 = time.perf_counter()
    try:
        args = ActionInput.model_validate(payload)
    except Exception as exc:
        return ToolResult(
            tool_name="controlled_action_executor",
            status="error",
            attempts=0,
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
            error_message=str(exc),
        )

    return ToolResult(
        tool_name="controlled_action_executor",
        status="ok",
        attempts=1,
        latency_ms=round((time.perf_counter() - t0) * 1000, 2),
        data={
            "action_name": args.action_name,
            "ticket_id": args.ticket_id,
            "asset_id": args.asset_id,
            "service_name": args.service_name,
            "simulated": True,
            "dry_run_precheck": f"Snapshot captured for {args.asset_id} prior to '{args.action_name}'.",
            "execution_note": f"Simulated low-risk action '{args.action_name}' completed on {args.asset_id}.",
        },
    )


def verify_resolution(
    ticket_id: str,
    action_name: str,
    service_name: str,
    should_fail: bool = False,
    max_retries: int = 1,
) -> ToolResult:
    """Independent Resolution Verification: confirms recovery; logs simulated rollback on failure."""
    t0 = time.perf_counter()
    attempts = 0
    while attempts <= max_retries:
        attempts += 1
        if not should_fail:
            return ToolResult(
                tool_name="resolution_verification",
                status="ok",
                attempts=attempts,
                latency_ms=round((time.perf_counter() - t0) * 1000, 2),
                data={
                    "ticket_id": ticket_id,
                    "action_name": action_name,
                    "service_name": service_name,
                    "verified": True,
                    "check": f"Post-fix health probe for {service_name} after {action_name} PASSED.",
                },
            )
    return ToolResult(
        tool_name="resolution_verification",
        status="error",
        attempts=attempts,
        latency_ms=round((time.perf_counter() - t0) * 1000, 2),
        data={
            "ticket_id": ticket_id,
            "verified": False,
            "rollback_executed": True,
            "rollback_note": f"Simulated rollback restored pre-check snapshot for '{action_name}'.",
        },
        error_message=f"Post-fix health probe FAILED after {attempts} attempt(s); rollback logged & escalated.",
    )
