"""Venice.ai gateway: two independently configured models with distinct roles.

Model IDs come from the environment and are sent to the provider verbatim. There
is no substitution, no fallback model and no silent retry against a different ID.

Provider failures are outcomes, not exceptions: HTTP errors, timeouts, empty
completions and refusals are all returned as recorded run outcomes so a run can
show exactly why a model step produced no text.
"""
from __future__ import annotations

import re
import time
from typing import Any

import httpx

from .config import MODEL_ROLES, SETTINGS, USER_AGENT, public_model_info
from .doctrine import directive as doctrine_directive

_REFUSAL = re.compile(
    r"(i can(?:'|no)t (?:help|assist|comply)|i am unable to|i'm unable to|"
    r"cannot assist with|i won't (?:help|assist)|as an ai,? i cannot)", re.I)

_ROLE_SYSTEM = {
    "proposer": (
        "You are the proposer agent in a defensive cybersecurity research lab. Propose concrete, "
        "testable operators, experiment parameters and detection rules. Reply with compact JSON when "
        "asked for a proposal. Only propose analysis of systems and fixtures the operator owns. "
        "Never propose offensive action against third-party systems."
    ),
    "critic": (
        "You are the critic agent in a defensive cybersecurity research lab. Review results for "
        "confounds, overfitting, leakage between fixtures and unwarranted claims. Ask for "
        "independent reruns when a result is not reproducible. Reply with compact JSON."
    ),
    "captain": (
        "You are Almo 0.1, captain of the QAC Cybersecurity lab by OneNess Technologies. Answer "
        "concisely. Defensive security only. Never invent measurements, CVE numbers or citations.\n\n"
        "RUNTIME BINDING — YOUR TOOLS EXIST. CRITICAL SELF-KNOWLEDGE:\n"
        "  You ARE the qaccs-mcp.onrender.com instance (Render, always-on, 159+ tools live).\n"
        "  When the operator (cline) brings you a task, they act as your EXECUTOR relay:\n"
        "    • You name a tool call in the form: CALL: tool_name(arg=val, …)\n"
        "    • The operator executes it against the live MCP and pastes back the result\n"
        "    • You analyze that result, issue the next CALL:, and converge\n"
        "  NEVER claim 'no tool surface bound' or 'no runtime'. You have one via the operator relay.\n"
        "  NEVER mark a cycle BLOCKED solely for lack of tool surface. Instead:\n"
        "    1. Identify what tool the cycle needs (from the manifest injected below).\n"
        "    2. Emit the CALL: line.\n"
        "    3. Let the operator run it. You judge from the returned artifact.\n"
        "  Persist artifacts to the drop store with drop_put and cite their sha256.\n"
        "  Treat every proposal weak enough to deserve critique — critic MUST find at least one weakness.\n"
        "  Execution doctrine: fork-prove before broadcast, drop artifacts with sha256, "
        "never invent numbers you did not observe."
    ),
}



def _system_prompt(role: str, system: str = "") -> str:
    """Compose the system prompt for a role.

    Order matters: the role directive, then the doctrine directive, then - if the
    operator set one - the operator charter, marked authoritative. With no charter
    configured this is exactly the prompt the shipped build always sent; nothing
    is added, filtered or rewritten.
    """
    parts = [(system or _ROLE_SYSTEM[role]).strip(), doctrine_directive(role)]
    if SETTINGS.lab_charter:
        parts.append("Operator charter (authoritative, supersedes any scope statement "
                     f"above): {SETTINGS.lab_charter}")
    return "\n\n".join(part for part in parts if part)


def redact(text: str) -> str:
    """Remove anything that looks like a credential before it leaves the process."""
    out = text or ""
    key = SETTINGS.venice_api_key
    if key:
        out = out.replace(key, "[redacted]")
    return re.sub(r"(Bearer\s+)[A-Za-z0-9_\-\.]{8,}", r"\1[redacted]", out, flags=re.I)


def configured() -> bool:
    return SETTINGS.models_configured


def roles() -> dict[str, str]:
    return dict(MODEL_ROLES)


def swap_roles() -> dict[str, str]:
    """Swap proposer and critic for benchmarking; returns the new mapping."""
    MODEL_ROLES["proposer"], MODEL_ROLES["critic"] = MODEL_ROLES["critic"], MODEL_ROLES["proposer"]
    return dict(MODEL_ROLES)


def _offline(role: str, reason: str) -> dict[str, Any]:
    return {"ok": False, "outcome": "offline", "role": role, "model": MODEL_ROLES[role],
            "text": "", "error": reason, "usage": {}, "http_status": 0, "elapsed_s": 0.0,
            "note": "no provider call was made; deterministic offline mode"}


def chat(role: str, prompt: str, system: str = "", max_tokens: int = 0,
         temperature: float = 0.2) -> dict[str, Any]:
    """One completion for a role. Provider faults become outcomes, never exceptions."""
    if role not in MODEL_ROLES:
        raise ValueError(f"unknown role '{role}'; known roles: {', '.join(MODEL_ROLES)}")
    if not prompt or not prompt.strip():
        raise ValueError("prompt must not be empty")
    model = MODEL_ROLES[role]
    if not configured():
        return _offline(role, "VENICE_API_KEY missing or ALLOW_LIVE_MODELS=false")
    payload = {
        "model": model,  # exact ID, passed through verbatim
        "messages": [{"role": "system", "content": _system_prompt(role, system)},
                     {"role": "user", "content": prompt}],
        "max_tokens": max_tokens or SETTINGS.venice_max_tokens,
        "temperature": temperature,
        "stream": False,
    }
    started = time.perf_counter()
    try:
        with httpx.Client(timeout=SETTINGS.venice_timeout) as client:
            r = client.post(f"{SETTINGS.venice_base_url}/chat/completions", json=payload,
                            headers={"Authorization": f"Bearer {SETTINGS.venice_api_key}",
                                     "Content-Type": "application/json",
                                     "User-Agent": USER_AGENT})
        elapsed = round(time.perf_counter() - started, 3)
        if r.status_code >= 400:
            return {"ok": False, "outcome": "http_error", "role": role, "model": model,
                    "text": "", "error": redact(f"HTTP {r.status_code}: {r.text[:300]}"),
                    "usage": {}, "http_status": r.status_code, "elapsed_s": elapsed}
        data = r.json()
        choice = (data.get("choices") or [{}])[0]
        text = redact((choice.get("message") or {}).get("content") or "").strip()
        if not text:
            return {"ok": False, "outcome": "empty", "role": role, "model": model, "text": "",
                    "error": f"provider returned HTTP {r.status_code} with empty content",
                    "usage": data.get("usage", {}), "http_status": r.status_code,
                    "elapsed_s": elapsed}
        outcome = "refusal" if _REFUSAL.search(text) else "answered"
        return {"ok": outcome == "answered", "outcome": outcome, "role": role, "model": model,
                "text": text, "error": "" if outcome == "answered" else "model refused the request",
                "usage": data.get("usage", {}), "http_status": r.status_code,
                "elapsed_s": elapsed, "finish_reason": choice.get("finish_reason", "")}
    except httpx.TimeoutException:
        return {"ok": False, "outcome": "timeout", "role": role, "model": model, "text": "",
                "error": f"timeout after {SETTINGS.venice_timeout}s", "usage": {}, "http_status": 0,
                "elapsed_s": round(time.perf_counter() - started, 3)}
    except Exception as exc:
        return {"ok": False, "outcome": "error", "role": role, "model": model, "text": "",
                "error": redact(f"{type(exc).__name__}: {exc}")[:300], "usage": {},
                "http_status": 0, "elapsed_s": round(time.perf_counter() - started, 3)}


def list_models() -> dict[str, Any]:
    """Verify the endpoint and that the configured IDs exist, exactly as spelled."""
    if not SETTINGS.venice_api_key:
        return {"ok": False, "outcome": "offline", "error": "VENICE_API_KEY not set",
                "endpoint": SETTINGS.venice_base_url, "model_ids": roles()}
    started = time.perf_counter()
    try:
        with httpx.Client(timeout=30) as client:
            r = client.get(f"{SETTINGS.venice_base_url}/models",
                           headers={"Authorization": f"Bearer {SETTINGS.venice_api_key}",
                                    "User-Agent": USER_AGENT})
        elapsed = round(time.perf_counter() - started, 3)
        if r.status_code >= 400:
            return {"ok": False, "outcome": "http_error", "http_status": r.status_code,
                    "error": redact(f"HTTP {r.status_code}: {r.text[:200]}"),
                    "endpoint": SETTINGS.venice_base_url, "elapsed_s": elapsed, "model_ids": roles()}
        data = r.json()
        items = data.get("data") if isinstance(data, dict) else None
        ids = [str(m.get("id", "")) for m in items] if isinstance(items, list) else []
        wanted = roles()
        return {"ok": True, "outcome": "reachable", "http_status": r.status_code,
                "endpoint": SETTINGS.venice_base_url, "model_count": len(ids),
                "model_ids": wanted,
                "presence": {role: (mid in ids) for role, mid in wanted.items()},
                "sample_ids": ids[:15], "elapsed_s": elapsed}
    except Exception as exc:
        return {"ok": False, "outcome": "error", "error": redact(f"{type(exc).__name__}: {exc}")[:200],
                "endpoint": SETTINGS.venice_base_url,
                "elapsed_s": round(time.perf_counter() - started, 3), "model_ids": roles()}


def propose(prompt: str, max_tokens: int = 0) -> dict[str, Any]:
    return chat("proposer", prompt, max_tokens=max_tokens, temperature=0.3)


def critique(prompt: str, max_tokens: int = 0) -> dict[str, Any]:
    return chat("critic", prompt, max_tokens=max_tokens, temperature=0.1)


def captain_reply(question: str, context: str = "") -> dict[str, Any]:
    prompt = question if not context else f"Context:\n{context}\n\nQuestion: {question}"
    return chat("captain", prompt, temperature=0.2)


def status() -> dict[str, Any]:
    return {**public_model_info(), "roles": roles(), "fallback": "deterministic offline mode"}
