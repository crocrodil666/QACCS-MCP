"""Venice gateway tools: verification, proposal, critique and role swapping."""
from __future__ import annotations

from typing import Any

from .. import venice
from ..config import MODEL_ROLES
from ..registry import tool
from . import env


@tool("venice_verify", "Verify the endpoint and that both configured model IDs are served.",
      tags=("models", "validation"))
def venice_verify() -> dict[str, Any]:
    report = venice.list_models()
    presence = report.get("presence", {})
    ok = bool(report.get("ok")) and all(presence.get(r, False) for r in ("proposer", "critic"))
    return env(f"endpoint {report.get('outcome')}; all role IDs present: {ok}", report, ok=ok,
               warnings=[] if ok else ["one or more configured model IDs were not listed"])


@tool("venice_propose", "Model 1 proposes operators, experiments or rules.", tags=("models",))
def venice_propose(prompt: str, max_tokens: int = 0) -> dict[str, Any]:
    reply = venice.propose(prompt, max_tokens=max_tokens)
    return env(f"proposer {reply['outcome']} via {reply['model']}", reply, ok=bool(reply.get("ok")))


@tool("venice_critique", "Model 2 critiques a result and may request an independent rerun.",
      tags=("models",))
def venice_critique(prompt: str, max_tokens: int = 0) -> dict[str, Any]:
    reply = venice.critique(prompt, max_tokens=max_tokens)
    return env(f"critic {reply['outcome']} via {reply['model']}", reply, ok=bool(reply.get("ok")))


@tool("venice_swap_roles", "Swap proposer and critic roles for a benchmarking run.",
      tags=("models", "mutating"))
def venice_swap_roles() -> dict[str, Any]:
    roles = venice.swap_roles()
    return env(f"proposer is now {roles['proposer']}", {"roles": roles})


@tool("venice_roles", "Show the current role to model-ID mapping.", tags=("models",))
def venice_roles() -> dict[str, Any]:
    return env("current roles", {"roles": venice.roles(), "captain": MODEL_ROLES["captain"]})


@tool("venice_status", "Whether live calls are enabled and which model IDs are configured.",
      tags=("models",))
def venice_status() -> dict[str, Any]:
    status = venice.status()
    return env(f"live calls {'enabled' if status['live_calls_enabled'] else 'disabled'}", status)


@tool("venice_captain", "Ask the captain role directly with an explicit system prompt.",
      tags=("models",))
def venice_captain(question: str, system: str = "") -> dict[str, Any]:
    reply = venice.chat("captain", question, system=system)
    return env(f"captain {reply['outcome']}", reply, ok=bool(reply.get("ok")))
