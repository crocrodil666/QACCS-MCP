"""Server, agent and plugin-surface tools (the Lab chatbox entry points)."""
from __future__ import annotations

from typing import Any

from .. import agent as agent_mod
from .. import discovery, skills, storage
from ..config import (MODEL_ROLES, PUBLISHER, SERVER_NAME, SERVER_TITLE,
                      SERVER_VERSION, SETTINGS, public_model_info)
from ..registry import TOOLS, tag_counts, tool, tool_catalog, tool_names
from . import env


@tool("ping", "Health probe used by the Lab UI and MCP clients.", tags=("lab",))
def ping() -> dict[str, Any]:
    return env("pong: qaccs-mcp is reachable",
               {"server": SERVER_NAME, "version": SERVER_VERSION, "tools": len(TOOLS)})


@tool("get_server_info", "Server identity, model roles, tool counts and storage stats.",
      tags=("lab",))
def get_server_info() -> dict[str, Any]:
    return env(f"{SERVER_TITLE} v{SERVER_VERSION} by {PUBLISHER}: {len(TOOLS)} tools",
               {"server": SERVER_NAME, "version": SERVER_VERSION, "publisher": PUBLISHER,
                "models": public_model_info(), "tool_count": len(TOOLS),
                "tags": tag_counts(), "storage": storage.storage_stats(),
                "public_base_url": SETTINGS.public_base_url,
                "mcp_endpoint": SETTINGS.mcp_endpoint,
                "auth": "none required (bearer optional)",
                "anonymous_scope": SETTINGS.anonymous_scope,
                "chatgpt_ready": True})


@tool("list_tools_by_tag", "List tools filtered by tag.", tags=("lab",))
def list_tools_by_tag(tag: str = "") -> dict[str, Any]:
    catalog = tool_catalog()
    if tag:
        catalog = [t for t in catalog if tag in t["tags"]]
    return env(f"{len(catalog)} tool(s) for tag '{tag or 'any'}'",
               {"tools": catalog, "tags": tag_counts()})


@tool("capability_report", "Describe the defensive boundary and what this server does not do.",
      tags=("lab", "policy"))
def capability_report() -> dict[str, Any]:
    return env("Defensive scope statement",
               {"does": ["review code you own", "inspect local or synthetic artifacts",
                         "triage offline synthetic telemetry", "run Cirq simulations",
                         "fuse agent states and graphs", "package verified skills"],
                "does_not": ["attack remote systems", "scan networks", "handle live malware",
                             "transmit your data", "claim results a validator did not produce"],
                "network_use": "only the configured Venice endpoint; workers get no credentials"})


@tool("get_model_config", "Show the two Venice model roles, verbatim IDs and captain pin.",
      tags=("lab", "models"))
def get_model_config() -> dict[str, Any]:
    return env(f"proposer={MODEL_ROLES['proposer']}, critic={MODEL_ROLES['critic']}",
               public_model_info())


@tool("ask_captain", "Ask the Almo 0.1 captain (pinned to Model 1) a question.",
      tags=("lab", "models"))
def ask_captain(question: str, context: str = "") -> dict[str, Any]:
    from .. import venice

    reply = venice.captain_reply(question, context)
    text = reply.get("text") or reply.get("error", "")
    return env(f"captain ({reply['outcome']}): {(text or '')[:200]}",
               {"reply": reply, "captain_model": MODEL_ROLES["captain"]},
               ok=bool(reply.get("ok")))


@tool("ask_hermes", "Give Hermes an objective; it plans with the toolbelt and reports every step.",
      tags=("lab", "agent"))
def ask_hermes(question: str, context: str = "") -> dict[str, Any]:
    result = agent_mod.run(question, context)
    ok = not result["failures"]
    return env(f"Hermes ran {len(result['steps'])} step(s) with {len(result['failures'])} failure(s)",
               result, ok=ok, warnings=[f["error"] for f in result["failures"]][:3])


@tool("hermes_toolbelt", "Toolbelt size, tag histogram and read/mutating split.", tags=("agent",))
def hermes_toolbelt() -> dict[str, Any]:
    tb = agent_mod.toolbelt()
    return env(f"Hermes toolbelt exposes {len(tb.tools)} tools", tb.counts())


@tool("hermes_search_tools", "Search the toolbelt by text or tag.", tags=("agent",))
def hermes_search_tools(query: str = "", tag: str = "") -> dict[str, Any]:
    found = agent_mod.toolbelt().search(query, tag)
    return env(f"{len(found)} matching tool(s)", {"tools": found[:60], "total": len(found)})


@tool("hermes_invoke_tool", "Invoke a toolbelt tool by name with JSON arguments.",
      tags=("agent", "mutating"))
def hermes_invoke_tool(name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    import json as _json

    value = agent_mod.toolbelt().invoke(name, arguments or {})
    return env(f"{name} returned",
               {"tool": name, "result": _json.loads(_json.dumps(value, default=str))})


@tool("hermes_plan", "Show the plan Hermes would run for an objective, without executing it.",
      tags=("agent",))
def hermes_plan(objective: str, context: str = "") -> dict[str, Any]:
    plan = agent_mod.plan(objective, context)
    return env(f"plan from {plan['source']} with {len(plan['steps'])} step(s)", plan)


@tool("installed_skills", "List installed skills that Hermes can discover and reuse.",
      tags=("skills", "agent"))
def installed_skills() -> dict[str, Any]:
    found = skills.discoverable()
    return env(f"{len(found)} installed skill(s)",
               {"skills": found, "pins": skills.pin_versions()})
