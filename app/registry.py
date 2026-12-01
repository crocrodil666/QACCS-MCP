"""Typed MCP tool registry.

Tool inputs are declared with ordinary Python annotations; the registry derives
JSON Schema from them, coerces arguments with pydantic, runs the tool and
normalises the result into a ToolEnvelope.
"""
from __future__ import annotations

import inspect
import time
import traceback
from dataclasses import dataclass, field
from typing import Any, Callable

from pydantic import TypeAdapter, ValidationError

from .config import (MODEL_ROLES, PUBLISHER, SERVER_NAME, SERVER_TITLE,
                     SERVER_VERSION, SETTINGS)
from .models import ToolEnvelope


@dataclass
class Tool:
    name: str
    description: str
    fn: Callable[..., Any]
    schema: dict[str, Any]
    tags: tuple[str, ...] = field(default_factory=tuple)


TOOLS: dict[str, Tool] = {}


def _annotation_schema(annotation: Any) -> dict[str, Any]:
    if annotation is inspect.Parameter.empty:
        return {"type": "string"}
    try:
        schema = TypeAdapter(annotation).json_schema()
    except Exception:
        return {"type": "string"}
    schema.pop("title", None)
    defs = schema.pop("$defs", None)
    if defs:
        ref = schema.get("$ref", "")
        name = ref.rsplit("/", 1)[-1] if ref else ""
        if name and name in defs:
            merged = dict(defs[name])
            merged.pop("title", None)
            schema = merged
    return schema


def _build_schema(fn: Callable[..., Any]) -> dict[str, Any]:
    sig = inspect.signature(fn)
    props: dict[str, Any] = {}
    required: list[str] = []
    for name, p in sig.parameters.items():
        if name in {"self", "cls"}:
            continue
        s = _annotation_schema(p.annotation)
        if p.default is not inspect.Parameter.empty:
            s = {**s, "default": p.default}
        else:
            required.append(name)
        props[name] = s
    return {"type": "object", "properties": props, "required": required,
            "additionalProperties": False}


def tool(name: str, description: str,
         tags: tuple[str, ...] = ()) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
        if name in TOOLS:
            raise RuntimeError(f"duplicate tool name: {name}")
        TOOLS[name] = Tool(name=name, description=" ".join(description.split()),
                           fn=fn, schema=_build_schema(fn), tags=tags)
        return fn

    return deco


def list_tools() -> list[dict[str, Any]]:
    return [{"name": t.name, "description": t.description, "inputSchema": t.schema}
            for t in TOOLS.values()]


def tool_names() -> list[str]:
    return list(TOOLS)


def tool_catalog() -> list[dict[str, Any]]:
    return [{"name": t.name, "description": t.description, "tags": list(t.tags)}
            for t in TOOLS.values()]


def tag_counts() -> dict[str, int]:
    out: dict[str, int] = {}
    for t in TOOLS.values():
        for tag in t.tags:
            out[tag] = out.get(tag, 0) + 1
    return dict(sorted(out.items()))

def _coerce_arguments(tool_obj: Tool, args: dict[str, Any]) -> dict[str, Any]:
    sig = inspect.signature(tool_obj.fn)
    clean: dict[str, Any] = {}
    unknown = [k for k in args if k not in sig.parameters]
    if unknown:
        raise ValueError(f"unknown argument(s) for {tool_obj.name}: {', '.join(sorted(unknown))}")
    for pname, p in sig.parameters.items():
        if pname not in args:
            if p.default is inspect.Parameter.empty:
                raise ValueError(f"missing required argument '{pname}'")
            continue
        if p.annotation is inspect.Parameter.empty:
            clean[pname] = args[pname]
            continue
        try:
            clean[pname] = TypeAdapter(p.annotation).validate_python(args[pname])
        except ValidationError as exc:
            raise ValueError(f"invalid argument '{pname}': {exc.errors()[0].get('msg', 'invalid')}") from exc
    return clean


def call_tool(name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    tool_obj = TOOLS.get(name)
    if tool_obj is None:
        return ToolEnvelope(ok=False, tool=name, summary=f"Unknown tool: {name}",
                            warnings=["Call tools/list to see the available tools."]).model_dump()
    try:
        kwargs = _coerce_arguments(tool_obj, args or {})
    except ValueError as exc:
        return ToolEnvelope(ok=False, tool=name, summary=str(exc),
                            warnings=["Arguments were rejected before execution."]).model_dump()
    try:
        raw = tool_obj.fn(**kwargs)
        env = raw if isinstance(raw, ToolEnvelope) else ToolEnvelope.model_validate(raw)
    except Exception as exc:  # never leak a stack trace or a secret to the client
        last = traceback.format_exc().strip().splitlines()[-1]
        return ToolEnvelope(
            ok=False, tool=name,
            summary=f"{name} failed: {type(exc).__name__}: {str(exc)[:300]}",
            warnings=[last[:300], "No result was recorded for this call."],
            metrics={"runtime_s": round(time.perf_counter() - started, 4)},
        ).model_dump()
    env.tool = name
    env.metrics.setdefault("runtime_s", round(time.perf_counter() - started, 4))
    return env.model_dump()


def server_instructions() -> str:
    live = "live Venice models" if SETTINGS.models_configured else "deterministic offline mode"
    return (
        f"{SERVER_TITLE} ({SERVER_NAME} v{SERVER_VERSION}) by {PUBLISHER}. A defensive cybersecurity "
        "research lab for agent-algorithm fusion, dynamic graph construction, Cirq experiments, "
        "generated-code review, local artifact analysis, offline telemetry triage and reproducible "
        "skill discovery. "
        "Capability doctrine: cycles 1-20 are verified by deterministic validators, cycles 21-40 are "
        "chartered and executable (fusion abilities), and 20 cryptographic experiment cycles are "
        "runnable. The capability space is treated as limitless and largely unexplored: invent new "
        "computations, fusion laws and cross-language middleware, but never report a result a "
        "validator did not produce. "
        f"Roles: proposer={MODEL_ROLES['proposer']}, critic={MODEL_ROLES['critic']}, "
        f"captain={MODEL_ROLES['captain']} ({live}). "
        "Deterministic validators and held-out fixtures decide pass/fail - never a model. "
        "Every finding can be reproduced, installed as a versioned skill and linked to the Discovery "
        "Board. Defensive use only: analyze code and fixtures you own."
    )
