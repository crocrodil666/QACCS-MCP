"""Hermes agent: the toolbelt, the planner and the execution loop.

The toolbelt exposes every engine operation as a named, tagged tool so an agent can
search it and reuse verified skills. Models propose plans; deterministic validators
decide pass/fail. With no model configured the planner falls back to a fixed,
documented routing table and says so.
"""
from __future__ import annotations

import inspect
import json
import re
from functools import partial
from typing import Any, Callable

from . import (bench, crypto_cycles, discovery, doctrine, fusion, fusion_abilities, interop,
               middleware, quantum, skills, storage, venice)
from .cyber import artifacts, fixtures, matrix, review, telemetry
from .cyber.rules import RULES, RULES_BY_ID
from .graph import OPERATORS, apply_proposal, dynamic_graph, run_graph
from .models import AgentState


class Toolbelt:
    """Named tools with tags, a mutating flag and a search index."""

    def __init__(self) -> None:
        self.tools: dict[str, dict[str, Any]] = {}

    def add(self, name: str, fn: Callable[..., Any], tags: tuple[str, ...] = (),
            mutating: bool = False, description: str = "") -> None:
        tags = tuple(tags)
        self.tools[name] = {"fn": fn, "tags": tags,
                            "mutating": bool(mutating or "mutating" in tags),
                            "description": description or (fn.__doc__ or "").strip()[:160]}

    def names(self) -> list[str]:
        return sorted(self.tools)

    def search(self, query: str = "", tag: str = "") -> list[dict[str, Any]]:
        q = query.lower().strip()
        out = []
        for name, meta in sorted(self.tools.items()):
            hay = f"{name} {' '.join(meta['tags'])} {meta['description']}".lower()
            if (not q or q in hay) and (not tag or tag in meta["tags"]):
                out.append({"name": name, "tags": list(meta["tags"]),
                            "mutating": meta["mutating"], "description": meta["description"]})
        return out

    def invoke(self, name: str, args: dict[str, Any] | None = None) -> Any:
        meta = self.tools.get(name)
        if meta is None:
            raise ValueError(f"unknown tool '{name}'; use search_tools to find one")
        fn = meta["fn"]
        given = dict(args or {})
        params = inspect.signature(fn).parameters
        unknown = sorted(k for k in given if k not in params)
        if unknown:
            raise ValueError(f"{name} does not accept {unknown}; allowed: "
                             f"{sorted(params)[:12]}")
        for key, value in list(given.items()):
            want = params[key].annotation
            if want in (int, float) and isinstance(value, str):
                given[key] = want(float(value)) if want is int else float(value)
            elif want is bool and isinstance(value, str):
                given[key] = value.strip().lower() in {"1", "true", "yes", "on"}
        return fn(**given)

    def counts(self) -> dict[str, Any]:
        tags: dict[str, int] = {}
        for meta in self.tools.values():
            for tag in meta["tags"]:
                tags[tag] = tags.get(tag, 0) + 1
        return {"total": len(self.tools),
                "mutating": sum(1 for m in self.tools.values() if m["mutating"]),
                "read_only": sum(1 for m in self.tools.values() if not m["mutating"]),
                "tags": dict(sorted(tags.items()))}


def _rule_tool(rule_id: str, source: str) -> dict[str, Any]:
    """Run exactly one review rule against a source string."""
    rule = RULES_BY_ID[rule_id]
    hits = [{"line": source.count("\n", 0, m.start()) + 1, "match": m.group(0)[:60]}
            for m in rule.regex().finditer(source)]
    return {"rule": rule_id, "language": rule.language, "severity": rule.severity,
            "hits": hits, "clean": not hits, "remediation": rule.remediation}


def _artifact_probe(name: str, data_hex: str) -> dict[str, Any]:
    return {"name": name, **artifacts.inspect_bytes(bytes.fromhex(data_hex), name)}


def build(include_mcp: bool = True) -> Toolbelt:
    """Compose the toolbelt from every engine capability plus the MCP surface."""
    tb = Toolbelt()
    for rule in RULES:
        tb.add(f"rule.{rule.id}", partial(_rule_tool, rule.id), ("review", rule.language),
               description=f"{rule.severity}: {rule.title}")
    tb.add("review.source", review.review, ("review",))
    tb.add("review.patch", review.review_and_patch, ("review", "mutating"))
    tb.add("review.remediate", review.remediate, ("review", "mutating"))
    tb.add("review.known_answer", fixtures.known_answer_check, ("review", "fixtures"))
    tb.add("review.probe", review.defensive_probe, ("review", "validation"))

    tb.add("telemetry.generate", telemetry.generate_capture, ("telemetry", "fixtures"))
    tb.add("telemetry.normalize", telemetry.normalize, ("telemetry",))
    tb.add("telemetry.correlate", telemetry.correlate, ("telemetry",))
    tb.add("telemetry.detect", telemetry.detect, ("telemetry", "detection"))
    tb.add("telemetry.score", telemetry.score, ("telemetry", "scoring"))
    tb.add("telemetry.analyze", telemetry.analyze, ("telemetry", "detection"))
    tb.add("telemetry.seeded_pattern", telemetry.detect_seeded_pattern, ("telemetry", "detection"))

    tb.add("artifact.inspect", artifacts.inspect_bytes, ("artifact",))
    tb.add("artifact.inspect_file", artifacts.inspect_file, ("artifact", "filesystem"))
    for kind in ("elf", "pe", "zip", "png", "pdf", "gzip"):
        tb.add(f"artifact.probe.{kind}", partial(_artifact_probe, f"probe.{kind}"),
               ("artifact", "probe"), description=f"inspect {kind} magic handling")
    tb.add("artifact.signature", artifacts.make_signature, ("artifact", "signature"))
    tb.add("artifact.match", artifacts.match_signature, ("artifact", "signature"))
    tb.add("artifact.false_positive_rate", artifacts.false_positive_rate,
           ("artifact", "signature"))
    tb.add("artifact.similarity", artifacts.structural_similarity, ("artifact",))
    tb.add("artifact.signature_benchmark", artifacts.signature_benchmark, ("artifact", "bench"))
    tb.add("artifact.corpus", artifacts.synthetic_corpus, ("artifact", "fixtures"))

    tb.add("graph.run", run_graph, ("graph",))
    tb.add("graph.dynamic", dynamic_graph, ("graph", "author"))
    tb.add("graph.propose", apply_proposal, ("graph", "author", "mutating"))
    tb.add("graph.operators", OPERATORS.versions, ("graph",))
    tb.add("graph.versions", storage.list_graph_versions, ("graph", "provenance"))

    tb.add("fusion.states", fusion.fuse_states, ("fusion",))
    tb.add("fusion.operators", fusion.fuse_operators, ("fusion", "mutating"))
    tb.add("fusion.graphs", fusion.fuse_graphs, ("fusion",))
    tb.add("fusion.coupled", fusion.run_coupled, ("fusion",))
    tb.add("fusion.shared", fusion.run_shared, ("fusion",))
    tb.add("fusion.independent", fusion.run_independent, ("fusion",))
    tb.add("fusion.compare", fusion.compare_modes, ("fusion", "bench"))

    tb.add("doctrine.summary", doctrine.summary, ("doctrine", "policy"))
    tb.add("doctrine.header", doctrine.prompt_header, ("doctrine", "prompt"))
    for aid in fusion_abilities.ABILITIES:
        tb.add(f"ability.{aid}", partial(fusion_abilities.run, aid), ("ability", "fusion"),
               description=fusion_abilities.ABILITIES[aid]["name"])
    tb.add("ability.suite", fusion_abilities.run_all, ("ability", "fusion", "bench"))
    tb.add("ability.catalog", fusion_abilities.catalog, ("ability", "fusion"))
    tb.add("middleware.runtimes", middleware.runtime_status, ("middleware", "interop"))
    tb.add("middleware.reference", middleware.reference, ("middleware",))
    tb.add("middleware.conformance", middleware.conformance, ("middleware", "validation"))
    tb.add("middleware.matrix", middleware.matrix, ("middleware", "interop", "bench"))
    tb.add("crypto.cycle", crypto_cycles.run, ("crypto", "experiment"))
    tb.add("crypto.suite", crypto_cycles.run_all, ("crypto", "experiment", "bench"))
    tb.add("crypto.catalog", crypto_cycles.catalog, ("crypto", "experiment"))

    tb.add("quantum.superposition", quantum.superposition, ("quantum",))
    tb.add("quantum.entanglement", quantum.entanglement_witness, ("quantum",))
    tb.add("quantum.teleportation", quantum.teleportation, ("quantum",))
    tb.add("quantum.noise_sweep", quantum.noise_sweep, ("quantum",))
    tb.add("quantum.run_all", quantum.run_all, ("quantum",))
    tb.add("matrix.compare", matrix.compare, ("quantum", "matrix"))
    tb.add("matrix.classical", matrix.classical_recover, ("matrix",))
    tb.add("matrix.cirq", matrix.cirq_recover, ("matrix", "quantum"))
    tb.add("matrix.fixture", matrix.make_fixture, ("matrix", "fixtures"))

    tb.add("interop.matrix", interop.interop_matrix, ("interop",))
    tb.add("interop.python", interop.run_python, ("interop",))
    tb.add("interop.javascript", interop.run_javascript, ("interop",))
    tb.add("interop.rust", interop.run_rust, ("interop",))
    tb.add("interop.timeout_check", interop.check_timeout, ("interop", "validation"))
    tb.add("interop.dependency_check", interop.check_dependency_failure,
           ("interop", "validation"))
    tb.add("interop.rust_status", interop.rust_status, ("interop",))

    tb.add("skill.draft", skills.draft_from_discovery, ("skills", "mutating"))
    tb.add("skill.validate", skills.validate, ("skills", "validation"))
    tb.add("skill.install", skills.install, ("skills", "mutating"))
    tb.add("skill.quarantine", skills.quarantine, ("skills", "mutating"))
    tb.add("skill.rollback", skills.rollback, ("skills", "mutating"))
    tb.add("skill.run", skills.run_installed, ("skills",))
    tb.add("skill.list", skills.discoverable, ("skills",))
    tb.add("skill.pins", skills.pin_versions, ("skills", "provenance"))

    tb.add("discovery.record", discovery.record, ("discovery", "mutating"))
    tb.add("discovery.search", discovery.search, ("discovery",))
    tb.add("discovery.get", discovery.get, ("discovery",))
    tb.add("discovery.link_skill", discovery.link_skill, ("discovery", "mutating"))
    tb.add("discovery.mark_reproduced", discovery.mark_reproduced, ("discovery", "mutating"))
    tb.add("discovery.summary", discovery.summary, ("discovery",))

    tb.add("bench.run", bench.run_all, ("bench",))
    tb.add("bench.ablations", bench.ablations, ("bench",))
    tb.add("bench.known_answer", bench.known_answer_case, ("bench", "validation"))
    tb.add("bench.held_out", bench.held_out_case, ("bench", "validation"))
    tb.add("bench.no_attack", bench.no_attack_control, ("bench", "validation"))
    tb.add("bench.full", bench.full_report, ("bench",))

    tb.add("model.status", venice.status, ("models",))
    tb.add("model.list", venice.list_models, ("models",))
    tb.add("model.propose", venice.propose, ("models", "model"))
    tb.add("model.critique", venice.critique, ("models", "model"))
    tb.add("model.captain", venice.captain_reply, ("models", "model"))
    tb.add("model.swap_roles", venice.swap_roles, ("models", "mutating"))

    if include_mcp:
        from . import tools  # noqa: F401  (import registers the MCP surface)
        from .registry import TOOLS

        for tool_name, tool in TOOLS.items():
            tb.add(f"mcp.{tool_name}", tool.fn, ("mcp", *tool.tags),
                   description=tool.description[:160])
    return tb


TOOLBELT: Toolbelt | None = None


def toolbelt() -> Toolbelt:
    global TOOLBELT
    if TOOLBELT is None:
        TOOLBELT = build()
    return TOOLBELT


ROUTES: list[tuple[tuple[str, ...], list[tuple[str, dict[str, Any]]]]] = [
    (("telemetry", "cloud", "log", "session", "anomal"),
     [("telemetry.seeded_pattern", {"seed": 42}), ("telemetry.analyze", {"seed": 42})]),
    (("code", "review", "python", "javascript", "rust", "vulnerab"),
     [("review.known_answer", {}),
      ("review.source", {"source": "eval(user_input)", "language": "python"})]),
    (("artifact", "file", "signature", "byte", "binary"),
     [("artifact.signature_benchmark", {}), ("artifact.corpus", {})]),
    (("quantum", "cirq", "entangle", "teleport", "superposition"),
     [("quantum.run_all", {"seed": 7}),
      ("matrix.compare", {"seeds": [3], "noises": [0.0, 0.35]})]),
    (("skill", "install", "discovery", "board"),
     [("discovery.summary", {}), ("skill.list", {})]),
    (("crypto", "cipher", "cryptograph", "hmac", "aes", "signature", "oracle", "nonce"),
     [("crypto.suite", {}), ("mcp.crypto_experiment", {"cycle": 10})]),
    (("doctrine", "ability", "capabilit", "charter", "cycle"),
     [("mcp.get_doctrine", {}), ("ability.suite", {})]),
    (("middleware", "language", "typescript", "golang", "lua", "compile", "cross-language"),
     [("mcp.middleware_languages", {}),
      ("mcp.middleware_conformance", {"language": "javascript"})]),
    (("bench", "compare", "arm", "ablation", "fusion"),
     [("bench.run", {"seeds": [42]}), ("bench.ablations", {"seed": 42})]),
]

OFFLINE_PLAN_NOTE = ("deterministic routing table; no model call was made "
                     "(VENICE_API_KEY absent or ALLOW_LIVE_MODELS=false)")


TARGETED_KEYWORDS = ("vault", "arb", "redeem", "staleness", "stale", "exploit",
                     "drain", "oracle", "harvest", "liquidat")
ADDR_RE = re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b")


def _offline_steps(objective: str) -> list[dict[str, Any]]:
    low = objective.lower()
    if any(k in low for k in TARGETED_KEYWORDS):
        hits = ADDR_RE.findall(objective)
        if hits:
            try:
                from . import hivemind
                known = {str(r.get("program", "")) for r in hivemind.scan()[0].values()}
            except Exception:
                known = set()
            target = next((h for h in hits if h in known), hits[-1])
            return [{"tool": "mcp.mission_run", "args": {"target": target, "chain": "solana"}},
                    {"tool": "mcp.target_list", "args": {"status": "active"}}]
    for keywords, steps in ROUTES:
        if any(k in low for k in keywords):
            return [{"tool": t, "args": dict(a)} for t, a in steps]
    return [{"tool": "discovery.summary", "args": {}},
            {"tool": "bench.known_answer", "args": {}}]


def _validate_steps(steps: list[dict[str, Any]]) -> list[str]:
    """Reject a proposed plan whose tools do not exist. Never guess a tool."""
    tb = toolbelt()
    problems: list[str] = []
    for step in steps:
        name = str(step.get("tool", ""))
        if tb.tools.get(name) is None:
            problems.append(f"unknown tool {name!r}")
    return problems


def _sanitize_steps(steps: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Drop arguments a tool signature does not take instead of killing the plan.

    A model that names a valid tool but one extra kwarg used to send the whole
    plan to the fixed fallback. Unknown keys are now stripped and reported.
    """
    tb = toolbelt()
    clean, dropped = [], []
    for step in steps:
        name = str(step.get("tool", ""))
        meta = tb.tools.get(name)
        args = dict(step.get("args") or {})
        if meta is not None:
            allowed = set(inspect.signature(meta["fn"]).parameters)
            bad = sorted(k for k in args if k not in allowed)
            if bad:
                dropped.append(f"{name}: {bad}")
                args = {k: v for k, v in args.items() if k in allowed}
        clean.append({"tool": name, "args": args})
    return clean, dropped


def plan(objective: str, context: str = "") -> dict[str, Any]:
    """Produce a plan. The model may propose; unknown tools are rejected, not guessed."""
    if not objective.strip():
        raise ValueError("objective must not be empty")
    tb = toolbelt()
    if venice.configured():
        available = ", ".join(tb.names()[:60])
        prompt = (f"{doctrine.prompt_header()}\n\nObjective: {objective}\nContext: {context}\n"
                  "Choose up to 4 tools from this list and reply with JSON "
                  '{"steps":[{"tool":"name","args":{}}],"rationale":"..."}.\n'
                  f"Tools: {available}")
        reply = venice.propose(prompt, max_tokens=600)
        if reply.get("ok"):
            try:
                text = reply["text"]
                parsed = json.loads(text[text.find("{"):text.rfind("}") + 1])
                steps = parsed.get("steps") or []
                steps, dropped = _sanitize_steps(steps)
                problems = _validate_steps(steps)
                if steps and not problems:
                    return {"source": "model", "model": reply.get("model"), "steps": steps,
                            "dropped_args": dropped,
                            "rationale": parsed.get("rationale", ""), "objective": objective}
                return {"source": "fallback",
                        "reason": f"model plan rejected: {problems[:3]}",
                        "rejected_steps": steps[:6],
                        "steps": _offline_steps(objective), "objective": objective}
            except Exception as exc:
                return {"source": "fallback", "reason": f"unparsable plan: {exc}",
                        "steps": _offline_steps(objective), "objective": objective}
        return {"source": "fallback",
                "reason": f"model outcome: {reply.get('outcome')} {reply.get('error', '')}".strip(),
                "steps": _offline_steps(objective), "objective": objective}
    return {"source": "offline", "reason": OFFLINE_PLAN_NOTE,
            "steps": _offline_steps(objective), "objective": objective}


def execute_plan(plan_obj: dict[str, Any], run_id: str = "") -> dict[str, Any]:
    """Run each step through the toolbelt; failures are recorded, never hidden."""
    from .events import EventLog, new_run_id

    run = run_id or new_run_id("plan")
    log = EventLog(run)
    log.emit("run.start", "hermes", {"objective": plan_obj.get("objective", ""),
                                     "source": plan_obj.get("source", "")})
    results, failures = [], []
    for i, step in enumerate(plan_obj.get("steps", []), start=1):
        name, args = step.get("tool", ""), step.get("args") or {}
        try:
            value = toolbelt().invoke(name, args)
            results.append({"step": i, "tool": name, "ok": True,
                            "preview": json.dumps(value, default=str)[:400]})
            log.emit("validation", f"step:{i}", {"tool": name, "ok": True})
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"[:300]
            failures.append({"step": i, "tool": name, "error": message})
            results.append({"step": i, "tool": name, "ok": False, "error": message})
            log.emit("error", f"step:{i}", {"tool": name, "error": message})
    log.emit("run.end", "hermes", {"steps": len(results), "failures": len(failures)})
    storage.upsert_run({"run_id": run, "name": "hermes-plan",
                        "status": "succeeded" if not failures else "failed",
                        "params": {"objective": plan_obj.get("objective", "")},
                        "result": {"steps": results, "failures": failures},
                        "pins": skills.pin_versions()})
    return {"run_id": run, "steps": results, "failures": failures, "events": log.count(),
            "plan_source": plan_obj.get("source"),
            "objective": plan_obj.get("objective", "")}


def run(objective: str, context: str = "", run_id: str = "") -> dict[str, Any]:
    """Plan then execute. Returns the plan, the step results and every failure."""
    plan_obj = plan(objective, context)
    return {"plan": plan_obj, **execute_plan(plan_obj, run_id=run_id)}


def status() -> dict[str, Any]:
    tb = toolbelt()
    return {"tools": tb.counts(), "models": venice.status(),
            "skills": skills.discoverable(), "boards": discovery.summary(),
            "doctrine": {"version": doctrine.DOCTRINE_VERSION,
                         "verified_cycles": doctrine.CYCLES_VERIFIED,
                         "chartered_abilities": len(fusion_abilities.ABILITIES),
                         "crypto_cycles": len(crypto_cycles.CYCLES)},
            "middleware_targets": sorted(middleware.LANGUAGES)}
