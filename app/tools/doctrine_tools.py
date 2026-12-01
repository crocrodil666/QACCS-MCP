"""Doctrine, fusion-ability, middleware and cryptographic-cycle tools.

These surfaces make the capability charter reachable from the Lab chatbox and from any MCP
client: the verified record (cycles 1-20), the chartered and executable abilities (cycles
21-40), the cross-language middleware, and the 20 cryptographic experiments. Every response
carries the verdicts the validators produced.
"""
from __future__ import annotations

import json
from typing import Any

from .. import crypto_cycles, doctrine, fusion_abilities, middleware
from ..charts import bar_compare
from ..registry import tool
from . import env


@tool("get_doctrine", "The capability doctrine: cycles 1-20 verified, 21-40 chartered, mandates.",
      tags=("doctrine", "policy"))
def get_doctrine() -> dict[str, Any]:
    record = doctrine.summary()
    return env(f"doctrine v{record['doctrine_version']}: {record['verified_count']} verified, "
               f"{record['chartered_count']} chartered, {record['crypto_cycles']} crypto cycles",
               record,
               next_steps=["list_fusion_abilities", "fusion_ability_suite",
                           "crypto_experiment_suite"])


@tool("experiment_log", "The verified 20-cycle record, optionally filtered by domain.",
      tags=("doctrine", "provenance"))
def experiment_log(domain: str = "") -> dict[str, Any]:
    rows = [dict(row) for row in doctrine.VERIFIED_CYCLES]
    if domain:
        rows = [row for row in rows if row["domain"] == domain]
    domains: dict[str, int] = {}
    for row in rows:
        domains[row["domain"]] = domains.get(row["domain"], 0) + 1
    return env(f"{len(rows)} verified cycle(s)" + (f" in {domain}" if domain else ""),
               {"cycles": rows, "domains": domains,
                "all_passed": all(row["result"] == "PASS" for row in rows)})


@tool("list_fusion_abilities", "The 20 chartered fusion abilities with their invariants.",
      tags=("doctrine", "fusion"))
def list_fusion_abilities() -> dict[str, Any]:
    rows = fusion_abilities.catalog()
    return env(f"{len(rows)} chartered fusion abilities",
               {"abilities": rows, "middleware_targets": sorted(middleware.LANGUAGES)})


@tool("run_fusion_ability", "Run one fusion ability by id and return its checks and metrics.",
      tags=("doctrine", "fusion"))
def run_fusion_ability(ability: str, seed: int = 0) -> dict[str, Any]:
    result = fusion_abilities.run(ability, seed)
    failed = [name for name, ok in result["checks"].items() if not ok]
    return env(f"{result['name']}: {'passed' if result['passed'] else 'failed'} "
               f"({len(result['checks']) - len(failed)}/{len(result['checks'])} checks)",
               result, ok=result["passed"], warnings=failed)


@tool("fusion_ability_suite", "Run all 20 chartered abilities and chart their verdicts.",
      tags=("doctrine", "fusion", "bench"))
def fusion_ability_suite(seed: int = 0) -> dict[str, Any]:
    result = fusion_abilities.run_all(seed)
    chart_obj = bar_compare("Fusion abilities 21-40", [str(r["cycle"]) for r in result["rows"]],
                            [1.0 if r["passed"] else 0.0 for r in result["rows"]],
                            "pass", "verdict",
                            notes=f"{result['passed']}/{result['total']} passed their invariants")
    return env(result["summary"], result, chart=chart_obj, ok=result["all_passed"],
               warnings=[f"ability {r['ability']} failed" for r in result["rows"]
                         if not r["passed"]])


@tool("middleware_languages", "Operator IR version, ops and which language runtimes exist here.",
      tags=("middleware", "interop"))
def middleware_languages() -> dict[str, Any]:
    status = middleware.runtime_status()
    available = [lang for lang, row in status.items() if row["available"]]
    return env(f"IR {middleware.IR_VERSION}: {len(status)} targets, runtimes present: "
               f"{', '.join(available) or 'none'}",
               {"ir_version": middleware.IR_VERSION, "ops": middleware.OPS,
                "languages": status, "standard_ir": middleware.standard_ir(),
                "executes_here": [lang for lang, row in middleware.LANGUAGES.items()
                                  if row["executed"]]})


@tool("middleware_compile", "Compile the operator IR to one language and validate the source.",
      tags=("middleware", "interop"))
def middleware_compile(language: str = "python", ir_json: str = "") -> dict[str, Any]:
    ir = json.loads(ir_json) if ir_json.strip() else middleware.standard_ir()
    source = middleware.compile_ir(ir, language)
    validation = middleware.validate_source(language, source)
    return env(f"{language}: {validation['lines']} lines, validation "
               f"{'ok' if validation['ok'] else 'failed'}",
               {"language": language, "source": source, "validation": validation, "ir": ir},
               ok=validation["ok"],
               warnings=[] if validation["ok"] else [f"failed: {validation['checks']}"])


@tool("middleware_conformance", "Execute a target where possible and compare to the reference.",
      tags=("middleware", "validation"))
def middleware_conformance(language: str = "javascript", ir_json: str = "",
                           values_json: str = "") -> dict[str, Any]:
    ir = json.loads(ir_json) if ir_json.strip() else middleware.standard_ir()
    values = (json.loads(values_json) if values_json.strip()
              else [-0.2, 0.0, 0.34, 0.5, 0.87, 1.4])
    result = middleware.conformance(language, ir, [float(v) for v in values])
    mode = result["mode"]
    note = (", values agree" if result["agreement"] else
            "" if mode != "executed" else ", values differ")
    return env(f"{language}: {mode}{note}", result, ok=result["agreement"],
               warnings=[] if result["agreement"] else [result["error"] or mode])


@tool("crypto_experiment", "Run one cryptographic experiment cycle by number (1-20).",
      tags=("crypto", "experiment"))
def crypto_experiment(cycle: int = 1, seed: int = 0) -> dict[str, Any]:
    result = crypto_cycles.run(cycle, seed)
    failed = [name for name, ok in result["checks"].items() if not ok]
    verdict = "passed" if result["passed"] else "failed"
    return env(f"cycle {result['cycle']} - {result['name']}: {verdict} "
               f"({result['metric']}={result['value']} {result['comparator']} "
               f"{result['threshold']})",
               result, ok=result["passed"], warnings=failed)


@tool("crypto_experiment_suite", "Run all 20 cryptographic cycles and chart the verdicts.",
      tags=("crypto", "experiment", "bench"))
def crypto_experiment_suite(seed: int = 0) -> dict[str, Any]:
    result = crypto_cycles.run_all(seed)
    chart_obj = bar_compare("Cryptographic cycles 1-20",
                            [str(row["cycle"]) for row in result["rows"]],
                            [1.0 if row["passed"] else 0.0 for row in result["rows"]],
                            "pass", "verdict", notes=result["summary"])
    return env(result["summary"], result, chart=chart_obj, ok=result["all_passed"],
               warnings=[f"cycle {row['cycle']} ({row['name']}) failed" for row in result["rows"]
                         if not row["passed"]],
               next_steps=["crypto_experiment with a cycle number for the full payload"])

