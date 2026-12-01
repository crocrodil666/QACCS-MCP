"""Skill lifecycle, Discovery Board and benchmark tools."""
from __future__ import annotations

from typing import Any

from .. import bench, discovery, skills, storage
from ..charts import bar_compare
from ..events import EventLog, compare_logs
from ..registry import tool
from . import env


@tool("draft_skill_from_discovery", "Package a reproduced discovery as a skill candidate.",
      tags=("skills", "mutating"))
def draft_skill_from_discovery(discovery_id: str, name: str = "",
                               version: str = "1.0.0") -> dict[str, Any]:
    result = skills.draft_from_discovery(discovery_id, name, version)
    return env(f"drafted {result['skill']}@{result['version']} with "
               f"{len(result['files'])} files", result)


@tool("validate_skill", "Run a skill's tests in an isolated process.", tags=("skills", "validation"))
def validate_skill(name: str, version: str = "") -> dict[str, Any]:
    result = skills.validate(name, version)
    return env(f"{name}: tests {'passed' if result['passed'] else 'failed'}", result,
               ok=result["passed"], warnings=[] if result["passed"]
               else [result["output_tail"][-300:]])


@tool("install_skill", "Install a validated skill into the lab registry.", tags=("skills", "mutating"))
def install_skill(name: str, version: str = "") -> dict[str, Any]:
    result = skills.install(name, version)
    return env(f"installed {result['name']}@{result['version']}", result)


@tool("quarantine_skill", "Quarantine a skill with the exact reason.", tags=("skills", "mutating"))
def quarantine_skill(name: str, reason: str, version: str = "") -> dict[str, Any]:
    return env(f"quarantined {name}", skills.quarantine(name, reason, version))


@tool("rollback_skill", "Roll a skill back to its previous installed version.",
      tags=("skills", "mutating"))
def rollback_skill(name: str) -> dict[str, Any]:
    return env(f"rolled {name} back", skills.rollback(name))


@tool("run_installed_skill", "Invoke an installed skill with a JSON payload.", tags=("skills",))
def run_installed_skill(name: str, payload_json: str = '{"events": []}') -> dict[str, Any]:
    import json as _json

    result = skills.run_installed(name, _json.loads(payload_json))
    return env(f"{name}: {result.get('summary', 'ran')}", {"result": result})


@tool("skill_version_pins", "Pinned skill, model, operator and graph versions.", tags=("skills",))
def skill_version_pins() -> dict[str, Any]:
    return env("current pins", skills.pin_versions())


@tool("record_discovery", "Record or update a Discovery Board entry.", tags=("discovery", "mutating"))
def record_discovery(title: str, hypothesis: str = "", category: str = "general",
                     status: str = "proposed") -> dict[str, Any]:
    rec = discovery.record(title=title, hypothesis=hypothesis, category=category, status=status)
    return env(f"recorded {rec['id']}", {"discovery": rec})


@tool("search_discovery_board", "Search the Discovery Board.", tags=("discovery",))
def search_discovery_board(query: str = "", category: str = "", status: str = "",
                           limit: int = 25) -> dict[str, Any]:
    rows = discovery.search(query, category, status, limit)
    return env(f"{len(rows)} record(s)", {"records": rows})


@tool("get_discovery", "Fetch one Discovery Board record by id.", tags=("discovery",))
def get_discovery(discovery_id: str) -> dict[str, Any]:
    return env(f"record {discovery_id}", {"discovery": discovery.get(discovery_id)})


@tool("link_skill_to_discovery", "Attach a skill to its discovery record.", tags=("discovery",))
def link_skill_to_discovery(discovery_id: str, skill_name: str, skill_version: str = "") -> dict[str, Any]:
    return env("linked", discovery.link_skill(discovery_id, skill_name, skill_version))


@tool("discovery_board_summary", "Counts by status and category on the board.", tags=("discovery",))
def discovery_board_summary() -> dict[str, Any]:
    summary = discovery.summary()
    return env(f"{summary['total']} board record(s)", summary)


@tool("benchmark_arms", "Run arms A-G on matched captures and compare F1.", tags=("bench",))
def benchmark_arms(seeds_json: str = "[42,7,13]") -> dict[str, Any]:
    import json as _json

    result = bench.run_all(seeds=_json.loads(seeds_json))
    labels = list(result["means"].keys())
    chart_obj = bar_compare("Benchmark arms (session F1)", labels,
                            [result["means"][k] for k in labels], "F1", "mean F1",
                            notes=f"best arm: {result['best_arm']}")
    return env(f"best arm {result['best_arm']} with F1 {result['means'][result['best_arm']]}",
               result, chart=chart_obj)


@tool("benchmark_ablations", "Remove feedback, freeze operators, disable fusion, swap Cirq.",
      tags=("bench",))
def benchmark_ablations(seed: int = 42) -> dict[str, Any]:
    result = bench.ablations(seed)
    return env(f"baseline F1 {result['baseline_E']['f1']}; deltas "
               f"{result['deltas_vs_baseline']}", result)


@tool("benchmark_known_answer", "Known-answer case that must be detected.", tags=("bench",))
def benchmark_known_answer() -> dict[str, Any]:
    result = bench.known_answer_case()
    return env(f"known-answer case passed: {result['passed']}", result, ok=result["passed"])


@tool("benchmark_held_out", "Held-out seeds never used for tuning.", tags=("bench",))
def benchmark_held_out(seeds_json: str = "[101,202]") -> dict[str, Any]:
    import json as _json

    result = bench.held_out_case(_json.loads(seeds_json))
    return env(f"held-out best arm: {result['best_arm']}", result)


@tool("benchmark_control", "No-attack captures: every flag is a false positive.", tags=("bench",))
def benchmark_control() -> dict[str, Any]:
    result = bench.no_attack_control()
    return env(f"{result['total_false_positives']} false positive(s) on clean captures",
               result, ok=result["clean"])


@tool("benchmark_full", "Full benchmark report: arms, ablations, control, known answer, held-out.",
      tags=("bench",))
def benchmark_full() -> dict[str, Any]:
    result = bench.full_report()
    return env(f"best arm {result['main']['best_arm']}", result)


@tool("run_event_log", "Typed event stream for a run (deterministic order).", tags=("runs",))
def run_event_log(run_id: str, limit: int = 60) -> dict[str, Any]:
    log = EventLog(run_id)
    events = log.events()
    return env(f"{len(events)} event(s), digest {log.digest()[:16]}",
               {"events": events[:limit], "digest": log.digest()})


@tool("compare_run_replay", "Compare two runs' event streams field by field.", tags=("runs",))
def compare_run_replay(run_a: str, run_b: str) -> dict[str, Any]:
    result = compare_logs(run_a, run_b)
    return env(f"identical: {result['identical']}", result, ok=result["identical"])


@tool("list_runs", "Recent runs with status and seed.", tags=("runs",))
def list_runs(limit: int = 20) -> dict[str, Any]:
    rows = storage.list_runs(limit)
    return env(f"{len(rows)} run(s)", {"runs": rows})


@tool("get_run", "Fetch one run record, including its pins.", tags=("runs",))
def get_run(run_id: str) -> dict[str, Any]:
    record = storage.get_run(run_id)
    if record is None:
        return env(f"run {run_id} not found", {}, ok=False)
    return env(f"run {run_id}: {record['status']}", {"run": record})
