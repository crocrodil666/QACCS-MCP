"""End-to-end demonstration for QAC Cybersecurity.

Steps, each recorded with its real output:

1. detect a seeded pattern in synthetic cloud telemetry
2. compare the seven benchmark arms (plus control and ablations)
3. reproduce the finding in a second, independent process
4. install the verified finding as a skill in the lab registry
5. invoke the installed skill from a fresh process
6. prove the skill and its Discovery Board record survive a restart

Writes evidence/e2e_report.json. Exit code is 0 only if every step passed.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import agent, bench, discovery, skills, storage  # noqa: E402
from app.config import MODEL_ROLES  # noqa: E402
from app.cyber import telemetry  # noqa: E402

EVIDENCE = ROOT / "evidence"
MARKER = "@@QACCS@@"
SKILL_NAME = "cloud-read-burst-detector"


def _clean_env() -> dict[str, str]:
    keep = {"PATH", "SYSTEMROOT", "TEMP", "TMP", "COMSPEC", "PATHEXT", "LANG",
            "PYTHONIOENCODING"}
    env = {k: v for k, v in os.environ.items() if k in keep}
    env["PYTHONIOENCODING"] = "utf-8"
    env["DATA_DIR"] = str(storage.SETTINGS.data_dir)
    return env


def child(code: str) -> dict[str, Any]:
    """Run code in a fresh process and parse the marked JSON line it prints."""
    body = ("import json, sys\n"
            f"sys.path.insert(0, r'{ROOT}')\n"
            f"{code}\nprint('{MARKER}' + json.dumps(__out__))\n")
    proc = subprocess.run([sys.executable, "-c", body], capture_output=True, text=True,
                          cwd=str(ROOT), env=_clean_env(), timeout=900)
    for line in (proc.stdout or "").splitlines():
        if line.startswith(MARKER):
            return {"ok": True, "data": json.loads(line[len(MARKER):])}
    return {"ok": False, "returncode": proc.returncode,
            "error": (proc.stderr or proc.stdout or "")[-800:]}


def main() -> int:
    EVIDENCE.mkdir(exist_ok=True)
    report: dict[str, Any] = {"steps": [], "failures": []}

    def step(name: str, payload: dict[str, Any], passed: bool, detail: str = "") -> None:
        report["steps"].append({"step": name, "passed": bool(passed), "detail": detail,
                                "payload": payload})
        if not passed:
            report["failures"].append({"step": name, "detail": detail})
        print(f"[{'PASS' if passed else 'FAIL'}] {name}: {detail}")

    # ---------------------------------------------------------------- step 1
    detection = telemetry.detect_seeded_pattern(seed=42)
    step("1. detect seeded telemetry pattern", detection, detection["pattern_found"],
         f"{detection['findings']} finding(s), precision {detection['precision']}, "
         f"recall {detection['recall']}")

    # ---------------------------------------------------------------- step 2
    arms = bench.run_all(seeds=[42, 7, 13])
    ablation = bench.ablations(42)
    control = bench.no_attack_control()
    step("2. compare seven benchmark arms", {"means": arms["means"], "best": arms["best_arm"]},
         bool(arms["means"]),
         f"best {arms['best_arm']} F1 {arms['means'][arms['best_arm']]}; "
         f"control clean: {control['clean']}")
    return _rest(report, step, detection, arms, ablation, control)


def _rest(report: dict[str, Any], step: Any, detection: dict[str, Any],
          arms: dict[str, Any], ablation: dict[str, Any], control: dict[str, Any]) -> int:
    # ---------------------------------------------------------------- step 3
    repro = child(
        "from app.cyber import telemetry as t\n"
        "r1 = t.detect_seeded_pattern(seed=42)\n"
        "r2 = t.detect_seeded_pattern(seed=42)\n"
        "__out__ = {'findings': r1['findings'], 'ids': r1['critical_or_high'],\n"
        "           'stable_across_calls': r1 == r2, 'recall': r1['recall'],\n"
        "           'pid': __import__('os').getpid()}\n")
    same_ids = bool(repro.get("ok") and repro["data"]["ids"] == detection["critical_or_high"])
    step("3. independent reproduction (separate process)", repro,
         bool(repro.get("ok") and same_ids and repro["data"]["stable_across_calls"]),
         f"pid {repro.get('data', {}).get('pid')}, identical finding ids: {same_ids}")

    record = discovery.record(
        title="Read burst on one bucket from one address precedes exfiltration",
        hypothesis=("Three or more s3:GetObject calls on a single bucket from a single source "
                    "address, followed by large egress, indicates collection then exfiltration"),
        category="telemetry", status="reproduced",
        measurements={"rule": {"kind": "read_burst", "action": "s3:GetObject", "min_count": 3},
                      "detection": detection, "benchmark_means": arms["means"],
                      "ablation_deltas": ablation["deltas_vs_baseline"],
                      "control_clean": control["clean"]},
        seeds=[42, 7, 13], model_ids=dict(MODEL_ROLES),
        reproduction=["python scripts/e2e_demo.py",
                      "python -c \"from app.cyber import telemetry; "
                      "print(telemetry.detect_seeded_pattern(42))\""],
        tags=["telemetry", "detection", "exfiltration"])
    step("4a. record discovery on the board", {"id": record["id"]}, True,
         f"board record {record['id']} status {record['status']}")

    drafted = skills.draft_from_discovery(record["id"], name=SKILL_NAME, version="1.0.0")
    validated = skills.validate(drafted["skill"], drafted["version"])
    step("4b. draft and validate the skill",
         {"skill": drafted["skill"], "version": drafted["version"], "files": drafted["files"]},
         validated["passed"],
         f"{drafted['skill']}@{drafted['version']} tests passed: {validated['passed']}")
    installed = skills.install(drafted["skill"], drafted["version"])
    discovery.link_skill(record["id"], installed["name"], installed["version"])
    step("4c. install the skill and link it to the discovery", installed,
         installed["status"] == "installed",
         f"installed {installed['name']}@{installed['version']}")
    return _finish(report, step, detection, arms, ablation, control, record, installed)


def _finish(report: dict[str, Any], step: Any, detection: dict[str, Any],
            arms: dict[str, Any], ablation: dict[str, Any], control: dict[str, Any],
            record: dict[str, Any], installed: dict[str, Any]) -> int:
    # ---------------------------------------------------------------- step 5
    fresh = child(
        "from app import skills\n"
        "payload = {'events': [{'action': 's3:GetObject', 'src_ip': '203.0.113.7',\n"
        "                        'resource': 'prod-billing'} for _ in range(3)]}\n"
        "__out__ = skills.run_installed(%r, payload)\n" % SKILL_NAME)
    hits = fresh.get("data", {}).get("data", {})
    flagged = bool(fresh.get("ok") and hits.get("flagged"))
    step("5. invoke the installed skill from a fresh process", fresh, flagged,
         f"flagged={flagged}, hits={hits.get('hits')}")

    # ---------------------------------------------------------------- step 6
    storage.close()  # drop the in-process connection: the next read must come from disk
    restart = child(
        "from app import skills, storage\n"
        "board = [d for d in storage.search_discoveries(limit=200) if d['id'] == %r]\n"
        "sk = storage.get_skill(%r)\n"
        "__out__ = {'board_record': bool(board),\n"
        "           'board_status': board[0]['status'] if board else '',\n"
        "           'skill_installed': bool(sk and sk['status'] == 'installed'),\n"
        "           'skill_path_exists': bool(sk and __import__('pathlib').Path(sk['path']).exists()),\n"
        "           'linked': board[0]['skill'] if board else '',\n"
        "           'installed_skills': skills.discoverable(),\n"
        "           'db': str(storage.SETTINGS.db_path)}\n" % (record["id"], SKILL_NAME))
    data = restart.get("data", {})
    persisted = bool(restart.get("ok") and data.get("board_record")
                     and data.get("skill_installed") and data.get("skill_path_exists")
                     and data.get("linked"))
    step("6. skill and board record survive restart", restart, persisted,
         f"board={data.get('board_status')} skill_installed={data.get('skill_installed')} "
         f"linked={data.get('linked')}")

    # ---------------------------------------------------------------- step 7
    hermes = agent.run("triage cloud telemetry for an exfiltration pattern")
    step("7. Hermes plans and executes against the toolbelt",
         {"steps": hermes["steps"], "failures": hermes["failures"]},
         not hermes["failures"],
         f"{len(hermes['steps'])} step(s), {len(hermes['failures'])} failure(s)")

    from app.registry import TOOLS

    report["commands"] = [
        "python scripts/e2e_demo.py",
        "python -m pytest tests -q",
        "python server.py --port 8017   # then POST JSON-RPC to /mcp",
        "python scripts/probe_models.py",
    ]
    report["summary"] = {
        "steps": len(report["steps"]),
        "passed": sum(1 for s in report["steps"] if s["passed"]),
        "failed": len(report["failures"]),
        "discovery_id": record["id"],
        "skill": f"{installed['name']}@{installed['version']}",
        "mcp_tools": len(TOOLS),
        "agent_tools": len(agent.toolbelt().tools),
        "best_arm": arms["best_arm"],
        "benchmark_means": arms["means"],
        "ablation_deltas": ablation["deltas_vs_baseline"],
        "control_clean": control["clean"],
        "detection_precision": detection["precision"],
        "detection_recall": detection["recall"],
    }
    out = EVIDENCE / "e2e_report.json"
    out.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))
    print(f"report written to {out}")
    return 0 if not report["failures"] else 1


if __name__ == "__main__":
    raise SystemExit(main())



