"""Skill lifecycle: package a verified discovery, test it, install, quarantine, roll back.

A skill candidate is only created from a discovery that already reproduced. It
ships with a manifest, implementation, fixtures, tests, a reproduction command and
a link to the evidence. Installation requires a passing deterministic test run in a
separate process with a scrubbed environment; failures are quarantined with the
exact failing check.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

from . import storage
from .config import SETTINGS

SKILLS_DIR = SETTINGS.data_dir / "skills"
DRAFT_DIR = SKILLS_DIR / "drafts"
INSTALL_DIR = SKILLS_DIR / "installed"

# Placeholders are substituted with str.replace so the template can use ordinary
# Python braces without escaping games.
SKILL_CODE = '''"""Verified skill generated from discovery __DISCOVERY__.

Rule: __DESC__
Reproduce with: __REPRO__

Defensive analysis only: consumes normalized events you already own.
"""
from __future__ import annotations

RULE = __RULE__


def run(payload: dict) -> dict:
    events = payload.get("events")
    if not isinstance(events, list) or not events:
        raise ValueError("payload.events must be a non-empty list")
    kind = RULE["kind"]
    if kind == "read_burst":
        buckets = {}
        for ev in events:
            if ev.get("action") == RULE["action"]:
                key = (ev.get("src_ip", ""), ev.get("resource", ""))
                buckets[key] = buckets.get(key, 0) + 1
        hits = [{"src_ip": k[0], "resource": k[1], "count": v}
                for k, v in sorted(buckets.items()) if v >= RULE["min_count"]]
        return {"summary": f"{len(hits)} read-burst group(s) at or above {RULE['min_count']}",
                "data": {"flagged": bool(hits), "hits": hits, "rule": RULE},
                "assumptions": ["events carry action, src_ip and resource fields"]}
    if kind == "egress_threshold":
        hits = [{"src_ip": ev.get("src_ip", ""), "bytes": int(ev.get("bytes", 0))}
                for ev in events if int(ev.get("bytes", 0)) >= RULE["min_bytes"]]
        return {"summary": f"{len(hits)} transfer(s) at or above {RULE['min_bytes']} bytes",
                "data": {"flagged": bool(hits), "hits": hits, "rule": RULE},
                "assumptions": ["bytes counts egress volume"]}
    if kind == "auth_spray":
        failures = {}
        for ev in events:
            if ev.get("source") == "auth" and ev.get("outcome") == "failure":
                ip = ev.get("src_ip", "")
                failures[ip] = failures.get(ip, 0) + 1
        hits = [{"src_ip": ip, "failures": n} for ip, n in sorted(failures.items())
                if n >= RULE["min_failures"]]
        return {"summary": f"{len(hits)} source(s) at or above {RULE['min_failures']} failures",
                "data": {"flagged": bool(hits), "hits": hits, "rule": RULE},
                "assumptions": ["auth events record source and outcome"]}
    raise ValueError("unsupported rule kind: " + str(kind))
'''

SKILL_TESTS = '''from skill import run

PAYLOAD = __FIXTURES__


def test_positive_case():
    out = run(PAYLOAD)
    assert out["data"]["flagged"] is True
    assert out["data"]["rule"]["kind"] == "__KIND__"
    assert isinstance(out["summary"], str) and out["summary"]


def test_negative_case():
    out = run({"events": [{"action": "s3:ListBucket", "src_ip": "10.0.0.1",
                           "resource": "reports", "bytes": 10,
                           "source": "api", "outcome": "success"}]})
    assert out["data"]["flagged"] is False


def test_rejects_empty_payload():
    try:
        run({"events": []})
    except ValueError:
        return
    raise AssertionError("empty events must be rejected")
'''


def _slug(text: str) -> str:
    keep = "".join(c.lower() if c.isalnum() else "-" for c in text)
    return "-".join(p for p in keep.split("-") if p)[:60] or "skill"


def _fixtures_for(rule: dict[str, Any]) -> list[dict[str, Any]]:
    kind = rule["kind"]
    if kind == "read_burst":
        return [{"action": rule["action"], "src_ip": "203.0.113.7",
                 "resource": "prod-billing"} for _ in range(int(rule["min_count"]))]
    if kind == "egress_threshold":
        return [{"bytes": int(rule["min_bytes"]), "src_ip": "203.0.113.7"}]
    return [{"source": "auth", "outcome": "failure", "src_ip": "203.0.113.9"}
            for _ in range(int(rule["min_failures"]))]


def draft_from_discovery(discovery_id: str, name: str = "", version: str = "1.0.0") -> dict[str, Any]:
    """Package a reproduced discovery as a skill candidate with tests and fixtures."""
    discovery = storage.get_discovery(discovery_id)
    if discovery is None:
        raise ValueError(f"discovery '{discovery_id}' not found")
    if discovery["status"] != "reproduced":
        raise ValueError(f"discovery '{discovery_id}' is {discovery['status']}; only reproduced "
                         "findings can become skills")
    rule = (discovery.get("measurements") or {}).get("rule")
    if not rule or rule.get("kind") not in {"read_burst", "egress_threshold", "auth_spray"}:
        raise ValueError("discovery has no supported skill rule in measurements.rule")
    skill_name = name or f"{discovery['category']}-{rule['kind']}".replace("_", "-")
    folder = DRAFT_DIR / f"{_slug(skill_name)}-{version}"
    if folder.exists():
        folder = DRAFT_DIR / f"{_slug(skill_name)}-{version}-{uuid.uuid4().hex[:6]}"
    folder.mkdir(parents=True, exist_ok=True)
    reproduce = (f"python -c \"from app.skills import run_installed; "
                 f"print(run_installed('{skill_name}', {{'events': []}}))\"")
    code = (SKILL_CODE
            .replace("__DISCOVERY__", discovery_id)
            .replace("__DESC__", json.dumps(rule, sort_keys=True))
            .replace("__REPRO__", reproduce)
            .replace("__RULE__", json.dumps(rule, sort_keys=True)))
    tests = (SKILL_TESTS
             .replace("__FIXTURES__", json.dumps({"events": _fixtures_for(rule)}))
             .replace("__KIND__", str(rule["kind"])))
    manifest = {"name": skill_name, "version": version, "rule": rule,
                "discovery_id": discovery_id, "category": discovery["category"],
                "evidence": discovery.get("reproduction", []), "reproduce": reproduce,
                "license": "proprietary (OneNess Technologies)",
                "description": f"Verified detector from discovery {discovery_id}"}
    (folder / "skill.py").write_text(code, encoding="utf-8")
    (folder / "test_skill.py").write_text(tests, encoding="utf-8")
    (folder / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (folder / "fixtures.json").write_text(json.dumps({"events": _fixtures_for(rule)}, indent=2),
                                          encoding="utf-8")
    storage.upsert_skill({"name": skill_name, "version": version, "status": "draft",
                          "path": str(folder), "manifest": manifest, "test_report": {},
                          "discovery_id": discovery_id, "created_at": storage.now_iso(),
                          "notes": f"drafted from discovery {discovery_id}"})
    return {"skill": skill_name, "version": version, "path": str(folder), "manifest": manifest,
            "files": sorted(p.name for p in folder.iterdir()),
            "next": "call validate_skill, then install_skill"}


def _find_dir(name: str, version: str = "") -> Path:
    rec = storage.get_skill(name, version)
    if rec and rec.get("path") and Path(rec["path"]).exists():
        return Path(rec["path"])
    for base in (DRAFT_DIR, INSTALL_DIR):
        if base.exists():
            for manifest in base.glob("*/manifest.json"):
                data = json.loads(manifest.read_text(encoding="utf-8"))
                if data.get("name") == name and (not version or data.get("version") == version):
                    return manifest.parent
    raise ValueError(f"skill '{name}' {version or ''} not found on disk")


def validate(name: str, version: str = "") -> dict[str, Any]:
    """Run the skill's tests in a separate process with a scrubbed environment."""
    folder = _find_dir(name, version)
    rec = storage.get_skill(name, version)
    work = SETTINGS.work_dir / f"validate-{uuid.uuid4().hex[:10]}"
    work.mkdir(parents=True, exist_ok=True)
    for item in ("skill.py", "test_skill.py", "fixtures.json"):
        if (folder / item).exists():
            shutil.copy2(folder / item, work / item)
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(work),
           "PYTHONDONTWRITEBYTECODE": "1", "QACCS_SANDBOX": "1",
           "PYTHONIOENCODING": "utf-8"}
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "C:\\Windows")
    timeout = max(SETTINGS.sandbox_seconds * 3, 30)
    try:
        proc = subprocess.run([sys.executable, "-m", "pytest", "-q", "test_skill.py"],
                              cwd=str(work), env=env, capture_output=True, text=True,
                              timeout=timeout)
        output = (proc.stdout + proc.stderr)[-4000:]
        passed = proc.returncode == 0
    except subprocess.TimeoutExpired:
        output, passed = f"validation timed out after {timeout}s", False
    report = {"passed": passed, "output_tail": output[-2000:],
              "isolation": {"scrubbed_env": True, "separate_process": True,
                            "secrets_removed": True,
                            "note": "Python cannot be network-isolated without a container"},
              "timeout_s": timeout, "ran_at": storage.now_iso()}
    base = rec or {"name": name, "version": version or "1.0.0"}
    if passed:
        storage.upsert_skill({**base, "status": "validated", "path": str(folder),
                              "test_report": report,
                              "notes": "tests passed in an isolated process"})
    else:
        last_line = (output.strip().splitlines() or ["failed"])[-1][:160]
        storage.upsert_skill({**base, "status": "quarantined", "path": str(folder),
                              "test_report": report,
                              "notes": f"quarantined: {last_line}"})
    shutil.rmtree(work, ignore_errors=True)
    return {"name": name, "version": base.get("version", version), **report}


def install(name: str, version: str = "") -> dict[str, Any]:
    """Install a validated skill into the isolated lab registry, pinning its version."""
    rec = storage.get_skill(name, version)
    if rec is None:
        raise ValueError(f"skill '{name}' is not in the registry")
    report = rec.get("test_report") or {}
    if rec["status"] not in {"validated", "installed"} or not report.get("passed"):
        raise ValueError("skill must pass validate_skill before it can be installed")
    source = Path(rec["path"])
    dest = INSTALL_DIR / _slug(name) / rec["version"]
    dest.mkdir(parents=True, exist_ok=True)
    for item in ("skill.py", "test_skill.py", "manifest.json", "fixtures.json"):
        if (source / item).exists():
            shutil.copy2(source / item, dest / item)
    previous = None
    for other in storage.list_skills():
        if (other["name"] == name and other["status"] == "installed"
                and other["version"] != rec["version"]):
            previous = other["version"]
            storage.upsert_skill({**other, "status": "rolled_back",
                                  "notes": f"superseded by {rec['version']}"})
    storage.upsert_skill({**rec, "status": "installed", "path": str(dest),
                          "notes": f"installed at {storage.now_iso()}"})
    (INSTALL_DIR / _slug(name) / "current.json").write_text(json.dumps(
        {"name": name, "version": rec["version"], "previous": previous,
         "installed_at": storage.now_iso(), "pins": pin_versions()}, indent=2), encoding="utf-8")
    return {"name": name, "version": rec["version"], "status": "installed", "path": str(dest),
            "previous_version": previous, "discovery_id": rec.get("discovery_id", "")}


def quarantine(name: str, reason: str, version: str = "") -> dict[str, Any]:
    rec = storage.get_skill(name, version)
    if rec is None:
        raise ValueError(f"skill '{name}' is not in the registry")
    storage.upsert_skill({**rec, "status": "quarantined", "notes": f"quarantined: {reason}"})
    return {"name": name, "version": rec["version"], "status": "quarantined", "reason": reason}


def rollback(name: str) -> dict[str, Any]:
    current_file = INSTALL_DIR / _slug(name) / "current.json"
    if not current_file.exists():
        raise ValueError(f"no install record for '{name}'")
    current = json.loads(current_file.read_text(encoding="utf-8"))
    previous = current.get("previous")
    if not previous:
        raise ValueError("no previous version recorded for rollback")
    prev_rec = storage.get_skill(name, previous)
    if prev_rec is None:
        raise ValueError(f"previous version {previous} is missing from the registry")
    cur_rec = storage.get_skill(name, current["version"])
    if cur_rec:
        storage.upsert_skill({**cur_rec, "status": "rolled_back",
                              "notes": f"rolled back to {previous}"})
    storage.upsert_skill({**prev_rec, "status": "installed",
                          "notes": f"restored by rollback on {storage.now_iso()}"})
    current_file.write_text(json.dumps({"name": name, "version": previous,
                                       "previous": current["version"],
                                       "installed_at": storage.now_iso()}), encoding="utf-8")
    return {"name": name, "rolled_back_from": current["version"], "installed_version": previous}


def run_installed(name: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Execute an installed skill's run() in-process, after installation approval."""
    rec = storage.get_skill(name)
    if rec is None or rec["status"] != "installed":
        raise ValueError(f"skill '{name}' is not installed")
    path = Path(rec["path"]) / "skill.py"
    if not path.exists():
        raise ValueError(f"skill module missing at {path}")
    import importlib.util

    spec = importlib.util.spec_from_file_location(f"qaccs_skill_{_slug(name)}", path)
    if spec is None or spec.loader is None:
        raise ValueError("skill module could not be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if not hasattr(module, "run"):
        raise ValueError("skill module has no run(payload)")
    result = module.run(payload)
    if not isinstance(result, dict):
        raise ValueError("skill run() must return a dict")
    return result


def pin_versions() -> dict[str, Any]:
    """Everything a run must pin: installed skills, model IDs and graph versions."""
    from .config import MODEL_ROLES
    from .graph import OPERATORS

    return {"skills": {s["name"]: s["version"] for s in storage.list_skills("installed")},
            "models": dict(MODEL_ROLES), "operators": OPERATORS.versions(),
            "graphs": [g["version"] for g in storage.list_graph_versions(limit=20)]}


def discoverable() -> list[dict[str, Any]]:
    """Installed skills, in the shape the agent toolbelt searches."""
    out = []
    for rec in storage.list_skills("installed"):
        full = storage.get_skill(rec["name"], rec["version"]) or {}
        out.append({"name": rec["name"], "version": rec["version"],
                    "discovery_id": rec.get("discovery_id", ""),
                    "description": (full.get("manifest") or {}).get("description", ""),
                    "rule": (full.get("manifest") or {}).get("rule", {})})
    return out

