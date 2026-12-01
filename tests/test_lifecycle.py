"""Agent toolbelt, Discovery Board and skill-lifecycle tests."""
from __future__ import annotations

import uuid

import pytest

from app import agent, discovery, skills, storage

RULE = {"kind": "read_burst", "action": "s3:GetObject", "min_count": 3}


@pytest.fixture()
def reproduced_discovery() -> dict:
    title = f"Read burst detection {uuid.uuid4().hex[:8]}"
    rec = discovery.record(title=title, hypothesis="3+ GetObject calls on one bucket from "
                                                  "one address indicates collection",
                           category="telemetry", status="reproduced",
                           measurements={"rule": RULE, "precision": 1.0, "recall": 1.0},
                           seeds=[42], run_ids=["run-test"],
                           reproduction=["python -m pytest tests/test_engine.py -q"],
                           tags=["telemetry", "detection"])
    return rec


def test_toolbelt_exposes_at_least_150_tools() -> None:
    counts = agent.build().counts()
    assert counts["total"] >= 150
    assert counts["read_only"] > 0 and counts["mutating"] > 0


def test_toolbelt_search_and_invoke() -> None:
    tb = agent.build()
    hits = tb.search(tag="telemetry")
    assert hits and all("telemetry" in h["tags"] for h in hits)
    assert any(n.endswith("telemetry.seeded_pattern") for n in tb.names())
    assert [h for h in tb.search("seeded") if h["name"].endswith("seeded_pattern")]
    result = tb.invoke("telemetry.seeded_pattern", {"seed": 42})
    assert result["pattern_found"] is True
    with pytest.raises(ValueError):
        tb.invoke("no.such.tool", {})


def test_offline_or_model_plan_always_has_steps() -> None:
    plan = agent.plan("triage cloud telemetry for an exfiltration pattern")
    assert plan["steps"]
    assert plan["source"] in {"offline", "model", "fallback"}
    for step in plan["steps"]:
        assert step["tool"] in agent.toolbelt().tools


def test_discovery_board_round_trip(reproduced_discovery: dict) -> None:
    found = discovery.search(query="Read burst", category="telemetry")
    assert any(r["id"] == reproduced_discovery["id"] for r in found)
    record = discovery.get(reproduced_discovery["id"])
    assert record["status"] == "reproduced"
    assert record["measurements"]["rule"]["kind"] == "read_burst"


def test_skill_lifecycle_install_and_run(reproduced_discovery: dict) -> None:
    did = reproduced_discovery["id"]
    drafted = skills.draft_from_discovery(did, name=f"test-read-burst-{uuid.uuid4().hex[:6]}")
    name = drafted["skill"]
    assert (set(drafted["files"]) >= {"skill.py", "test_skill.py", "manifest.json",
                                      "fixtures.json"})
    validated = skills.validate(name, drafted["version"])
    assert validated["passed"] is True, validated["output_tail"][-500:]
    installed = skills.install(name, drafted["version"])
    assert installed["status"] == "installed"
    discovery.link_skill(did, name, drafted["version"])
    assert discovery.get(did)["skill"].startswith(name)

    payload = {"events": [{"action": "s3:GetObject", "src_ip": "203.0.113.7",
                           "resource": "prod-billing"}] * 3}
    result = skills.run_installed(name, payload)
    assert result["data"]["flagged"] is True
    assert result["data"]["hits"][0]["count"] == 3

    negative = skills.run_installed(name, {"events": [{"action": "s3:ListBucket",
                                                       "src_ip": "10.0.0.1",
                                                       "resource": "reports"}]})
    assert negative["data"]["flagged"] is False
    assert name in skills.pin_versions()["skills"]


def test_failed_skill_is_quarantined_with_reason(reproduced_discovery: dict) -> None:
    drafted = skills.draft_from_discovery(reproduced_discovery["id"],
                                          name=f"test-broken-{uuid.uuid4().hex[:6]}")
    skill_path = skills._find_dir(drafted["skill"], drafted["version"]) / "skill.py"
    skill_path.write_text("def run(payload):\n    raise RuntimeError('broken on purpose')\n",
                          encoding="utf-8")
    report = skills.validate(drafted["skill"], drafted["version"])
    assert report["passed"] is False
    record = storage.get_skill(drafted["skill"], drafted["version"])
    assert record["status"] == "quarantined"
    assert "quarantined" in record["notes"]
    with pytest.raises(ValueError):
        skills.install(drafted["skill"], drafted["version"])


def test_skill_requires_reproduced_discovery() -> None:
    rec = discovery.record(title=f"proposed only {uuid.uuid4().hex[:6]}", category="telemetry",
                           status="proposed", measurements={"rule": RULE})
    with pytest.raises(ValueError, match="only reproduced"):
        skills.draft_from_discovery(rec["id"])


def test_rollback_without_previous_version_is_refused(reproduced_discovery: dict) -> None:
    drafted = skills.draft_from_discovery(reproduced_discovery["id"],
                                          name=f"test-rollback-{uuid.uuid4().hex[:6]}")
    skills.validate(drafted["skill"], drafted["version"])
    skills.install(drafted["skill"], drafted["version"])
    with pytest.raises(ValueError, match="no previous version"):
        skills.rollback(drafted["skill"])
