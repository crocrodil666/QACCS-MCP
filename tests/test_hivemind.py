"""Hivemind subsystems: targets, memory, board, resume."""
import json

import pytest

from app import hivemind
from app.tools.hive_tools import (
    board_list, board_post, board_promote, mission_resume, target_add,
    target_get, target_list, target_set_status)


@pytest.fixture(autouse=True)
def _sandbox_data_dir(tmp_path, monkeypatch):
    """Point the frozen SETTINGS instance at this test's sandbox (bypass freeze)."""
    original = hivemind.SETTINGS.data_dir
    object.__setattr__(hivemind.SETTINGS, "data_dir", str(tmp_path))
    yield
    object.__setattr__(hivemind.SETTINGS, "data_dir", original)



def _good_row(tid="t-unit-a"):
    return {"id": tid, "chain": "solana",
            "program": "Prog111111111111111111111111111111111111111",
            "filter": "ES78ZeanFtP", "vault_offsets": "120,152",
            "probe": "48,56,64,72,80,88,96,104",
            "tier_caps": "400,2000,2500,5000", "status": "candidate",
            "confirmed": ["0x0d signer sound"],
            "hypotheses": ["H2 fill-side recheck"], "notes_ref": ""}


def test_target_add_get_list_status(tmp_path, monkeypatch):
    r = target_add(**{k: str(v) for k, v in _good_row().items()})
    if not r["ok"]:
        raise AssertionError(f"target_add failed: {json.dumps(r)[:400]}")
    g = target_get(id="t-unit-a")
    assert g["data"]["target"]["program"].endswith("1" * 15) or "Prog" in str(g)
    l = target_list()
    assert any(t["id"] == "t-unit-a" for t in l["data"]["targets"])
    s = target_set_status(id="t-unit-a", status="active")
    assert s["ok"] is True
    rows, problems = hivemind.scan()
    assert rows["t-unit-a"]["status"] == "active" and problems == []


def test_invalid_target_yields_problem_not_crash(tmp_path, monkeypatch):
    (tmp_path / "targets").mkdir(exist_ok=True)
    (tmp_path / "targets" / "broken.json").write_text("{ not json", encoding="utf-8")
    rows, problems = hivemind.scan()
    assert rows == {} and problems and "unparsable" in problems[0]


def test_memory_journal_rotation(tmp_path, monkeypatch):
    for i in range(500):
        hivemind.mem_append("t-unit-a", {"cycle": i, "action": "a", "result": "OBSERVED"})
    assert hivemind.mem_count() >= 400
    recent = hivemind.mem_recent("t-unit-a", 5)
    assert recent[-1]["cycle"] == 499 and len(recent) == 5


def test_board_promote_refuses_plausible_accepts_proven(tmp_path, monkeypatch):
    plaus = board_post(kind="discovery", title="Plausible Thing",
                       body="looks interesting", label="PLAUSIBLE",
                       evidence_ref="trace://x")
    res1 = board_promote(entry_id=plaus["data"]["entry"]["id"])
    assert res1["data"]["result"]["promoted"] is False
    noev = board_post(kind="discovery", title="No Evidence", body="trust me",
                      label="PROVEN", evidence_ref="")
    res2 = board_promote(entry_id=noev["data"]["entry"]["id"])
    assert res2["data"]["result"]["promoted"] is False
    prov = board_post(kind="discovery", title="Real Deal Skill",
                      body="do this exact sequence", label="PROVEN",
                      evidence_ref="mission:mis-zz#3")
    res3 = board_promote(entry_id=prov["data"]["entry"]["id"])
    assert res3["data"]["result"]["promoted"] is True
    bl = board_list()
    assert any(e.get("promoted_to") for e in bl["data"]["entries"])


def test_mission_resume_same_next_action(tmp_path, monkeypatch):
    target_add(**{k: str(v) for k, v in _good_row("t-unit-b").items()},
              ) if False else target_add(id="t-unit-b", chain="solana",
                                         program="Prog2" + "1" * 38)
    hivemind.session_write("t-unit-b", 7, "fork-cycle the fill path")
    hivemind.mem_append("t-unit-b", {"cycle": 6, "action": "recon",
                                     "result": "OBSERVED"})
    r1 = mission_resume(target_id="t-unit-b")
    r2 = mission_resume(target_id="t-unit-b")
    na1 = r1["data"]["resume"]["next_action"]
    na2 = r2["data"]["resume"]["next_action"]
    assert na1 == na2 == "fork-cycle the fill path"
    assert r1["data"]["resume"]["deterministic"] is True


def test_prompt_block_carries_active_target(tmp_path, monkeypatch):
    target_add(**{k: str(v) for k, v in _good_row("t-live").items()},
              ) if False else target_add(id="t-live", chain="base",
                                         program="0x" + "9" * 40)
    target_set_status(id="t-live", status="active")
    block = hivemind.prompt_block()
    assert "ACTIVE TARGET" in block and "t-live" in block
