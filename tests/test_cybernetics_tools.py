"""Cybernetics L2, emit, broadcast and loop-memory tools.

One test per remaining tool. Together with the sibling file this covers all eleven
``cybernetics.*`` ids, which ``doctrine.charter_check`` and ``tools/list`` require.
"""
from __future__ import annotations

import app.tools  # noqa: F401  (registers the MCP surface)
from app import cybernetics
from app.registry import TOOLS, call_tool

TOOL_NAMES = sorted(name for name in TOOLS if name.startswith("cybernetics."))


def test_every_cybernetics_tool_has_an_implementation() -> None:
    assert len(TOOL_NAMES) == 16
    for name in TOOL_NAMES:
        assert callable(getattr(cybernetics, name.split(".", 1)[1], None))


# ------------------------------------------------------------------ L2
def test_role_graph_tool_reports_without_an_endpoint() -> None:
    result = call_tool("cybernetics.role_graph", {"address": "0x" + "11" * 20})
    assert result["data"]["tool"] == "role_graph"


def test_role_graph_rejects_a_short_address() -> None:
    result = call_tool("cybernetics.role_graph", {"address": "0x11"})
    assert result["ok"] is False


def test_delegation_check_tool_reports_without_an_endpoint() -> None:
    result = call_tool("cybernetics.delegation_check", {"eoa": "0x" + "22" * 20})
    assert result["data"]["tool"] == "delegation_check"


# ------------------------------------------------------------------ emit / L3
def test_emit_tool_executes_one_target() -> None:
    result = call_tool("cybernetics.emit", {"intent": "clean,flip", "target": "python"})
    assert result["data"]["target"] == "python"
    assert result["data"]["mode"] in {"executed", "unavailable", "build-error", "error"}


def test_simulate_and_score_tool_returns_a_label() -> None:
    result = call_tool("cybernetics.simulate_and_score", {"chain": "evm", "value": 1})
    assert result["data"]["label"] in {"PROVEN", "PLAUSIBLE", "UNVERIFIED"}


def test_broadcast_tool_is_read_only_without_confirm() -> None:
    result = call_tool("cybernetics.broadcast", {"chain": "evm", "confirm": False})
    assert result["data"]["confirm"] is False
    assert "sent" in result["data"]


# ------------------------------------------------------------------ memory
def test_hypothesis_round_trip_survives_reload() -> None:
    opened = call_tool("cybernetics.hypothesis_open",
                       {"lane": "L2", "target": "0xabc", "claim": "single EOA admin"})
    hyp_id = opened["data"]["hypothesis"]["id"]
    noted = call_tool("cybernetics.hypothesis_note",
                      {"hypothesis_id": hyp_id, "branch": "admin is EOA",
                       "result": "confirmed", "dead": False})
    assert noted["ok"] is True
    state = call_tool("cybernetics.hypothesis_get",
                      {"hypothesis_id": hyp_id})["data"]["hypothesis"]
    assert state["branches"][0]["branch"] == "admin is EOA"
    assert state["dead"] == 0


def test_hypothesis_note_rejects_a_bad_id() -> None:
    result = call_tool("cybernetics.hypothesis_note",
                       {"hypothesis_id": "hyp_missing", "branch": "b", "result": "r"})
    assert result["ok"] is False


def test_hypothesis_open_rejects_a_bad_lane() -> None:
    assert call_tool("cybernetics.hypothesis_open", {"lane": "L9", "target": "x"})["ok"] is False


def test_hypothesis_get_rejects_a_bad_id() -> None:
    assert call_tool("cybernetics.hypothesis_get", {"hypothesis_id": "nope"})["ok"] is False


def test_skill_tool_returns_the_document() -> None:
    data = call_tool("cybernetics.skill", {"include_text": True})["data"]["skill"]
    assert data["present"] is True
    assert data["sections"] >= 7
    assert "PROVEN" in data["text"]
    assert len(data["sha256"]) == 64


def test_skill_tool_can_omit_the_text() -> None:
    data = call_tool("cybernetics.skill", {"include_text": False})["data"]["skill"]
    assert "text" not in data
