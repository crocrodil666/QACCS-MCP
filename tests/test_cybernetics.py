"""Cybernetics scoring, epistemic labelling and the L0/L1 lane tools.

The engine's value is that it refuses to score a read path and refuses to call a
hypothesis proven without a trace. Those refusals are tested directly here; the
remaining lane tools are covered in the sibling file.
"""
from __future__ import annotations

import pytest

import app.tools  # noqa: F401  (registers the MCP surface)
from app import cybernetics
from app.registry import call_tool


# ------------------------------------------------------------------ scoring
def test_score_without_a_trace_is_none() -> None:
    scored = cybernetics.score(None)
    assert scored["net"] is None
    assert scored["source"] == "no trace"


def test_score_subtracts_gas_and_capital() -> None:
    trace = {"chain": "evm", "gas_limit": 21_000, "gas_price_wei": 2, "value_wei": 100_000}
    scored = cybernetics.score(trace, capital=1_000)
    assert scored["net"] == 100_000 - 42_000 - 1_000


def test_score_uses_lamports_fee_for_solana() -> None:
    scored = cybernetics.score({"chain": "solana", "lamports": 5_000, "fee_lamports": 5_000})
    assert scored["unit"] == "lamports"
    assert scored["net"] == 0


def test_epistemic_cannot_prove_a_read_path() -> None:
    assert cybernetics.epistemic({"net": None}, []) == "UNVERIFIED"
    assert cybernetics.epistemic({"net": None}, ["path"]) == "PLAUSIBLE"


def test_epistemic_requires_evidence_for_proven() -> None:
    assert cybernetics.epistemic({"net": 5}, []) == "PLAUSIBLE"
    assert cybernetics.epistemic({"net": 5}, ["trace@block 19000000"]) == "PROVEN"


def test_epistemic_downgrades_a_loss() -> None:
    assert cybernetics.epistemic({"net": -1}, ["trace"]) == "PLAUSIBLE"


# ------------------------------------------------------------------ middleware
def test_to_ir_translates_an_intent() -> None:
    ir = cybernetics.to_ir("clean,scale=0.5")
    assert [step["op"] for step in ir["ops"]] == ["clean", "scale"]
    assert ir["ops"][1]["params"]["a"] == 0.5


def test_to_ir_rejects_an_unknown_op() -> None:
    with pytest.raises(ValueError):
        cybernetics.to_ir("clean,teleport")


# ------------------------------------------------------------------ L0
def test_surface_map_tool_returns_nodes_and_lane() -> None:
    result = call_tool("cybernetics.surface_map", {"domain": "onrender.com"})
    assert result["data"]["lane"] == "L0"
    assert isinstance(result["data"]["nodes"], list)


def test_surface_map_requires_a_domain() -> None:
    assert call_tool("cybernetics.surface_map", {"domain": ""})["ok"] is False


def test_surface_map_caches_and_reports_the_cache() -> None:
    first = cybernetics.surface_map("onrender.com")
    second = cybernetics.surface_map("onrender.com")
    assert second["from_cache"] is True
    assert second["domain"] == first["domain"]


# ------------------------------------------------------------------ L1
def test_backend_probe_reports_signal_classes() -> None:
    result = call_tool("cybernetics.backend_probe", {"endpoint": "https://onrender.com"})
    assert result["data"]["lane"] == "L1"
    assert isinstance(result["data"]["signal_classes"], list)


def test_backend_probe_marks_unreachable_hosts() -> None:
    signals = cybernetics.backend_probe("https://qaccs-does-not-exist.invalid")
    assert signals
    assert signals[0]["class_"] in {"unreachable", "error_leak", "missing_limit"}


def test_backend_probe_flags_sql_leaks_from_a_fixture_body(
        monkeypatch: pytest.MonkeyPatch) -> None:
    body = '{"error":"sqlite syntax error near SELECT","id":12,"order":"q1"}'
    monkeypatch.setattr(cybernetics, "_http_get",
                        lambda url, limit=0: {"url": url, "status": 500, "type": "json",
                                              "body": body})
    classes = {s["class_"] for s in cybernetics.backend_probe("https://example.test")}
    assert {"error_leak", "idor_candidate", "ramp_no_idempotency"} <= classes
