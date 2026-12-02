"""Enforcement + speed contract tests for the mission engine (offline, no net)."""
import time

import pytest

from app import missions
from app.tools.mission_tools import mission_list, mission_run


def _fake_pack(monkeypatch, crash_idx=None, junk_idx=None, sleep=0.0):
    def mk(i):
        def fn(ctx):
            if sleep:
                time.sleep(sleep)
            if crash_idx == i:
                raise RuntimeError("deliberate")
            if junk_idx == i:
                return {"verdict": "SUPER", "evidence": [], "provenance": []}
            return {"verdict": "OBSERVED", "evidence": [{"i": i}],
                    "provenance": [f"test:c{i}"]}
        return fn
    monkeypatch.setitem(missions.PACKS, "fake", lambda: [
        {"name": f"c{i}", "hypothesis": "h", "wave": 0, "fn": mk(i)}
        for i in range(10)])


def test_always_complete_even_when_cycles_crash(monkeypatch):
    _fake_pack(monkeypatch, crash_idx=3)
    d = mission_run.__wrapped__ if hasattr(mission_run, "__wrapped__") else None
    res = missions.mission_run(target="TestTarget1111111111111111111111111",
                               pack="fake")
    assert res["enforcement"]["always_complete"] is True
    assert res["cycles_returned"] == 10
    row3 = next(r for r in res["results"] if r["cycle"] == 3)
    assert row3["verdict"] == "FAILED" and row3["fallback"] is True
    assert "RuntimeError" in row3["notes"]


def test_junk_verdict_demoted_not_dropped(monkeypatch):
    _fake_pack(monkeypatch, junk_idx=5)
    res = missions.mission_run(target="TestTarget1111111111111111111111111",
                               pack="fake")
    row5 = next(r for r in res["results"] if r["cycle"] == 5)
    assert row5["verdict"] == "UNVERIFIED"
    assert "outside closed set" in row5["notes"]


def test_ten_cycles_under_fifteen_seconds(monkeypatch):
    _fake_pack(monkeypatch, sleep=0.02)
    t0 = time.perf_counter()
    res = missions.mission_run(target="TestTarget1111111111111111111111111",
                               pack="fake", workers=8)
    wall = time.perf_counter() - t0
    assert res["speed_contract"]["met"] is True
    assert wall < 15.0
    assert all(r["provenance"] for r in res["results"]
               if r["verdict"] == "OBSERVED")


def test_wall_budget_produces_timeboxed_rows(monkeypatch):
    _fake_pack(monkeypatch, sleep=0.0)
    res = missions.mission_run(target="T" * 40, pack="fake", max_wall=2.0)
    assert res["cycles_returned"] == 10  # never vanishes


def test_unknown_pack_is_an_error_not_a_mystery():
    with pytest.raises(ValueError):
        missions.mission_run(target="X" * 40, pack="nope")


def test_tools_round_trip(monkeypatch):
    _fake_pack(monkeypatch)
    res = mission_run(target="TestTarget1111111111111111111111111", pack="fake")
    assert res["ok"] is True
    lst = mission_list(limit=5)
    assert lst["ok"] is True
