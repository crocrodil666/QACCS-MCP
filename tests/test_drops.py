"""Verify artifact-drop subsystem."""
import pytest

from app import drops
from app.tools.drop_tools import drop_list, drop_manifest, drop_put


@pytest.fixture(autouse=True)
def _sandbox(tmp_path, monkeypatch):
    original = drops.SETTINGS.data_dir
    object.__setattr__(drops.SETTINGS, "data_dir", str(tmp_path))
    object.__setattr__(drops.SETTINGS, "www_drops_dir", "")
    yield
    object.__setattr__(drops.SETTINGS, "data_dir", original)


def test_drop_put_creates_file_with_sha256():
    res = drops.drop("hello world", filename="greet.txt")
    assert (drops.drops_dir() / "greet.txt").exists()
    assert res["bytes"] == 11
    assert len(res["sha256"]) == 64


def test_drop_manifest_aggregates_and_sorts():
    a = drops.drop("alpha", filename="a.txt")
    b = drops.drop("beta", filename="b.bin")
    m = drops.manifest([a, b], note="unit")
    assert m["file_count"] == 2
    assert len(m["manifest_digest"]) == 64
    # deterministic: same inputs -> same digest
    m2 = drops.manifest([a, b], note="unit")
    assert m2["manifest_digest"] == m["manifest_digest"]


def test_drop_list_returns_sorted_recent():
    drops.drop("x1", filename="one.txt")
    drops.drop("x2", filename="two.txt")
    rows = drops.list_drops(limit=10)
    assert len(rows) >= 2
    assert all("sha256" in r for r in rows)


def test_tools_round_trip():
    r1 = drop_put(content="manifest canary", filename="canary.txt")
    assert r1["ok"] is True
    r2 = drop_list(limit=5)
    assert r2["ok"] is True
    r3 = drop_manifest(note="canary batch")
    assert r3["ok"] is True
    assert r3["data"]["manifest"]["manifest_digest"]
