"""The corpus index must be reproducible from its generator.

A hand-edited selector that drifted would match nothing and say nothing. This test
rebuilds the file in memory and compares the digest, so the index can only be
changed by changing the generator.
"""
from __future__ import annotations

import json

from app import cybernetics
from app.config import ROOT

import importlib.util

SPEC = importlib.util.spec_from_file_location("build_corpus",
                                              ROOT / "scripts" / "build_corpus.py")
assert SPEC and SPEC.loader
build_corpus = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build_corpus)


def test_index_matches_a_fresh_build() -> None:
    shipped = json.loads((ROOT / "corpus" / "patterns.json").read_text(encoding="utf-8"))
    fresh = build_corpus.build()
    assert shipped["sha256"] == fresh["sha256"]
    assert shipped["count"] == fresh["count"]
    assert shipped["selectors"] == fresh["selectors"]


def test_known_selectors_are_correct() -> None:
    """Spot-check against the two the charter quotes verbatim."""
    by_sig = {row["signature"]: row["selector"] for row in build_corpus.build()["selectors"]}
    assert by_sig["config()"] == "0x79502c55"
    assert by_sig["getAllConfig()"] == "0x5794cd37"


def test_every_entry_has_a_family_and_a_digest() -> None:
    index = cybernetics.corpus()
    assert index["count"] >= 60
    for row in index["selectors"]:
        assert row["family"] and len(row["selector"]) == 10
    for row in index["topics"]:
        assert row["family"] and len(row["topic0"]) == 66


def test_fingerprint_ranks_the_matched_family() -> None:
    hit = cybernetics.corpus_fingerprint("deadbeef 0x79502c55 0x5794cd37")
    assert hit["top_family"] == "config_getter"
    assert hit["index_count"] >= 60


def test_fingerprint_on_a_clean_string_returned_nothing() -> None:
    hit = cybernetics.corpus_fingerprint("no selectors here at all")
    assert hit["families"] == [] and hit["top_family"] == ""
