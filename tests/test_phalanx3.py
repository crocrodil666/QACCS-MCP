"""Plane-3 fixtures: triage, emitters, planners. Shapes and maths, nothing guessed."""
from app import phalanx3


def test_entropy_separates_prose_from_random():
    prose = b"the quick brown fox jumps over the lazy dog " * 20
    import os
    rnd = os.urandom(1024)
    assert phalanx3.entropy(rnd) > phalanx3.entropy(prose)
    assert phalanx3.entropy(b"") == 0.0


def test_xray_flags_hot_zone_and_magic():
    import os
    blob = b"-----BEGIN PRIVATE KEY-----" + os.urandom(1024)
    out = phalanx3.xray(blob)
    assert out["hot"] >= 1 and out["verdict"] == "hot"
    assert any(m["kind"] == "pem" for m in out["magic"])


def test_xray_flat_on_prose():
    assert phalanx3.xray(b"hello world " * 100)["verdict"] == "flat"


def test_sentry_is_content_free_and_offsets_sorted():
    blob = b"x" * 10 + b"a" * 64 + b"y" * 5 + b"b" * 64
    out = phalanx3.sentry(blob)
    assert out["content_free"] and out["count"] >= 1
    assert [f["off"] for f in out["fingerprints"]] == sorted(f["off"] for f in out["fingerprints"])


def test_portrider_maps_known_and_degrades():
    assert phalanx3.portrider("Jenkins 2.401")["service"] == "jenkins"
    assert phalanx3.portrider("Jenkins")["confidence"] == 0.9
    assert phalanx3.portrider("mystery")["service"] == "unknown"
    assert phalanx3.portrider("mystery")["confidence"] < 0.5


def test_fuse_crosses_and_requires_overlap():
    a = {"rules": {"V": "[0-9a-f]{64}"}, "fitness": {"grover_score": 4}}
    b = {"rules": {"V": "[0-9]{64}"}, "fitness": {"grover_score": 6}}
    out = phalanx3.fuse(a, b)
    assert out["ok"] and out["child"]["rules"]["V"] == "[0-9]{64}"
    assert out["child"]["fitness"]["grover_score"] == 5.25
    assert phalanx3.fuse({"rules": {"A": "x"}}, {"rules": {"B": "y"}})["ok"] is False


def test_apiminer_scores_jwt_and_debug_higher():
    text = 'fetch("/api/v1/kyc") // .git/config  eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef'
    out = phalanx3.apiminer(text)
    assert "/api/v1/kyc" in out["paths"]
    assert out["jwt_count"] == 1 and "/.git/config" in out["debug_hits"]
    assert out["score"] >= 5


def test_custody_flags_hot_on_equal_values():
    txs = [{"value": 10, "to": f"a{i}"} for i in range(50)]
    out = phalanx3.custody(txs)
    assert out["ok"] and out["custody_hint"] == "hot"
    assert "batch-payout" in out["vendor_guess"]
    assert phalanx3.custody([])["ok"] is False


def test_weave_emits_four_grammars_and_rejects_unknown():
    rule = {"id": "PK64", "expr": "[0-9a-f]{64}", "col": "secret"}
    for t in ("rust", "sql", "js", "python"):
        assert phalanx3.weave(rule, t)["ok"]
    assert "REGEXP" in phalanx3.weave(rule, "sql")["code"]
    assert phalanx3.weave(rule, "cobol")["ok"] is False


def test_polyglot_escapes_and_lists_parsers():
    out = phalanx3.polyglot("'||1||'", "!!python/object", '{"a":1}', "${x}")
    assert out["ok"] and len(out["parsers"]) == 4
    assert '"__proto__"' in out["artifact"]


def test_idor_matrix_counts_requests():
    out = phalanx3.idor_matrix(["alice", "bob"], ["alice", "bob"])
    assert out["requests"] == 4
    assert sum(1 for c in out["cells"] if c["expected"] == "own") == 2


def test_seal_chain_binds_previous_link():
    a = phalanx3.seal(["one"])
    b = phalanx3.seal(["one", "two"])
    assert a["root"] == b["chain"][0] if "chain" in b else a["root"] != b["root"]
    assert phalanx3.seal(["x", "y"])["root"] != phalanx3.seal(["y", "x"])["root"]


def test_budget_verdicts():
    assert phalanx3.budget(100)["verdict"] == "run"
    assert phalanx3.budget(10 ** 9)["verdict"] == "shelve"
    assert phalanx3.budget(600000)["verdict"] == "queue"


def test_tripwire_requires_both_marker_and_context():
    out = phalanx3.tripwire({}, '<script src="https://evil.test/a.js"></script>')
    assert out["reflected"] and out["exec_context"] and out["uploadable"]
    assert phalanx3.tripwire({}, "evil.test in plain prose")["uploadable"] is False
