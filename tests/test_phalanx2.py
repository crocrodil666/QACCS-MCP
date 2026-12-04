"""PHALANX plane-2 fixtures. The maths are checked against known values, not shapes."""
import math

from app import phalanx2

N = phalanx2.CURVE_N


def test_nonce_reuse_recovers_a_real_key():
    # construct: pick d, k, r, z1, z2 -> s values must reproduce and d must come back
    import random
    random.seed(7)
    d, k, r = 0xdeadbeef, 0x1234, 0xabcdef
    z1, z2 = 0x1111, 0x2222
    s1 = ((z1 + d * r) * pow(k, N - 2, N)) % N
    s2 = ((z2 + d * r) * pow(k, N - 2, N)) % N
    out = phalanx2.nonce_reuse(r, s1, z1, s2, z2)
    assert out["ok"] and out["verified"]
    assert int(out["k"], 16) == k
    assert int(out["d"], 16) == d


def test_nonce_reuse_rejects_identical_sigs():
    assert phalanx2.nonce_reuse(1, 5, 9, 5, 9)["ok"] is False


def test_shared_prime_factors_both():
    p, q1, q2 = 1000003, 1000033, 1000037
    out = phalanx2.shared_prime(p * q1, p * q2)
    assert out["ok"] and int(out["p"]) == p
    assert int(out["q1"]) == q1 and int(out["q2"]) == q2
    assert phalanx2.shared_prime(3 * 5, 7 * 11)["ok"] is False


def test_grover_plan_quadratic_shape():
    out = phalanx2.grover_plan(65536)
    assert out["ok"]
    assert out["iterations"] == round(math.pi / 4 * 256)
    assert out["iterations"] < out["classical_expected"]
    assert phalanx2.grover_plan(1)["ok"] is False


def test_bloom_condition_carries_hashes_and_counts():
    out = phalanx2.bloom_condition(["aa", "bb", "cc"], k=4)
    assert out["ok"] and "md5(SUBSTRING" in out["condition"]
    assert out["requests_for_64_hex"] == 16
    assert phalanx2.bloom_condition([])["ok"] is False


def test_evolve_step_mutates_one_rule_and_scores():
    g = {"rules": {"VALUE": "[0-9a-f]{64}"}, "fitness": {"grover_score": 3.0}}
    out = phalanx2.evolve_step(g, "bound")
    assert out["ok"] and "{56,72}" in out["genome"]["rules"]["VALUE"]
    assert out["genome"]["fitness"]["grover_score"] > 3.0
    assert g["rules"]["VALUE"] == "[0-9a-f]{64}"          # input not mutated
    assert phalanx2.evolve_step({"rules": {}}, "bound")["ok"] is False


def test_prior_field_peaks_at_hot_offset():
    out = phalanx2.prior_field(100, 50, decay=10)
    assert out["ok"] and out["field_head"][0] < 0.01
    assert out["hot_bins"] > 1
    assert out["compression"] > 5


def test_qir_emit_declares_each_gate_once():
    out = phalanx2.qir_emit(["H", "H", "CX"], qubits=2)
    assert out["ok"] and out["qir"].count("@__quantum__qis__h__body") == 1
    assert "@q1" in out["qir"] and "WASM" in out["bindings"]
    assert phalanx2.qir_emit([])["ok"] is False


def test_route_tree_normalises_digits_to_id():
    har = {"log": {"entries": [
        {"request": {"url": "https://x.io/api/user/42", "method": "GET"}},
        {"request": {"url": "https://x.io/api/pay?id=9", "method": "POST"}}]}}
    out = phalanx2.route_tree(har)
    assert out["ok"] and "/api/user/:id" in out["routes"]
    assert "/api/pay" in out["routes"]
    assert "post" in out["openapi_stub"]["paths"]["/api/pay"]


def test_cluster_flags_large_band():
    t = [{"value": 1}, {"value": 500}, {"value": 50000, "to": "a"}, {"value": 90000, "to": "b"}]
    out = phalanx2.cluster(t)
    assert out["ok"] and out["likely_hot_band"] == "large"
    assert out["bands"]["large"] == 2
    assert phalanx2.cluster([])["ok"] is False


def test_tide_plan_fits_the_five_minute_claim():
    out = phalanx2.tide_plan()
    assert out["within_5min"] and out["total_s"] <= 300
    assert len(out["rollback"]) == 2
