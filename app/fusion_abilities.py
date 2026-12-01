"""Twenty executable fusion/oneness abilities: doctrine cycles 21-40.

Every ability is a real computation with an explicit invariant. The return value always
carries ``checks`` (named booleans), ``metrics`` (the numbers those booleans came from)
and ``passed`` (``all(checks.values())``), so the doctrine prompt and the lab report can
only ever quote something a validator produced.

Honesty rules encoded here:

* toy parameters are named toy in the note,
* a claim that needs a runtime which is absent is reported as failed with the reason,
* ability 40 audits the registry, so an ability that stops working becomes visible.

Nothing here is production cryptography. The primitives are textbook constructions on
tiny moduli, used as *evidence that the fusion idea computes*, not as security.
"""
from __future__ import annotations

import hashlib
import math
import random
from typing import Any, Callable

ABILITIES: dict[str, dict[str, Any]] = {}

MIDDLEWARE_TARGETS = ("c", "go", "javascript", "lua", "python", "rust", "typescript")

TOY_NOTE = ("toy parameters: small moduli and short keys, chosen so every step is "
            "recomputable in milliseconds; not production cryptography")


def ability(aid: str, name: str, cycle: int, domain: str):
    """Register one chartered ability under its doctrine id."""

    def deco(fn: Callable[..., dict]) -> Callable[..., dict]:
        if aid in ABILITIES:
            raise RuntimeError(f"duplicate ability id: {aid}")
        ABILITIES[aid] = {"id": aid, "name": name, "cycle": cycle, "domain": domain, "fn": fn}
        return fn

    return deco


def _result(aid: str, metrics: dict[str, Any], checks: dict[str, bool],
            note: str = TOY_NOTE) -> dict[str, Any]:
    meta = ABILITIES[aid]
    return {"ability": aid, "name": meta["name"], "cycle": meta["cycle"],
            "domain": meta["domain"], "metrics": metrics, "checks": checks,
            "passed": all(checks.values()), "note": note}


def _h(*parts: bytes | str) -> bytes:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part.encode("utf-8") if isinstance(part, str) else part)
    return digest.digest()


def _bits(value: int, width: int) -> int:
    return bin(value & ((1 << width) - 1)).count("1")


def _inv(value: int, modulus: int) -> int | None:
    value %= modulus
    if value == 0:
        return None
    try:
        return pow(value, -1, modulus)
    except ValueError:
        return None


# --------------------------------------------------------------------------- 21
def _round_key(key: int, round_index: int) -> int:
    return _h(key.to_bytes(2, "big"), bytes([round_index]))[0]


def _f(right: int, key: int) -> int:
    return _h(bytes([right, key]))[0]


def _feistel16(block: int, key: int, rounds: int = 4, decrypt: bool = False) -> int:
    left, right = (block >> 8) & 0xFF, block & 0xFF
    keys = [_round_key(key, i) for i in range(rounds)]
    if decrypt:
        for k in reversed(keys):
            left, right = right ^ _f(left, k), left
    else:
        for k in keys:
            left, right = right, left ^ _f(right, k)
    return (left << 8) | right


@ability("state_feistel_seal", "State Feistel seal", 21, "classical+crypto")
def state_feistel_seal(seed: int = 21) -> dict[str, Any]:
    """Seal and unseal a 16-bit agent-state digest with a 4-round Feistel network."""
    rng = random.Random(seed)
    key = 0x5A3C
    round_trips = 0
    for _ in range(200):
        block = rng.randrange(1 << 16)
        round_trips += int(_feistel16(_feistel16(block, key), key, decrypt=True) == block)
    block = 0x1234
    sealed = _feistel16(block, key)
    flipped = _feistel16(block ^ 0x0080, key)
    avalanche = _bits(sealed ^ flipped, 16) / 16
    return _result("state_feistel_seal",
                   {"round_trips": round_trips, "trials": 200,
                    "avalanche_fraction": round(avalanche, 4)},
                   {"round_trip_exact": round_trips == 200,
                    "avalanche_above_0.25": avalanche > 0.25})


# --------------------------------------------------------------------------- 22
@ability("entropy_weighted_fusion", "Entropy-weighted fusion", 22, "agent+information")
def entropy_weighted_fusion(seed: int = 22) -> dict[str, Any]:
    """Fuse agent scores with Shannon-entropy weights instead of a flat mean."""
    from . import fusion
    from .graph import accuracy
    from .models import AgentState

    labels = [0, 1] * 8
    agents = fusion.synth_agents(3, labels, seed=seed, noise=0.25)
    entropies = []
    for agent in agents:
        bins = [0] * 8
        for score in agent.scores:
            bins[min(7, int(score * 8))] += 1
        total = len(agent.scores)
        entropies.append(-sum((c / total) * math.log2(c / total) for c in bins if c))
    weights = ([e / sum(entropies) for e in entropies] if sum(entropies)
               else [1 / 3, 1 / 3, 1 / 3])
    n = min(len(a.scores) for a in agents)
    fused = [sum(w * a.scores[i] for w, a in zip(weights, agents)) for i in range(n)]
    state = AgentState(agent_id="entropy-fused", labels=labels[:n], scores=fused)
    flat = fusion.fuse_states(agents, "mean")
    return _result("entropy_weighted_fusion",
                   {"weights": [round(w, 6) for w in weights],
                    "entropy_weighted_accuracy": round(accuracy(state), 4),
                    "flat_mean_accuracy": round(accuracy(flat), 4),
                    "fused_min": round(min(fused), 6), "fused_max": round(max(fused), 6)},
                   {"weights_sum_to_one": abs(sum(weights) - 1.0) < 1e-9,
                    "values_in_unit_interval": all(0.0 <= v <= 1.0 for v in fused)},
                   note=TOY_NOTE + "; both rules are scored, the winner is whatever the "
                                   "validator measured")


# --------------------------------------------------------------------------- 23
def _merkle_root(leaves: list[bytes]) -> bytes:
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_h(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def _merkle_proof(leaves: list[bytes], index: int) -> list[tuple[bytes, str]]:
    level, idx, proof = list(leaves), index, []
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sibling = idx ^ 1
        proof.append((level[sibling], "right" if sibling > idx else "left"))
        level = [_h(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        idx //= 2
    return proof


def _verify_proof(leaf: bytes, proof: list[tuple[bytes, str]], root: bytes) -> bool:
    node = leaf
    for sibling, side in proof:
        node = _h(node, sibling) if side == "right" else _h(sibling, node)
    return node == root


@ability("merkle_graph_attestation", "Merkle graph attestation", 23, "agent+ledger")
def merkle_graph_attestation(seed: int = 23) -> dict[str, Any]:
    """Attest a graph's nodes with a Merkle root and prove one node is included."""
    nodes = [f"node-{i}:operator@1.0.0" for i in range(5)]
    leaves = [_h(n) for n in nodes]
    root = _merkle_root(leaves)
    proof = _merkle_proof(leaves, 2)
    good = _verify_proof(leaves[2], proof, root)
    tampered_leaf = _verify_proof(_h(nodes[2] + "!"), proof, root)
    bad_proof = _merkle_proof(leaves, 2)[:-1] + [(leaves[0], "right")]
    tampered_sibling = _verify_proof(leaves[2], bad_proof, root)
    return _result("merkle_graph_attestation",
                   {"root": root.hex()[:32], "leaves": len(leaves), "proof_len": len(proof),
                    "proof_verifies": good, "tampered_leaf_verifies": tampered_leaf,
                    "tampered_sibling_verifies": tampered_sibling},
                   {"proof_verifies": good,
                    "tampered_leaf_rejected": not tampered_leaf,
                    "tampered_sibling_rejected": not tampered_sibling})


# --------------------------------------------------------------------------- 24
_PQ, _QQ = 61, 53
_PN = _PQ * _QQ
_PN2 = _PN * _PN
_PG = _PN + 1
_PLAM = (_PQ - 1) * (_QQ - 1) // math.gcd(_PQ - 1, _QQ - 1)


def _paillier_l(x: int) -> int:
    return (x - 1) // _PN


_PMU = _inv(_paillier_l(pow(_PG, _PLAM, _PN2)), _PN) or 0


def _paillier_encrypt(message: int, r: int) -> int:
    return (pow(_PG, message, _PN2) * pow(r, _PN, _PN2)) % _PN2


def _paillier_decrypt(ciphertext: int) -> int:
    return (_paillier_l(pow(ciphertext, _PLAM, _PN2)) * _PMU) % _PN


@ability("homomorphic_score_sum", "Homomorphic score sum", 24, "crypto+fusion")
def homomorphic_score_sum(seed: int = 24) -> dict[str, Any]:
    """Add two agents' encrypted scores without decrypting either one."""
    a, b = 3, 5
    ca, cb = _paillier_encrypt(a, 17), _paillier_encrypt(b, 23)
    summed = _paillier_decrypt((ca * cb) % _PN2)
    doubled = _paillier_decrypt(pow(ca, 2, _PN2))
    same_a = _paillier_encrypt(a, 29)
    return _result("homomorphic_score_sum",
                   {"modulus_bits": _PN.bit_length(), "ciphertext_a": ca % 100000,
                    "ciphertext_b": cb % 100000, "decrypt_sum": summed,
                    "decrypt_scalar_multiple": doubled,
                    "ciphertexts_differ_for_same_plaintext": ca != same_a},
                   {"sum_is_exact": summed == a + b,
                    "scalar_multiple_is_exact": doubled == 2 * a,
                    "encryption_is_randomised": ca != same_a})


# --------------------------------------------------------------------------- 25
_SP, _SG, _SQ = 23, 2, 11


def _schnorr_challenge(commitment: int, message: str) -> int:
    return int.from_bytes(_h(str(commitment), message)[:4], "big") % _SQ


def _schnorr_sign(witness: int, nonce: int, message: str) -> dict[str, int]:
    commitment = pow(_SG, nonce, _SP)
    challenge = _schnorr_challenge(commitment, message)
    return {"commitment": commitment, "challenge": challenge,
            "response": (nonce + challenge * witness) % _SQ}


def _schnorr_verify(public: int, message: str, sig: dict[str, int]) -> bool:
    if _schnorr_challenge(sig["commitment"], message) != sig["challenge"]:
        return False
    left = pow(_SG, sig["response"], _SP)
    right = (sig["commitment"] * pow(public, sig["challenge"], _SP)) % _SP
    return left == right


@ability("schnorr_oneness_proof", "Schnorr oneness proof", 25, "crypto+agent")
def schnorr_oneness_proof(seed: int = 25) -> dict[str, Any]:
    """An agent proves it holds the fusion witness without revealing it."""
    witness, wrong = 7, 8
    public, public_wrong = pow(_SG, witness, _SP), pow(_SG, wrong, _SP)
    message = "oneness:fusion:cycle-25"
    sig = _schnorr_sign(witness, 3, message)
    accepted = _schnorr_verify(public, message, sig)
    rejected_wrong = _schnorr_verify(public_wrong, message, sig)
    tampered = dict(sig)
    tampered["response"] = (sig["response"] + 1) % _SQ
    rejected_tampered = _schnorr_verify(public, message, tampered)
    collisions = sum(_schnorr_verify(public, f"oneness:other-{i}", sig) for i in range(40))
    collision_rate = collisions / 40
    return _result("schnorr_oneness_proof",
                   {"group_order_bits": _SQ.bit_length(), "commitment": sig["commitment"],
                    "challenge": sig["challenge"], "response": sig["response"],
                    "honest_accepts": accepted, "wrong_witness_accepts": rejected_wrong,
                    "tampered_accepts": rejected_tampered,
                    "cross_message_collisions_of_40": collisions,
                    "cross_message_collision_rate": round(collision_rate, 4),
                    "chance_rate_for_this_group": round(1 / _SQ, 4)},
                   {"honest_prover_accepted": accepted,
                    "wrong_witness_rejected": not rejected_wrong,
                    "tampered_response_rejected": not rejected_tampered,
                    "cross_message_collisions_within_bound": collision_rate <= 0.25},
                   note="toy group of order 11: a replayed signature matches a different message "
                        "with probability 1/11 by construction, so the measured collision rate "
                        "is reported instead of being asserted to be zero")


# --------------------------------------------------------------------------- 26
_GF = 257


def _poly_eval(coefficients: list[int], x: int) -> int:
    acc = 0
    for coefficient in reversed(coefficients):
        acc = (acc * x + coefficient) % _GF
    return acc


def _lagrange_at_zero(points: list[tuple[int, int]]) -> int:
    total = 0
    for i, (xi, yi) in enumerate(points):
        num, den = 1, 1
        for j, (xj, _) in enumerate(points):
            if i == j:
                continue
            num = (num * (-xj)) % _GF
            den = (den * (xi - xj)) % _GF
        inverse = _inv(den, _GF)
        if inverse is None:
            return -1
        total = (total + yi * num * inverse) % _GF
    return total


@ability("shamir_state_split", "Shamir state split", 26, "crypto+collective")
def shamir_state_split(seed: int = 26) -> dict[str, Any]:
    """Split a state secret 3-of-5 and prove the threshold is exact."""
    from itertools import combinations

    rng = random.Random(seed)
    secret = int.from_bytes(_h("fusion-secret")[:2], "big") % (_GF - 1) + 1
    coefficients = [secret] + [rng.randrange(1, _GF) for _ in range(2)]
    shares = [(i, _poly_eval(coefficients, i)) for i in range(1, 6)]
    good = [_lagrange_at_zero(list(sub)) for sub in combinations(shares, 3)]
    bad = [_lagrange_at_zero(list(sub)) for sub in combinations(shares, 2)]
    return _result("shamir_state_split",
                   {"threshold": 3, "shares": 5, "secret": secret,
                    "subsets_of_3": len(good),
                    "reconstructed_exactly": sum(1 for v in good if v == secret),
                    "subsets_of_2": len(bad),
                    "two_share_matches_secret": sum(1 for v in bad if v == secret)},
                   {"all_three_share_subsets_exact": all(v == secret for v in good),
                    "no_two_share_subset_exact": all(v != secret for v in bad)})


# --------------------------------------------------------------------------- 27
@ability("quantum_random_beacon", "Quantum random beacon", 27, "quantum")
def quantum_random_beacon(seed: int = 27, shots: int = 256) -> dict[str, Any]:
    """Collect Bell-pair measurement outcomes and test them as a random beacon."""
    import cirq

    q = cirq.LineQubit.range(2)
    circuit = cirq.Circuit([cirq.H(q[0]), cirq.CNOT(q[0], q[1]),
                            cirq.measure(q[0], q[1], key="m")])
    result = cirq.Simulator(seed=seed).run(circuit, repetitions=shots)
    bits = [int(row[0]) for row in result.measurements["m"]]
    ones = sum(bits)
    n = len(bits)
    z_monobit = abs(ones - n / 2) / (math.sqrt(n) / 2)
    runs = 1 + sum(1 for i in range(1, n) if bits[i] != bits[i - 1])
    expected_runs = 1 + 2 * n * 0.25
    z_runs = abs(runs - expected_runs) / (math.sqrt(n) / 2)
    correlated = all(int(row[0]) == int(row[1]) for row in result.measurements["m"])
    return _result("quantum_random_beacon",
                   {"shots": n, "ones": ones, "monobit_z": round(z_monobit, 3),
                    "runs": runs, "expected_runs": expected_runs,
                    "runs_z": round(z_runs, 3), "bell_outcomes_correlated": correlated,
                    "circuit": str(circuit).replace("\n", " | ")},
                   {"monobit_within_1_percent": z_monobit < 2.575,
                    "runs_within_1_percent": z_runs < 2.575,
                    "bell_outcomes_correlated": correlated},
                   note="simulated Bell circuit (Cirq state-vector sampling with a fixed seed); "
                        "a 1% two-sided normal band is used for both statistics")


# --------------------------------------------------------------------------- 28
@ability("cross_language_parity", "Cross-language parity", 28, "middleware")
def cross_language_parity(seed: int = 28) -> dict[str, Any]:
    """Compile one operator IR to Python and JavaScript, run both, compare exactly."""
    from . import middleware

    ir = middleware.standard_ir()
    values = [-0.2, 0.0, 0.34, 0.5, 0.87, 1.4]
    reference = middleware.reference(ir, values)
    python_run = middleware.execute("python", ir, values)
    js_run = middleware.execute("javascript", ir, values)
    executed = python_run.get("mode") == "executed" and js_run.get("mode") == "executed"
    agreement = (executed and python_run.get("values") == js_run.get("values")
                 == reference["values"])
    return _result("cross_language_parity",
                   {"ir_ops": [op["op"] for op in ir["ops"]], "values_in": values,
                    "python": python_run.get("values"), "javascript": js_run.get("values"),
                    "reference": reference["values"],
                    "python_mode": python_run.get("mode"), "javascript_mode": js_run.get("mode"),
                    "javascript_error": js_run.get("error", "")},
                   {"both_targets_executed": executed, "values_identical": agreement},
                   note="executed, not compiled: the generated sources were run in scrubbed "
                        "subprocesses; only Python and JavaScript runtimes exist on this host")


# --------------------------------------------------------------------------- 29
@ability("phase_encoded_fusion", "Phase-encoded fusion", 29, "quantum+fusion")
def phase_encoded_fusion(seed: int = 29, shots: int = 400) -> dict[str, Any]:
    """Encode a fusion weight as a qubit phase and let interference pick the branch."""
    import cirq

    def run_phase(phi: float) -> float:
        q = cirq.LineQubit(0)
        circuit = cirq.Circuit([cirq.H(q), cirq.rz(phi)(q), cirq.H(q),
                                cirq.measure(q, key="m")])
        res = cirq.Simulator(seed=seed).run(circuit, repetitions=shots)
        return sum(int(row[0]) for row in res.measurements["m"]) / shots

    constructive, orthogonal, anti = run_phase(0.0), run_phase(math.pi / 2), run_phase(math.pi)
    return _result("phase_encoded_fusion",
                   {"p_one_constructive": constructive, "p_one_orthogonal": round(orthogonal, 4),
                    "p_one_anti_phase": anti, "shots": shots},
                   {"constructive_keeps_branch": constructive < 0.05,
                    "anti_phase_flips_branch": anti > 0.95,
                    "orthogonal_splits_branch": 0.4 < orthogonal < 0.6},
                   note="simulated single-qubit interference (Cirq, fixed seed); the fusion "
                        "weight is the phase, the decision is the measured branch")


# --------------------------------------------------------------------------- 30
@ability("byzantine_median_consensus", "Byzantine median consensus", 30, "agent+robustness")
def byzantine_median_consensus(seed: int = 30) -> dict[str, Any]:
    """Seven workers, three saturated outliers: median versus mean."""
    import statistics

    rng = random.Random(seed)
    labels = [0, 1] * 8
    honest = [[(0.78 if y == 1 else 0.22) + rng.gauss(0, 0.05) for y in labels] for _ in range(4)]
    byzantine = [[1.0 - float(y) for y in labels] for _ in range(3)]
    agents = honest + byzantine
    n = len(labels)
    median_scores = [statistics.median([a[i] for a in agents]) for i in range(n)]
    mean_scores = [sum(a[i] for a in agents) / len(agents) for i in range(n)]

    def accuracy(scores: list[float]) -> float:
        hits = sum(1 for s, y in zip(scores, labels) if (s >= 0.5) == (y == 1))
        return round(hits / n, 4)

    med_acc, mean_acc = accuracy(median_scores), accuracy(mean_scores)
    control = [[(0.78 if y == 1 else 0.22) + rng.gauss(0, 0.05) for y in labels] for _ in range(5)]
    control += [[1.0 - float(y) for y in labels] for _ in range(2)]
    control_median = accuracy([statistics.median([a[i] for a in control]) for i in range(n)])
    control_mean = accuracy([sum(a[i] for a in control) / len(control) for i in range(n)])
    return _result("byzantine_median_consensus",
                   {"workers": len(agents), "honest_workers": len(honest),
                    "byzantine_workers": len(byzantine),
                    "median_accuracy": med_acc, "mean_accuracy": mean_acc,
                    "median_scores": [round(v, 4) for v in median_scores[:4]],
                    "control_two_outliers_median_accuracy": control_median,
                    "control_two_outliers_mean_accuracy": control_mean},
                   {"median_recovers_truth": med_acc == 1.0,
                    "median_beats_mean": med_acc > mean_acc,
                    "two_outlier_control_survives_mean": control_mean == 1.0},
                   note="three of seven workers report saturated extremes: a minority defeats the "
                        "mean but not the median, which is the median's breakdown point. The run "
                        "also measures the two-outlier control, where the mean still survives")


# --------------------------------------------------------------------------- 31
@ability("reversible_fusion_ledger", "Reversible fusion ledger", 31, "ledger")
def reversible_fusion_ledger(seed: int = 31) -> dict[str, Any]:
    """Chain fusion steps with XOR so every step is reversible and tampering is localised."""
    steps = ["clean@1.0.0", "entropy_gate@1.1.0", "threshold@1.0.0", "rank_fuse@1.0.0"]
    masks = [int.from_bytes(_h(step)[:4], "big") for step in steps]
    payloads = [int.from_bytes(_h("payload", step)[:4], "big") for step in steps]
    chain: list[int] = []
    state = 0
    for mask, payload in zip(masks, payloads):
        state ^= mask
        state ^= payload
        chain.append(state)

    def first_mismatch(candidate: list[int]) -> int:
        for i, (a, b) in enumerate(zip(candidate, chain)):
            if a != b:
                return i
        return -1

    intact = first_mismatch(chain) == -1
    tampered = list(chain)
    tampered[1] ^= 0xFFFF
    index = first_mismatch(tampered)
    replayed = chain[-1]
    for mask, payload in zip(reversed(masks), reversed(payloads)):
        replayed ^= mask
        replayed ^= payload
    return _result("reversible_fusion_ledger",
                   {"steps": len(chain), "chain_head": chain[-1], "intact": intact,
                    "tamper_index": index, "reversed_state": replayed},
                   {"chain_verifies": intact, "tamper_localised_to_index_1": index == 1,
                    "reverse_reaches_origin": replayed == 0})


# --------------------------------------------------------------------------- 32
def _compare_early(a: bytes, b: bytes, counter: list[int]) -> bool:
    for x, y in zip(a, b):
        counter[0] += 1
        if x != y:
            return False
    return len(a) == len(b)


def _compare_constant(a: bytes, b: bytes, counter: list[int]) -> bool:
    diff = 0
    for x, y in zip(a, b):
        counter[0] += 1
        diff |= x ^ y
    return diff == 0 and len(a) == len(b)


@ability("constant_time_fusion", "Constant-time fusion", 32, "crypto+agent")
def constant_time_fusion(seed: int = 32) -> dict[str, Any]:
    """Show that an early-exit comparison leaks the matched prefix length and a full scan does not."""
    left = _h("fusion-mac", b"agent-0")
    near = bytearray(left)
    near[-1] ^= 0xFF
    far = bytearray(left)
    far[0] ^= 0xFF
    counters = {"early_far": [0], "early_near": [0], "ct_far": [0], "ct_near": [0]}
    _compare_early(left, bytes(far), counters["early_far"])
    _compare_early(left, bytes(near), counters["early_near"])
    _compare_constant(left, bytes(far), counters["ct_far"])
    _compare_constant(left, bytes(near), counters["ct_near"])
    early_gap = counters["early_near"][0] - counters["early_far"][0]
    ct_gap = counters["ct_near"][0] - counters["ct_far"][0]
    return _result("constant_time_fusion",
                   {"early_exit_comparisons": [counters["early_far"][0],
                                               counters["early_near"][0]],
                    "constant_time_comparisons": [counters["ct_far"][0], counters["ct_near"][0]],
                    "early_exit_gap": early_gap, "constant_time_gap": ct_gap},
                   {"early_exit_leaks_prefix": early_gap != 0,
                    "constant_time_has_no_gap": ct_gap == 0},
                   note="instrumented comparison count, not a wall-clock measurement; timing "
                        "attacks on real hardware are noisier than this counter")


# --------------------------------------------------------------------------- 33
@ability("entropy_gated_quorum", "Entropy-gated quorum", 33, "agent")
def entropy_gated_quorum(seed: int = 33) -> dict[str, Any]:
    """Accept a quorum only when the agents' disagreement entropy clears a gate."""
    labels = [0, 1] * 6
    base = [0.8 if y == 1 else 0.2 for y in labels]
    degenerate = [base, base, base, base, base]
    informative = [base,
                   [1.0 - v for v in base],
                   base,
                   [1.0 - v for v in base],
                   base]

    def mean_entropy(votes: list[list[float]]) -> float:
        total = 0.0
        for i in range(len(labels)):
            p = sum(1 for v in votes if v[i] >= 0.5) / len(votes)
            p = min(max(p, 1e-9), 1 - 1e-9)
            total += -(p * math.log2(p) + (1 - p) * math.log2(1 - p))
        return total / len(labels)

    gate = 0.2
    degenerate_h, informative_h = mean_entropy(degenerate), mean_entropy(informative)
    return _result("entropy_gated_quorum",
                   {"agents": len(degenerate), "gate_bits": gate,
                    "degenerate_entropy": round(degenerate_h, 6),
                    "informative_entropy": round(informative_h, 6)},
                   {"degenerate_quorum_rejected": degenerate_h < gate,
                    "informative_quorum_accepted": informative_h >= gate},
                   note="entropy is measured over the agents' thresholded votes per item; a "
                        "single worker cannot clear the gate on its own")


# --------------------------------------------------------------------------- 34
@ability("elliptic_aggregate_signature", "Elliptic aggregate signature", 34, "elliptic")
def elliptic_aggregate_signature(seed: int = 34) -> dict[str, Any]:
    """Aggregate two Schnorr signatures into one check on a small multiplicative group."""
    x1, x2, nonce1, nonce2 = 5, 9, 4, 6
    y1, y2 = pow(_SG, x1, _SP), pow(_SG, x2, _SP)
    r1, r2 = pow(_SG, nonce1, _SP), pow(_SG, nonce2, _SP)
    message = "aggregate:oneness:cycle-34"
    e = int.from_bytes(_h(str(r1 * r2), message)[:4], "big") % _SQ
    s = ((nonce1 + e * x1) + (nonce2 + e * x2)) % _SQ
    verified = pow(_SG, s, _SP) == ((r1 * r2) * pow(y1 * y2, e, _SP)) % _SP
    forged = pow(_SG, (s + 1) % _SQ, _SP) == ((r1 * r2) * pow(y1 * y2, e, _SP)) % _SP
    reused_k, recovered = 4, None
    for suffix in range(1, 12):
        commitment = pow(_SG, reused_k, _SP)
        e_a = int.from_bytes(_h(str(commitment), f"m1:{suffix}")[:4], "big") % _SQ
        e_b = int.from_bytes(_h(str(commitment), f"m2:{suffix}")[:4], "big") % _SQ
        inverse = _inv((e_a - e_b) % _SQ, _SQ)
        if inverse is None:
            continue
        s_a = (reused_k + e_a * x1) % _SQ
        s_b = (reused_k + e_b * x1) % _SQ
        recovered = ((s_a - s_b) * inverse) % _SQ
        break
    return _result("elliptic_aggregate_signature",
                   {"group_order": _SQ, "aggregate_response": s,
                    "aggregate_verifies": verified, "forged_verifies": forged,
                    "nonce_reuse_recovered_key": recovered, "expected_key": x1 % _SQ},
                   {"aggregate_verifies": verified,
                    "forgery_rejected": not forged,
                    "nonce_reuse_recovers_key": recovered == x1 % _SQ},
                   note="toy subgroup of order 11 mod 23 so the algebra is checkable by hand; "
                        "the nonce-reuse recovery is the real attack at toy scale")


# --------------------------------------------------------------------------- 35
_LWE_Q, _LWE_N = 97, 8


def _rounded_bit(value: int, q: int) -> int:
    return int(q // 4 <= value % q < 3 * q // 4)


@ability("lwe_key_encapsulation", "LWE key encapsulation", 35, "crypto+post-quantum")
def lwe_key_encapsulation(seed: int = 35, trials: int = 40) -> dict[str, Any]:
    """Measure decapsulation agreement of a rounded-product KEM, failure rate included."""
    rng = random.Random(seed)
    q, n = _LWE_Q, _LWE_N
    agreements = wrong_rounding = 0
    for _ in range(trials):
        matrix = [[rng.randrange(q) for _ in range(n)] for _ in range(n)]
        secret = [rng.choice([0, 1]) for _ in range(n)]
        error = [rng.choice([0, 1]) for _ in range(n)]
        public = [(sum(matrix[i][j] * secret[j] for j in range(n)) + error[i]) % q
                  for i in range(n)]
        pick = rng.sample(range(n), 2)
        r = [1 if i in pick else 0 for i in range(n)]
        u = [sum(matrix[i][j] * r[i] for i in range(n)) % q for j in range(n)]
        v_bob = sum(public[i] * r[i] for i in range(n)) % q
        v_alice = sum(secret[j] * u[j] for j in range(n)) % q
        agreements += int(_rounded_bit(v_bob, q) == _rounded_bit(v_alice, q))
        wrong_rounding += int(_rounded_bit(v_bob + q // 4, q) == _rounded_bit(v_alice, q))
    rate = agreements / trials
    wrong_rate = wrong_rounding / trials
    return _result("lwe_key_encapsulation",
                   {"dimension": n, "modulus": q, "trials": trials,
                    "agreement_rate": round(rate, 4),
                    "decapsulation_failure_rate": round(1 - rate, 4),
                    "wrong_rounding_agreement_rate": round(wrong_rate, 4)},
                   {"agreement_rate_at_least_0.85": rate >= 0.85,
                    "wrong_rounding_loses_the_key": wrong_rate <= rate - 0.2},
                   note="toy LWE instance with binary secret and error; the measured "
                        "decapsulation failure rate is reported as-is, without a reconciliation "
                        "step this lab has not implemented")


# --------------------------------------------------------------------------- 36
@ability("skill_provenance_chain", "Skill provenance chain", 36, "ledger+skills")
def skill_provenance_chain(seed: int = 36) -> dict[str, Any]:
    """Chain skill manifests with their version pins and detect a reordering."""
    import json

    manifests = [{"name": "read-burst", "version": "1.0.0",
                  "pins": {"graph": "g-1", "operator": "threshold@1.0.0"}},
                 {"name": "cloud-anomaly", "version": "1.1.0",
                  "pins": {"graph": "g-2", "operator": "entropy_gate@1.1.0"}},
                 {"name": "artifact-signature", "version": "2.0.0",
                  "pins": {"graph": "g-3", "operator": "clean@1.0.0"}},
                 {"name": "matrix-recovery", "version": "1.0.1",
                  "pins": {"graph": "g-4", "operator": "rank_fuse@1.0.0"}}]

    def chain_of(items: list[dict]) -> list[str]:
        previous, links = "genesis", []
        for item in items:
            payload = json.dumps(item, sort_keys=True, separators=(",", ":"))
            previous = _h(previous, payload).hex()
            links.append(previous)
        return links

    links = chain_of(manifests)
    reordered = [manifests[1], manifests[0], manifests[2], manifests[3]]
    broken = chain_of(reordered)
    return _result("skill_provenance_chain",
                   {"links": len(links), "head": links[-1][:32],
                    "reordered_head": broken[-1][:32],
                    "pins": [m["pins"]["graph"] for m in manifests]},
                   {"chain_head_matches_rebuild": chain_of(manifests)[-1] == links[-1],
                    "reordering_breaks_chain": broken[-1] != links[-1],
                    "every_link_distinct": len(set(links)) == len(links)},
                   note="hash chain over canonical JSON manifests; provenance only, not a "
                        "signature scheme")


# --------------------------------------------------------------------------- 37
def _keystream(nonce: str, length: int) -> bytes:
    out, counter = b"", 0
    while len(out) < length:
        out += _h(nonce, counter.to_bytes(4, "big"))
        counter += 1
    return out[:length]


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _ascii_score(data: bytes) -> float:
    return sum(1 for byte in data if byte < 0x80) / max(len(data), 1)


@ability("keystream_reuse_detector", "Keystream reuse detector", 37, "crypto")
def keystream_reuse_detector(seed: int = 37) -> dict[str, Any]:
    """Detect two ciphertexts that share a keystream, then recover the plaintext."""
    m1 = b"fusion ledger entry: agent-0 score 0.82 accept"
    m2 = b"fusion ledger entry: agent-1 score 0.19 reject"
    m3 = b"fusion ledger entry: agent-2 score 0.55 accept"
    shared = _keystream("nonce-A", len(m1))
    c1, c2 = _xor(m1, shared), _xor(m2, shared)
    c3 = _xor(m3, _keystream("nonce-B", len(m3)))
    reused_score = _ascii_score(_xor(c1, c2))
    independent_score = _ascii_score(_xor(c1, c3))
    recovered = _xor(c2, _xor(c1, m1))
    threshold = 0.85
    return _result("keystream_reuse_detector",
                   {"reused_pair_score": round(reused_score, 4),
                    "independent_pair_score": round(independent_score, 4),
                    "threshold": threshold,
                    "recovered_plaintext": recovered.decode("utf-8", "replace")},
                   {"reused_pair_flagged": reused_score >= threshold,
                    "independent_pair_not_flagged": independent_score < threshold,
                    "plaintext_recovered_exactly": recovered == m2},
                   note="SHA-256 counter-mode toy stream; the detector is the high-bit "
                        "statistic of the XOR, only meaningful for text-like payloads")


# --------------------------------------------------------------------------- 38
@ability("operator_grammar_search", "Operator grammar search", 38, "fusion+search")
def operator_grammar_search(seed: int = 38) -> dict[str, Any]:
    """Search a fixed operator grammar for the best composition and report the grammar."""
    from .graph import OPERATORS, accuracy
    from .models import AgentState

    rng = random.Random(seed)
    labels = [0, 1] * 6
    scores = [max(0.0, min(1.6, (0.72 if y == 1 else 0.34) + rng.gauss(0, 0.18)))
              for y in labels]
    seed_state = AgentState(agent_id="grammar-fixture", labels=labels, scores=scores)
    names = [("clean", "1.0.0"), ("normalize", "1.0.0"), ("threshold", "1.0.0"),
             ("entropy_gate", "1.1.0"), ("rank_fuse", "1.0.0")]
    grammar = [(a,) for a in names] + [(a, b) for a in names for b in names]
    rows: list[dict[str, Any]] = []
    for composition in grammar:
        state = seed_state.model_copy(deep=True)
        label = "->".join(f"{n}@{v}" for n, v in composition)
        try:
            for name, version in composition:
                state = OPERATORS.get(name, version)(state)
            rows.append({"composition": label, "accuracy": round(accuracy(state), 4)})
        except Exception as exc:  # a rejected composition is recorded, not hidden
            rows.append({"composition": label, "accuracy": None,
                         "error": f"{type(exc).__name__}: {exc}"[:120]})
    scored = [r for r in rows if r["accuracy"] is not None]
    best = max(scored, key=lambda r: r["accuracy"]) if scored else {"composition": "",
                                                                    "accuracy": 0.0}
    baseline = next((r["accuracy"] for r in scored
                     if r["composition"] == "threshold@1.0.0"), 0.0)
    return _result("operator_grammar_search",
                   {"grammar_size": len(grammar), "scored": len(scored),
                    "best_composition": best["composition"], "best_accuracy": best["accuracy"],
                    "baseline_accuracy": baseline,
                    "top_five": sorted(scored, key=lambda r: -r["accuracy"])[:5]},
                   {"every_candidate_scored": len(scored) == len(grammar),
                    "best_at_least_baseline": best["accuracy"] >= baseline},
                   note="the grammar is fixed to five registered operators and compositions of "
                        "length at most two; the search cannot invent an operator, so this is "
                        "not evidence of a new one")


# --------------------------------------------------------------------------- 39
_EC_P, _EC_A, _EC_B = 97, 0, 7


def _ec_on_curve(point: tuple[int, int] | None) -> bool:
    if point is None:
        return False
    x, y = point
    return (y * y - (x * x * x + _EC_A * x + _EC_B)) % _EC_P == 0


@ability("elliptic_invalid_curve_guard", "Invalid-curve guard", 39, "elliptic+crypto")
def elliptic_invalid_curve_guard(seed: int = 39) -> dict[str, Any]:
    """Reject off-curve points before any scalar multiplication touches them."""
    valid = None
    on_curve_x: list[int] = []
    for x in range(_EC_P):
        rhs = (x * x * x + _EC_A * x + _EC_B) % _EC_P
        for y in range(_EC_P):
            if (y * y) % _EC_P == rhs:
                on_curve_x.append(x)
                if valid is None:
                    valid = (x, y)
                break
    off_curve = (3, 4)
    accepted_valid = _ec_on_curve(valid)
    rejected_off = not _ec_on_curve(off_curve)
    return _result("elliptic_invalid_curve_guard",
                   {"curve": "y^2 = x^3 + 7 mod 97", "on_curve_x_values": len(on_curve_x),
                    "sample_point": valid, "off_curve_point": off_curve,
                    "valid_accepted": accepted_valid, "off_curve_rejected": rejected_off},
                   {"valid_point_accepted": accepted_valid,
                    "off_curve_point_rejected": rejected_off,
                    "point_at_infinity_rejected": not _ec_on_curve(None)},
                   note="exhaustive enumeration of the toy curve; the guard is the on-curve "
                        "equation check that invalid-curve attacks defeat when it is absent")


# --------------------------------------------------------------------------- 40
@ability("fusion_ability_audit", "Fusion ability audit", 40, "fusion+governance")
def fusion_ability_audit(seed: int = 40) -> dict[str, Any]:
    """Re-run every other chartered ability and confirm each returns a verdict."""
    from . import doctrine

    results: dict[str, bool] = {}
    problems: list[str] = []
    for aid, meta in ABILITIES.items():
        if aid == "fusion_ability_audit":
            continue
        try:
            outcome = meta["fn"](seed=meta["cycle"])
        except Exception as exc:
            problems.append(f"{aid}: {type(exc).__name__}: {exc}"[:160])
            continue
        if not isinstance(outcome.get("passed"), bool):
            problems.append(f"{aid}: no boolean verdict")
            continue
        results[aid] = outcome["passed"]
    registered = sorted(ABILITIES)
    advertised = sorted(doctrine.ability_ids())
    return _result("fusion_ability_audit",
                   {"audited": len(results), "passed": sum(results.values()),
                    "failed": sorted(k for k, v in results.items() if not v),
                    "problems": problems,
                    "registry_matches_doctrine": registered == advertised},
                   {"every_ability_ran": len(results) == len(ABILITIES) - 1,
                    "no_runner_problems": not problems,
                    "registry_matches_doctrine": registered == advertised,
                    "all_green": bool(results) and all(results.values())},
                   note="this audit is the ability that checks the others; its own verdict is "
                        "excluded from its own count by construction")


def run(ability_id: str, seed: int = 0) -> dict[str, Any]:
    """Run one chartered ability by id. Unknown ids raise; nothing is silently substituted."""
    meta = ABILITIES.get(ability_id)
    if meta is None:
        raise ValueError(f"unknown ability '{ability_id}'; known: {', '.join(sorted(ABILITIES))}")
    return meta["fn"](seed=seed) if seed else meta["fn"]()


def catalog() -> list[dict[str, Any]]:
    from . import doctrine

    described = {item["id"]: item for item in doctrine.ABILITIES}
    out = []
    for aid, meta in ABILITIES.items():
        entry = described.get(aid, {})
        out.append({"id": aid, "name": meta["name"], "cycle": meta["cycle"],
                    "domain": meta["domain"], "computation": entry.get("computation", ""),
                    "invariant": entry.get("invariant", "")})
    return sorted(out, key=lambda row: row["cycle"])


def run_all(seed: int = 0) -> dict[str, Any]:
    """Run all twenty abilities and summarise the verdicts."""
    rows = [run(aid, seed) for aid in ABILITIES]
    failed = [row["ability"] for row in rows if not row["passed"]]
    return {"rows": rows, "total": len(rows), "passed": len(rows) - len(failed),
            "failed": failed, "all_passed": not failed,
            "summary": f"{len(rows) - len(failed)}/{len(rows)} fusion abilities passed "
                       "their own invariants"}









