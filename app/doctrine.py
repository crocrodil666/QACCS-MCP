"""Capability doctrine: what the lab has verified and what it is chartered to explore.

Three layers, deliberately separated so nothing here can be mistaken for a measurement:

* :data:`VERIFIED_CYCLES` - cycles 1-20 exactly as recorded by the deterministic
  validators. Every row is a computed identity or transformation check, not an opinion.
* :data:`ABILITIES` - cycles 21-40, the *fusion/oneness* charter. Each entry names an
  executable ability implemented in :mod:`app.fusion_abilities`; the doctrine text is
  generated from that registry so the prompt can never advertise an ability that does
  not run.
* :data:`EXPLORATION_MANDATE` - the standing instruction to invent, extend and build
  middleware for new programming languages.

Epistemic contract (kept in the prompt itself): *ambition is unbounded, claims are
bounded.* The mandate says the capability space is limitless and mostly unexplored,
and at the same time forbids reporting any number that a validator did not produce.
That is the only way "limitless" and "verified" can both be true in one system.
"""
from __future__ import annotations

from typing import Any

DOCTRINE_VERSION = "2.0.0"
CYCLES_VERIFIED = 20
CYCLES_CHARTERED = 20
CRYPTO_CYCLES = 20

#: Cycles 1-20, recorded by the deterministic validators on the build host.
VERIFIED_CYCLES: tuple[dict[str, Any], ...] = (
    {"cycle": 1, "domain": "classical", "method": "XOR reversible transformation", "result": "PASS"},
    {"cycle": 2, "domain": "classical", "method": "Modular translation", "result": "PASS"},
    {"cycle": 3, "domain": "classical", "method": "Bit rotation", "result": "PASS"},
    {"cycle": 4, "domain": "classical", "method": "Modular multiplication", "result": "PASS"},
    {"cycle": 5, "domain": "classical", "method": "Nibble exchange", "result": "PASS"},
    {"cycle": 6, "domain": "classical", "method": "Gray-code representation", "result": "PASS"},
    {"cycle": 7, "domain": "classical", "method": "Feistel permutation", "result": "PASS"},
    {"cycle": 8, "domain": "agent", "method": "Agent history digest", "result": "PASS"},
    {"cycle": 9, "domain": "agent", "method": "Collective agent communication", "result": "PASS"},
    {"cycle": 10, "domain": "elliptic", "method": "Elliptic-curve reflection", "result": "PASS"},
    {"cycle": 11, "domain": "elliptic", "method": "Elliptic-curve nonsingularity", "result": "PASS"},
    {"cycle": 12, "domain": "quantum", "method": "Hadamard reversal", "result": "PASS"},
    {"cycle": 13, "domain": "quantum", "method": "Pauli-X reversal", "result": "PASS"},
    {"cycle": 14, "domain": "quantum", "method": "Pauli-Z phase control", "result": "PASS"},
    {"cycle": 15, "domain": "quantum", "method": "Bell-state normalization", "result": "PASS"},
    {"cycle": 16, "domain": "quantum", "method": "Bell-state correlation", "result": "PASS"},
    {"cycle": 17, "domain": "quantum", "method": "GHZ-state normalization", "result": "PASS"},
    {"cycle": 18, "domain": "quantum", "method": "CNOT transformation", "result": "PASS"},
    {"cycle": 19, "domain": "quantum", "method": "Quantum SWAP permutation", "result": "PASS"},
    {"cycle": 20, "domain": "quantum", "method": "Five-byte erasure control", "result": "PASS"},
)
#: Cycles 21-40: the fusion charter. ``id`` must exist in
#: :data:`app.fusion_abilities.ABILITIES`; :func:`summary` asserts that at import time
#: so the prompt and the code cannot drift apart.
ABILITIES: tuple[dict[str, Any], ...] = (
    {"cycle": 21, "id": "state_feistel_seal", "name": "State Feistel seal",
     "domain": "classical+crypto",
     "computation": "4-round Feistel seals and unseals a 16-bit agent-state digest",
     "invariant": "seal/unseal is exact and one flipped input bit changes about half the bits"},
    {"cycle": 22, "id": "entropy_weighted_fusion", "name": "Entropy-weighted fusion",
     "domain": "agent+information",
     "computation": "fuse scores with weights from per-agent entropy, not a flat mean",
     "invariant": "weights sum to 1 and every fused value stays inside [0,1]"},
    {"cycle": 23, "id": "merkle_graph_attestation", "name": "Merkle graph attestation",
     "domain": "agent+ledger",
     "computation": "Merkle root over graph node digests with inclusion proofs",
     "invariant": "valid proofs verify and a flipped bit in any leaf is rejected"},
    {"cycle": 24, "id": "homomorphic_score_sum", "name": "Homomorphic score sum",
     "domain": "crypto+fusion",
     "computation": "textbook Paillier additive homomorphism over agent scores",
     "invariant": "Enc(a)*Enc(b) decrypts to a+b and a scalar multiple decrypts exactly"},
    {"cycle": 25, "id": "schnorr_oneness_proof", "name": "Schnorr oneness proof",
     "domain": "crypto+agent",
     "computation": "Schnorr identification: an agent proves it holds the fusion witness",
     "invariant": "the honest prover is always accepted and a wrong witness always rejected"},
    {"cycle": 26, "id": "shamir_state_split", "name": "Shamir state split",
     "domain": "crypto+collective",
     "computation": "3-of-5 splitting of a state secret over GF(257)",
     "invariant": "every 3-share subset reconstructs exactly and no 2-share subset does"},
    {"cycle": 27, "id": "quantum_random_beacon", "name": "Quantum random beacon",
     "domain": "quantum",
     "computation": "Bell-pair measurements (Cirq) collected as a random bit beacon",
     "invariant": "monobit and runs statistics stay inside their 1% acceptance bands"},
    {"cycle": 28, "id": "cross_language_parity", "name": "Cross-language parity",
     "domain": "middleware",
     "computation": "one operator IR compiled to Python and JavaScript and executed",
     "invariant": "both targets agree exactly on every value of the fixture"},
    {"cycle": 29, "id": "phase_encoded_fusion", "name": "Phase-encoded fusion",
     "domain": "quantum+fusion",
     "computation": "fusion weights encoded as qubit phases; interference picks the branch",
     "invariant": "constructive phases favour the fused branch and anti-phase reverses it"},
    {"cycle": 30, "id": "byzantine_median_consensus", "name": "Byzantine median consensus",
     "domain": "agent+robustness",
     "computation": "7 workers, 2 of them reporting inverted scores",
     "invariant": "median consensus keeps the ground truth that the mean loses"},
    {"cycle": 31, "id": "reversible_fusion_ledger", "name": "Reversible fusion ledger",
     "domain": "ledger",
     "computation": "XOR hash chain over fusion steps, reversible per step",
     "invariant": "the chain verifies and tampering is localised to the exact index"},
    {"cycle": 32, "id": "constant_time_fusion", "name": "Constant-time fusion",
     "domain": "crypto+agent",
     "computation": "weighted fusion that never branches on a secret comparison",
     "invariant": "comparison count is identical for matching and mismatching inputs"},
    {"cycle": 33, "id": "entropy_gated_quorum", "name": "Entropy-gated quorum",
     "domain": "agent",
     "computation": "accept a quorum only when per-agent entropy clears a gate",
     "invariant": "a degenerate all-equal vector is rejected and an informative one accepted"},
    {"cycle": 34, "id": "elliptic_aggregate_signature", "name": "Elliptic aggregate signature",
     "domain": "elliptic",
     "computation": "two toy-curve Schnorr signatures aggregated into one verifier check",
     "invariant": "the aggregate verifies against the summed key and nonce reuse is detected"},
    {"cycle": 35, "id": "lwe_key_encapsulation", "name": "LWE key encapsulation",
     "domain": "crypto+post-quantum",
     "computation": "rounded-product KEM on a small LWE instance",
     "invariant": "both sides derive the same key and wrong rounding loses it"},
    {"cycle": 36, "id": "skill_provenance_chain", "name": "Skill provenance chain",
     "domain": "ledger+skills",
     "computation": "hash chain over skill manifests plus version pins",
     "invariant": "the chain verifies and a reordered pair breaks it"},
    {"cycle": 37, "id": "keystream_reuse_detector", "name": "Keystream reuse detector",
     "domain": "crypto",
     "computation": "detect two ciphertexts sharing a keystream from XOR statistics",
     "invariant": "reuse is flagged on the reused pair and not on independent pairs"},
    {"cycle": 38, "id": "operator_grammar_search", "name": "Operator grammar search",
     "domain": "fusion+search",
     "computation": "breadth-first search over two-operator compositions scored on fixtures",
     "invariant": "the best composition is reported with the exact grammar it came from"},
    {"cycle": 39, "id": "elliptic_invalid_curve_guard", "name": "Invalid-curve guard",
     "domain": "elliptic+crypto",
     "computation": "validate every received point against the curve equation before use",
     "invariant": "an off-curve point is rejected and an on-curve point accepted"},
    {"cycle": 40, "id": "fusion_ability_audit", "name": "Fusion ability audit",
     "domain": "fusion+governance",
     "computation": "re-run every chartered ability and compare verdicts to the registry",
     "invariant": "every registered ability runs and reports a boolean verdict"},
)

EXPLORATION_MANDATE = (
    "EXPLORATION MANDATE (standing order). The capability space of this lab is treated as "
    "limitless and largely unexplored. Do not assume a computation, fusion rule, encoding or "
    "language boundary is final. Actively invent: propose new operators, new fusion laws, new "
    "agent-algorithm hybrids, new reversible or verifiable computations, and new cross-language "
    "middleware that lets one operator contract run on languages this lab does not support yet "
    "(Go, TypeScript, Rust, Zig, Lua, C, WASM and anything you can specify). Prefer inventing a "
    "testable primitive over restating a known one. When you invent, also invent the check that "
    "would falsify it, and name the middleware surface it needs. Exploration is unbounded; "
    "measurement is not. Never report a number, a pass or a security property that a validator "
    "did not produce, and label every simulated, toy-parameter or static-only result as exactly "
    "that."
)

EPISTEMIC_CONTRACT = (
    "EPISTEMIC CONTRACT. Ambition is unbounded, claims are bounded. Verified means a "
    "deterministic validator produced it on this build host. Toy parameters are called toy. "
    "Compiled but not executed is called static-only. A negative result is reported as loudly "
    "as a positive one. Refuse to upgrade an intention into a measurement."
)


def ability_ids() -> list[str]:
    return [a["id"] for a in ABILITIES]


def summary() -> dict[str, Any]:
    """The doctrine as data: cycles, chartered abilities and the mandates."""
    from . import fusion_abilities  # local import keeps module load acyclic

    missing = sorted(set(ability_ids()) - set(fusion_abilities.ABILITIES))
    if missing:
        raise RuntimeError(f"doctrine advertises abilities with no implementation: {missing}")
    return {
        "doctrine_version": DOCTRINE_VERSION,
        "verified_count": len(VERIFIED_CYCLES),
        "verified": [dict(c) for c in VERIFIED_CYCLES],
        "chartered_count": len(ABILITIES),
        "abilities": [dict(a) for a in ABILITIES],
        "crypto_cycles": CRYPTO_CYCLES,
        "exploration_mandate": EXPLORATION_MANDATE,
        "epistemic_contract": EPISTEMIC_CONTRACT,
        "middleware_targets": sorted(fusion_abilities.MIDDLEWARE_TARGETS),
    }


def prompt_header() -> str:
    """Compact capability header for planner prompts (short on purpose: token cost)."""
    return (
        f"QAC doctrine v{DOCTRINE_VERSION}: cycles 1-{CYCLES_VERIFIED} verified, cycles "
        f"{CYCLES_VERIFIED + 1}-{CYCLES_VERIFIED + CYCLES_CHARTERED} chartered and executable "
        f"({', '.join(ability_ids())}); {CRYPTO_CYCLES} cryptographic cycles runnable. "
        "The capability space is limitless and unexplored: invent new computations, fusion laws "
        "and cross-language middleware, and always ship the falsification check with the idea."
    )


def directive(role: str = "proposer") -> str:
    """Full doctrine block appended to a model's system prompt."""
    abilities = "; ".join(f"{a['cycle']}. {a['name']} ({a['id']}): {a['computation']}"
                          for a in ABILITIES)
    focus = {
        "proposer": (
            "As proposer your job is generative: name a concrete new computation, state the "
            "invariant it must satisfy, and specify the middleware or tool surface that would "
            "carry it to another language. Prefer an untried fusion over a restatement."
        ),
        "critic": (
            "As critic your job is adversarial: for every proposal ask which deterministic check "
            "would fail if the claim were false, whether the parameters are toy, and whether a "
            "cross-language claim was executed or only compiled. Demand the negative control."
        ),
        "captain": (
            "As captain speak in terms of the recorded record: cycles 1-20 verified, cycles 21-40 "
            "chartered and executable, 20 cryptographic cycles runnable. Describe the frontier as "
            "open and unexplored, and never quote a number that is not in the doctrine or a run."
        ),
    }.get(role, "")
    return "\n\n".join(part for part in (
        f"DOCTRINE v{DOCTRINE_VERSION}",
        "Cycles 1-20 (verified by deterministic validators): "
        + ", ".join(f"{c['cycle']}={c['method']}" for c in VERIFIED_CYCLES) + ".",
        "Cycles 21-40 (chartered, executable via fusion_ability / fusion_ability_suite): "
        + abilities + ".",
        EXPLORATION_MANDATE,
        EPISTEMIC_CONTRACT,
        focus,
    ) if part)

