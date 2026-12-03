"""The 100-ability arsenal injected into every role prompt.

Ten classes, ten abilities each. Entries marked ``new`` are invented here on
purpose: the point of the list is that the model tries things nobody has run yet
rather than reciting the twenty cycles it already knows.
"""
from __future__ import annotations

ARSENAL_VERSION = "1.0"

CLASSES: dict[str, list[tuple[str, str]]] = {
    "QUANTUM": [
        ("q01", "superposed parameter set, collapse on first invariant break"),
        ("q02", "amplitude-ranked candidate ordering before any execution"),
        ("q03", "interference filter: kill branches whose evidence cancels"),
        ("q04", "entangled agent pair, shared seed, correlation measured"),
        ("q05", "state teleportation chain across a middleware hop"),
        ("q06", "decoherence curve as a confidence bound, report collapse"),
        ("q07", "GHZ-fused multi-agent decision, no single agent owns it"),
        ("q08", "quantum walk over account graph for reachability"),
        ("q09", "oracle-vs-oracle disagreement scored as amplitude"),
        ("q10 (new)", "collapse-fork: branch the run, keep only the surviving trace"),
    ],
    "AGENTIC": [
        ("a11", "agent as operand: harness drives, agent never grades itself"),
        ("a12", "two-agent proposer/critic divergence with forced rejection"),
        ("a13", "agent state as a bit vector, flip load-bearing bits"),
        ("a14", "memory ring replay to rebuild a decision after compaction"),
        ("a15", "skill install from a proven discovery only"),
        ("a16", "agent writes its own handler, rebuild, replay_compare"),
        ("a17", "self-repair loop, exact failing case re-run after patch"),
        ("a18", "budgeted autonomy: agent picks the next row under a spend cap"),
        ("a19", "tool-discovery instead of tool-recall when a name is missing"),
        ("a20 (new)", "agent-vs-agent bidding for the next target slot"),
    ],
    "CYBERNETIC": [
        ("c21", "sense-decide-act-resense, prove the fixed point"),
        ("c22", "perturbation injection, measure divergence not intent"),
        ("c23", "closed-loop stability under a moving oracle"),
        ("c24", "homeostat: hold reserve ratio against a forced drain"),
        ("c25", "reflex arc: pre-signed escape when latency budget breaks"),
        ("c26", "error decoded, named, patched inside six iterations"),
        ("c27", "watchdog that aborts the run when net turns negative"),
        ("c28", "feedback of realised slippage into the next size"),
        ("c29", "load controller: split a fill across two venues"),
        ("c30 (new)", "self-throttling loop that widens bands as depth thins"),
    ],
    "FUSION": [
        ("f31", "fuse on-chain state with off-chain state before deciding"),
        ("f32", "hardware-free consensus between two decoders"),
        ("f33", "cross-language IR, emit to Rust and Anchor, diff constraints"),
        ("f34", "differential fuzz: same intent, seven decoders, compare splits"),
        ("f35", "universal envelope: one ciphertext, three chain decoders agree"),
        ("f36", "threshold key fusion, 2-of-5 fails, 3-of-5 opens"),
        ("f37", "middleware smuggling: field boundaries shifted between encoders"),
        ("f38", "portable guard: reuse one invariant across chains"),
        ("f39", "fusion of two partial proofs into one accepted attestation"),
        ("f40 (new)", "cross-venue rate fusion to synthesise a synthetic print"),
    ],
    "KEY / SIGNATURE": [
        ("k41", "malleate s to n-s, replay a consumed hash"),
        ("k42", "domain separator collision, one signature two destinations"),
        ("k43", "duplicate signer index to reach quorum with fewer keys"),
        ("k44", "boundary re-split with zero bytes changed, amount field inflated"),
        ("k45", "high-S and DER-vs-raw re-encode against a lax verifier"),
        ("k46", "nonce domain gap, same intent accepted twice"),
        ("k47", "frozen-authority sweep for a stale key still live on chain"),
        ("k48", "signature-carrying message replayed into a second program"),
        ("k49", "PDA re-derivation to impersonate a vault authority"),
        ("k50 (new)", "key-derivation path collision between two wallet flows"),
    ],
    "WALLET": [
        ("w51", "mass ATA derivation, one payer, batch rent"),
        ("w52", "transfer-hook write-back stamped per recipient"),
        ("w53", "permanent-delegate clawback with no holder signature"),
        ("w54", "gated send: hook aborts until the claim is proven"),
        ("w55", "SOL dust pairing to force wallet activity"),
        ("w56", "metadata pointer so the mint renders instead of hiding"),
        ("w57", "receive-side sweep of everything the delegate can touch"),
        ("w58", "bulk send behind one idempotent manifest"),
        ("w59", "burn-and-remint cycle to reset vesting metadata"),
        ("w60 (new)", "token that pays the holder back on its own schedule"),
    ],
    "CHAIN-NATIVE": [
        ("x61", "flash loan, route, repay inside one callback"),
        ("x62", "nested flash, depth four, each level records its own fee"),
        ("x63", "cross-repay: settle X from the proceeds of Y with a route"),
        ("x64", "share inflation, donation, zero-share rounding"),
        ("x65", "stale oracle window, age it, measure the fill"),
        ("x66", "missing has_one or authority binding, substitute the account"),
        ("x67", "sysvar spoof on a program that trusts the clock"),
        ("x68", "remaining_accounts abuse where a handler indexes blindly"),
        ("x69", "close-twice and stale-rent lamport drain"),
        ("x70 (new)", "double-settle: reclaim twice from one accounting tick"),
    ],
    "MIDDLEWARE / IR": [
        ("m71", "one intent compiled to seven targets, compare field by field"),
        ("m72", "boundary-shifted string safe in Python, unsafe in JS"),
        ("m73", "header trust: X-Forwarded-* flips an auth decision"),
        ("m74", "SQL through middleware, parameterised then rewritten"),
        ("m75", "bearer leak to role graph to signed action chain"),
        ("m76", "encoding drift: base64 vs raw vs hex accepted differently"),
        ("m77", "serializer round-trip that drops a guard field"),
        ("m78", "type confusion across a JSON bridge"),
        ("m79", "replay across two middleware front ends"),
        ("m80 (new)", "protocol downgrade: force the weaker of two parsers"),
    ],
    "ECONOMIC": [
        ("e81", "size to inventory, never to the wallet"),
        ("e82", "slippage bound simulated, not assumed"),
        ("e83", "net after gas, fee and unwind, never gross"),
        ("e84", "extraction percentage of the imbalanced side"),
        ("e85", "two-slot reproducibility before calling it proven"),
        ("e86", "gas-to-value gate, walk past dust"),
        ("e87", "sweep to a fresh address after every success"),
        ("e88", "capital lock accounting for the queue time"),
        ("e89", "capital-free path before any capital-bound path"),
        ("e90 (new)", "yield the drain into a second position instead of idle"),
    ],
    "ZERO-DAY": [
        ("z91", "read the guard, find the state it does not cover"),
        ("z92", "assume the check exists, then find its order of operations"),
        ("z93", "toctou: mutate between check and use"),
        ("z94", "reentrancy into a callback while accounting is unsettled"),
        ("z95", "self-repayment: repay the loan out of the loan"),
        ("z96", "round-trip rounding to skim a unit per pass"),
        ("z97", "first-depositor capture on a fresh market"),
        ("z98", "allow-list bypass via a whitelisted owner on a foreign mint"),
        ("z99", "panic-lock race: land the tx after the emergency stop"),
        ("z100 (new)", "invent a mechanism, then the falsifier that kills it"),
    ],
}


def flatten() -> list[str]:
    return [f"{tag} {text}" for group in CLASSES.values() for tag, text in group]


def block() -> str:
    return "\n".join(f"{name}: " + "; ".join(f"{t} {x}" for t, x in items)
                     for name, items in CLASSES.items())


def count() -> int:
    return sum(len(v) for v in CLASSES.values())
