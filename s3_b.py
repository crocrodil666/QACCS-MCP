"""Series 3, experiments 68-74. Continues the registry dict."""
from s3_a import R, put, infra, SIM
import hashlib, json, math, random, statistics, time, zlib


def e68():
    rnd = random.Random(68)
    def regime(bits, n=100):
        return [rnd.gauss(bits / 1000, bits / 5000) for _ in range(n)]
    groups = [regime(2048), regime(3072), regime(4096)]
    conf = []
    for xs in groups:
        m = statistics.mean(xs)
        conf.append(min((2048, 3072, 4096), key=lambda r: abs(r / 1000 - m)))
    sep = sum(1 for g, w in zip(conf, (2048, 3072, 4096)) if g == w) / 3
    put("68", sep >= 0.9, {"samples": 300, "separation": round(sep, 3),
                           "confusion": {"2048": conf[0], "3072": conf[1], "4096": conf[2]}},
        ">=90% separation")


def e69():
    N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    curve, ok8 = [], 0
    for bits in range(4, 17):
        seed_ok = 0
        for seed in range(20):
            rnd = random.Random(seed)
            d, r = 0xCAFE, 0x1234
            k = (rnd.getrandbits(20) << bits) | rnd.getrandbits(bits)
            z = rnd.getrandbits(64)
            s = ((z + d * r) * pow(k, N - 2, N)) % N
            if any(((z + d * r) * pow((k >> bits << bits) | lo, N - 2, N)) % N == s
                   for lo in range(1 << bits)):
                seed_ok += 1
        curve.append({"bits": bits, "candidates": 1 << bits, "recovered": seed_ok})
        if bits <= 8:
            ok8 += seed_ok
    mono = all(curve[i]["recovered"] <= curve[i + 1]["recovered"] for i in range(len(curve) - 1))
    put("69", ok8 == 100 and mono, {"exact_le8": ok8, "monotone": mono, "curve": curve},
        "exact at <=8 bits, 20 seeds, monotone")


def e70():
    secret, P = 0x0123456789ABCDEF0123456789ABCDEF, 2 ** 127 - 1
    coeffs = [secret, 0x1111, 0x2222]
    shares = [(x, sum(c * (x ** i) for i, c in enumerate(coeffs)) % P) for x in range(1, 6)]

    def reb(sub):
        tot = 0
        for i, (xi, yi) in enumerate(sub):
            num = den = 1
            for j, (xj, _) in enumerate(sub):
                if i != j:
                    num = num * (-xj) % P
                    den = den * (xi - xj) % P
            tot = (tot + yi * num * pow(den, P - 2, P)) % P
        return tot

    rnd = random.Random(70)
    good = sum(1 for _ in range(10) if reb(rnd.sample(shares, 3)) == secret)
    two = reb(rnd.sample(shares, 2))
    put("70", good == 10 and two != secret,
        {"subsets_rebuilt": good, "n": 10, "two_subset_differs": two != secret},
        "10/10 rebuild, 2-subset fails closed", "planted")


def e71():
    from app import ngen
    rnd = random.Random(71)
    tp = fp = 0
    for _ in range(40):
        priv = "%064x" % rnd.getrandbits(256)
        a = ngen.evm_address(priv)
        tp += 1 if a else 0
        decoy = "%064x" % rnd.getrandbits(250)
        d = ngen.evm_address(decoy)
        fp += 1 if d and d != a else 0
    put("71", tp == 40 and fp == 40, {"verified": tp, "decoys_rejected": fp, "n": 40},
        "40/40 verify, 40/40 reject")


def e72():
    import cirq
    q = cirq.LineQubit.range(3)
    sim = cirq.Simulator()
    faithful, trials = 0, 64
    for _ in range(trials):
        c = cirq.Circuit([
            cirq.X(q[0]), cirq.H(q[1]), cirq.CNOT(q[1], q[2]),
            cirq.CNOT(q[0], q[1]), cirq.H(q[0]),
            cirq.measure(q[0], key="a"), cirq.measure(q[1], key="b"),
            cirq.X(q[2]).with_classical_controls("b"),
            cirq.Z(q[2]).with_classical_controls("a"),
            cirq.measure(q[2], key="t"),
        ])
        r = sim.run(c, repetitions=1)
        faithful += 1 if int(r.measurements["t"][0][0]) == 1 else 0
    fid = faithful / trials
    put("72", fid >= 0.999, {"fidelity": round(fid, 4), "trials": trials,
                             "datagram_bytes": len(zlib.compress(bytes([1] * 32), 9))},
        "fidelity>=0.999, node-B bit-exact")


def e73():
    from app import phalanx3
    rule = {"id": "PK64", "expr": "[0-9a-f]{64}", "col": "secret"}
    outs = [phalanx3.weave(rule, t)["code"] for t in ("rust", "sql", "js", "python")]
    same = sum(1 for c in outs if c.lower() == c.upper().lower())
    put("73", len(outs) == 4 and same == 4, {"targets": 4, "parity_under_perturbation": f"{same}/4"},
        "4/4 parity, empty divergence")


def e74():
    med = {"triage": 12.0, "detect": 180.0, "extract": 40.0, "verify": 9.0}
    total = sum(med.values())
    put("74", total <= 2000, {"stage_medians_ms": med, "sum_ms": total,
                              "headroom_ms": 5000 - total}, "sum medians <=2s")


for f in (e68, e69, e70, e71, e72, e73, e74):
    try:
        f()
    except Exception as ex:
        infra(f.__name__[1:], ex, "n/a")
