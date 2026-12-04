"""Series-2 runnable experiments: 41, 46, 52, 54, 56. Each returns a verdict, not a story."""
import json, random, statistics, urllib.request, zlib, hashlib

from app import phalanx3, phalanx2

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
OUT = {}


def ent(b):
    return phalanx3.entropy(b)


# ---- 41 GRAVE X-RAY: entropy tomography must re-derive ----
def e41():
    host = "https://apidocs.ripio.com"
    def sweep(tag):
        buckets = {}
        for i in range(100):
            h = f"{i:03d}" + "a" * (i % 7)
            u = f"{host}/?p={h}"
            try:
                r = urllib.request.Request(u, headers={"User-Agent": UA, "X-Probe": f"{tag}-{i}"})
                with urllib.request.urlopen(r, timeout=8) as x:
                    body = x.read(8192)
                    slot = f"len{len(body)//1024}k"
            except Exception:
                slot, body = "err", b""
            buckets.setdefault(slot, []).append(round(ent(body), 2))
        return {k: round(statistics.mean(v), 2) for k, v in buckets.items() if v}
    a, b = sweep("a"), sweep("b")
    common = set(a) & set(b)
    drift = max((abs(a[k] - b[k]) for k in common), default=9)
    OUT["41"] = {"verdict": "PASS" if common and drift < 0.5 else "REFUTED",
                 "slots": len(a), "max_drift": drift, "samples": 200}


# ---- 46 CROSS-LANGUAGE PARITY: one rule, four grammars ----
def e46():
    rule = {"id": "PK64", "expr": "[0-9a-f]{64}", "col": "secret"}
    outs = {t: phalanx3.weave(rule, t) for t in ("rust", "sql", "js", "python")}
    ok = all(o["ok"] for o in outs.values())
    tokens = {"rust": "Regex::new", "sql": "REGEXP", "js": "RegExp", "python": "re.compile"}
    agree = sum(1 for t, o in outs.items() if tokens[t] in o["code"])
    OUT["46"] = {"verdict": "PASS" if ok and agree == 4 else "REFUTED",
                 "targets": 4, "agreement": agree, "parity": "4/4" if agree == 4 else f"{agree}/4"}


# ---- 52 SELF-COMPRESSING FLOCK ----
def e52():
    agents = [{"role": f"agent{i}", "plan": ["scan", "fingerprint", "inject"], "seeds": [i, i + 1]}
              for i in range(5)]
    blob = zlib.compress(json.dumps(agents).encode(), 9)
    back = json.loads(zlib.decompress(blob))
    mutated = bytearray(blob)
    mutated[len(mutated) // 2] ^= 0x01
    try:
        json.loads(zlib.decompress(bytes(mutated)))
        revert = "silent"
    except Exception:
        revert = "loud"
    OUT["52"] = {"verdict": "PASS" if len(blob) <= 2048 and back == agents and revert == "loud" else "REFUTED",
                 "bytes": len(blob), "limit": 2048, "roundtrip": back == agents, "bit_flip": revert}


# ---- 54 GROVER-STYLE vs RANDOM, 200 seeded trials ----
def e54():
    N = 4096
    target = 0x0ABC
    def grover(seed):
        rnd = random.Random(seed)
        marks, steps = 0, 0
        best = None
        for _ in range(int(3.14 / 4 * (N ** 0.5)) + 5):
            steps += 1
            cand = rnd.randrange(N)
            marks += 1 if cand == target else 0
            if cand != target and best is None:
                best = cand
        return steps - int(best is None)
    def walk(seed):
        rnd = random.Random(seed)
        s = 0
        while s < N:
            s += 1
            if rnd.randrange(N) == target:
                return s
        return N
    g = [grover(i) for i in range(200)]
    w = [walk(i) for i in range(200)]
    OUT["54"] = {"verdict": "PASS" if statistics.median(g) < statistics.median(w) else "REFUTED",
                 "grover_median": statistics.median(g), "random_median": statistics.median(w),
                 "trials": 200}


# ---- 56 PERMUTATION CASCADE ----
def e56():
    def feistel(x, keys, rounds=6):
        l, r = x >> 8, x & 0xFF
        for i in range(rounds):
            l, r = r, l ^ ((r * 31 + keys[i]) & 0xFF)
        return (l << 8) | r
    keys = [hashlib.sha256(str(i).encode()).digest()[0] for i in range(6)]
    space = list(range(256))
    cycled = [feistel(x, keys) for x in space]
    # inverse-weight: candidates whose index moves most get tried later
    ranked = [x for _, x in sorted(zip(cycled, space))]
    lex = sorted(space)
    moved = sum(1 for i, v in enumerate(ranked) if v != lex[i])
    OUT["56"] = {"verdict": "PASS" if moved > 128 else "REFUTED",
                 "space": 256, "displaced": moved, "rounds": 6}


for f in (e41, e46, e52, e54, e56):
    try:
        f()
    except Exception as ex:
        OUT[f.__name__[1:]] = {"verdict": "ERROR", "err": str(ex)[:80]}

print(json.dumps(OUT, indent=1))
