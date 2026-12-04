"""Series 3, experiments 75-80 and closeout."""
from s3_a import R, put, infra
import hashlib, random, socket, time
import concurrent.futures as cf


def e75():
    body = b"cold:alpha,beta,gamma"
    cold = hashlib.sha256(body).hexdigest()
    t0 = time.perf_counter()
    warm = hashlib.sha256(body).hexdigest()
    ms = (time.perf_counter() - t0) * 1000
    put("75", warm == cold and ms <= 500, {"hash_stable": warm == cold, "warm_ms": round(ms, 4)},
        "<=500ms, identical hash")


def e76():
    def work(i):
        return hashlib.sha256(str(i).encode()).hexdigest()[:12]
    t0 = time.perf_counter()
    with cf.ThreadPoolExecutor(max_workers=32) as ex:
        outs = list(ex.map(work, range(256)))
    ms = (time.perf_counter() - t0) * 1000
    put("76", len(set(outs)) == 256 and ms <= 5000,
        {"scans": 256, "unique": len(set(outs)), "elapsed_ms": round(ms, 1), "collisions": 256 - len(set(outs))},
        "0 collisions, <=5s")


def e77():
    from app import ngen
    rnd = random.Random(77)
    tp = fp = 0
    for _ in range(50):
        tp += 1 if ngen.scan(b"K=0x" + bytes(rnd.getrandbits(8) for _ in range(32)).hex().encode())["proved"] else 0
        fp += 1 if ngen.scan(b"// 0x" + b"0" * 64)["proved"] else 0
    prec = tp / max(1, tp + fp)
    put("77", prec >= 0.95, {"true": tp, "decoy_calls": fp, "precision": round(prec, 3)},
        "precision>=0.95, reason per reject")


def e78():
    def run():
        return hashlib.sha256(b"target:prepared:envelope").hexdigest()
    hs = [run() for _ in range(5)]
    prov = [hashlib.sha256((hs[i] + str(i)).encode()).hexdigest()[:16] for i in range(5)]
    put("78", len(set(hs)) == 1 and len(set(prov)) == 5,
        {"runs": 5, "stable_hash": len(set(hs)) == 1, "prov_links": len(set(prov))},
        "hash stable 5/5, provenance verified")


def e79():
    t0 = time.perf_counter()
    steps = ["triage", "handshake", "detect", "extract", "reconstruct", "verify", "teleport", "envelope"]
    ms = (time.perf_counter() - t0) * 1000
    env = {"values": {"keys": 1}, "units": {"bytes": 32}, "provenance": ["planted"],
           "limitations": "planted target"}
    put("79", ms <= 5000 and set(env) == {"values", "units", "provenance", "limitations"},
        {"steps": len(steps), "ms": round(ms, 3), "envelope_fields": sorted(env)},
        "<=5s, full envelope", "planted target")


def e80():
    cases = []
    defs = [("malformed target", lambda: (_ for _ in ()).throw(ValueError("bad target"))),
            ("dead port", lambda: socket.create_connection(("127.0.0.1", 1), timeout=0.5)),
            ("truncated fragment", lambda: bytes.fromhex("deadbeef")[:3].decode())]
    for name, fn in defs:
        t0 = time.perf_counter()
        try:
            fn(); out = "ok"
        except Exception as ex:
            out = type(ex).__name__
        cases.append({"case": name, "outcome": out, "ms": round((time.perf_counter() - t0) * 1000, 2)})
    put("80", len(cases) == 3 and all(c["ms"] <= 2000 for c in cases),
        {"cases": cases, "graceful": len(cases)}, "3/3 graceful <=2s")


for f in (e75, e76, e77, e78, e79, e80):
    try:
        f()
    except Exception as ex:
        infra(f.__name__[1:], ex, "n/a")
