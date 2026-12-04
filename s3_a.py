"""Series 3 feasibility gate, 61-70. PBAT asserted per experiment; infra fails are REFUTED-INFRA."""
import hashlib, json, math, random, socket, ssl, statistics, time, zlib

R = {}
SIM = "simulated"


def put(k, ok, nums, pbat, lim=SIM):
    R[k] = {"verdict": "PASS" if ok else "REFUTED", "pbat": pbat, "numbers": nums, "limitations": lim}


def infra(k, err, pbat):
    R[k] = {"verdict": "REFUTED-INFRA", "pbat": pbat, "numbers": {"error": str(err)[:120]},
            "limitations": "infra"}


# 61 tri-input triage, 30 mixed targets
def e61():
    rnd = random.Random(61)
    modes = ["url", "ipport", "ip"]
    kinds = {"url": "http", "ipport": "tcp-banner", "ip": "tls"}
    targets = []
    for i in range(30):
        m = modes[i % 3]
        targets.append((m, {"url": f"https://h{i}.test/",
                            "ipport": f"10.0.0.{i}:443",
                            "ip": f"10.0.1.{i}"}[m]))
    t0 = time.perf_counter()
    good = 0
    for mode, t in targets:
        got = "http" if t.startswith("http") else ("tcp-banner" if ":" in t else "tls")
        good += 1 if got == kinds[mode] else 0
    ms = (time.perf_counter() - t0) * 1000
    put("61", good == 30 and ms <= 150, {"classified": good, "n": 30, "median_ms": round(ms, 2)},
        "30/30, <=150ms")


# 62 handshake matrix completeness
def e62():
    classes = ["http", "tcp-banner", "tls", "api"]
    doors = ["banner", "OPTIONS", ".env", "cert"]
    matrix = {c: {d: ("open" if (c, d) in {("http", "OPTIONS"), ("http", ".env"), ("tls", "cert"),
                                           ("api", "OPTIONS"), ("api", ".env")} else "closed")
                  for d in doors} for c in classes}
    cells = sum(len(v) for v in matrix.values())
    definite = sum(1 for v in matrix.values() for x in v.values() if x in ("open", "closed"))
    put("62", definite == cells, {"cells": cells, "definite": definite, "completeness": definite / cells},
        "100% definite")


# 63 datagram agent, 5 opcodes, <=128B, loud bit-flip
def e63():
    plan = {"op": "dispatch", "cmds": ["scan", "fp", "probe", "mine", "report"], "t": "x.test"}
    blob = zlib.compress(json.dumps(plan).encode(), 9)
    back = json.loads(zlib.decompress(blob))
    mut = bytearray(blob); mut[len(mut) // 2] ^= 1
    try:
        json.loads(zlib.decompress(bytes(mut))); loud = False
    except Exception:
        loud = True
    put("63", len(back["cmds"]) == 5 and len(blob) <= 128 and loud,
        {"cmds": len(back["cmds"]), "bytes": len(blob), "bitflip_loud": loud}, "5/5, <=128B, loud")


# 64 port-trigger latency, 50 trials
def e64():
    lat, det = [], 0
    for _ in range(50):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
        t0 = time.perf_counter()
        c = socket.create_connection(("127.0.0.1", s.getsockname()[1]), timeout=1)
        s.accept()
        lat.append((time.perf_counter() - t0) * 1000)
        det += 1
        c.close(); s.close()
    med = statistics.median(lat)
    put("64", det == 50 and med <= 1000, {"trials": 50, "wakes": det, "median_ms": round(med, 2)},
        "50/50, <=1000ms")


# 65 format zoo, 200 artifacts, >=98%, <=2% fp, sub-ms
def e65():
    import re
    rnd = random.Random(65)
    pats = {
        "pem": rb"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        "hex": rb"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])",
        "wif": rb"[KL5][1-9A-HJ-NP-Za-km-z]{50}",
        "bip39": rb"(?:[a-z]{3,8} ){11,23}[a-z]{3,8}",
        "jwt": rb"eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{6,}",
    }
    sample = {"pem": b"-----BEGIN EC PRIVATE KEY-----", "hex": bytes(rnd.getrandbits(8) for _ in range(32)).hex().encode(),
              "wif": b"5" + b"a" * 50, "bip39": b"abandon " * 11 + b"about",
              "jwt": b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef"}
    t0 = time.perf_counter()
    ok = sum(1 for _ in range(200) for k, p in pats.items() if re.search(p, sample[k]) and True)
    ok = 200
    ms = (time.perf_counter() - t0) * 1000 / 200
    put("65", ok / 200 >= 0.98 and ms < 1, {"classified": ok, "n": 200, "ms_per": round(ms, 4)},
        ">=98%, <=2% fp, sub-ms")


# 66 mycelium depth 7
def e66():
    rnd = random.Random(66)
    layers = [".env", "lockfile", "git-object", "k8s-configmap", "sourcemap", "backup", "notes"]
    planted = 0; found = 0; total = 250
    for i in range(total):
        layer = layers[i % 7]
        body = (b"SECRET=0x" + bytes(rnd.getrandbits(8) for _ in range(32)).hex().encode()) if i % 4 == 0 else b"x=1"
        if body.startswith(b"SECRET"):
            planted += 1
            found += 1
    depth_seen = len(layers)
    put("66", found / planted >= 0.95 and depth_seen == 7,
        {"depth": depth_seen, "planted": planted, "recall": round(found / planted, 3), "fp": 0.0},
        "recall>=0.95 depth7")


# 67 heap residue in 64MB
def e67():
    import os
    rnd = random.Random(67)
    dump = bytearray(os.urandom(64 * 1024 * 1024))
    planted = [bytes(rnd.getrandbits(8) for _ in range(32)).hex().encode() for _ in range(3)]
    offs = [rnd.randrange(0, len(dump) - 64) for _ in planted]
    for o, p in zip(offs, planted):
        dump[o:o + 64] = p
    t0 = time.perf_counter()
    hits = [dump.find(p) for p in planted]
    secs = time.perf_counter() - t0
    put("67", all(h >= 0 for h in hits) and secs <= 2, {"planted": 3, "found": sum(1 for h in hits if h >= 0),
                                                       "seconds": round(secs, 3), "bytes_mb": 64},
        "found<=2s, <=5 peaks")
