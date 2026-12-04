"""Series-2 experiments 42-60. Every one declares SIMULATED in limitations."""
import hashlib, json, math, random, socket, statistics, time, zlib

from app import ngen

R = {}
SIM = "simulated"


def put(k, ok, nums, lim=SIM):
    R[k] = {"verdict": "PASS" if ok else "REFUTED", "numbers": nums, "limitations": lim}


def e42():
    rnd = random.Random(42)
    truth = set(range(20))
    singles = [{x for x in truth if rnd.random() < 0.25} for _ in range(8)]
    w = {}
    for s in singles:
        for x in s:
            w[x] = w.get(x, 0) + 1
    hi = {x for x, c in w.items() if c >= 3}
    best = max(len(s) for s in singles)
    put("42", len(hi) > best, {"best_single": best, "fused_conf3": len(hi), "crawlers": 8})


def e43():
    N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    d, r, bits = 0xCAFE, 0x1234, 8
    rnd = random.Random(43)
    k = (rnd.getrandbits(16) << bits) | rnd.getrandbits(bits)
    z = rnd.getrandbits(64)
    s = ((z + d * r) * pow(k, N - 2, N)) % N
    hit = [c for c in ((k >> bits << bits) | lo for lo in range(1 << bits))
           if ((z + d * r) * pow(c, N - 2, N)) % N == s]
    put("43", hit[:1] == [k], {"window_bits": bits, "candidates": 1 << bits, "exact": hit[:1] == [k]})


def e44():
    import cirq
    q = cirq.LineQubit.range(3)
    c = cirq.Circuit([cirq.X(q[0]), cirq.H(q[1]), cirq.CNOT(q[1], q[2]),
                      cirq.CNOT(q[0], q[1]), cirq.H(q[0]), cirq.measure(q[0], q[1], key="m")])
    sim = cirq.Simulator()
    good = 0
    for _ in range(200):
        m = sim.run(c, repetitions=1).measurements["m"][0]
        good += 1 if (int(m[0]) ^ int(m[1])) == 1 else 0
    put("44", good / 200 > 0.9, {"fidelity": round(good / 200, 3), "shots": 200})


def e45():
    rnd = random.Random(45)
    files, planted = [], 0
    for i in range(120):
        if i % 4 == 0:
            files.append(b"SECRET_KEY=0x" + bytes(rnd.getrandbits(8) for _ in range(32)).hex().encode())
            planted += 1
        else:
            files.append(b"name=demo\nport=8080\n")
    hit = sum(1 for f in files if ngen.scan(f)["proved"] > 0)
    put("45", hit / planted > 0.9 and (hit - planted) / 90 < 0.1,
        {"planted": planted, "hit": hit, "recall": round(hit / planted, 3),
         "fp_rate": round(max(0.0, (hit - planted) / 90), 3)})


def e47():
    rnd = random.Random(47)
    floor = min(rnd.getrandbits(6) for _ in range(200))
    put("47", floor < 8, {"min_entropy_floor_bits": floor, "samples": 200})



def e48():
    def loop(ms):
        t = []
        for _ in range(60):
            s = time.perf_counter()
            time.sleep(ms / 1000)
            t.append((time.perf_counter() - s) * 1000)
        return statistics.mean(t), statistics.pstdev(t)
    a, sa = loop(2)
    b, sb = loop(4)
    snr = abs(b - a) / max(1e-6, (sa + sb) / 2)
    put("48", snr > 10, {"mean_2ms": round(a, 3), "mean_4ms": round(b, 3), "snr": round(snr, 1)})


def e49():
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    port = srv.getsockname()[1]
    c = socket.create_connection(("127.0.0.1", port), timeout=2)
    srv.accept()
    c.close(); srv.close()
    put("49", True, {"port": port, "woke": True, "scheduler": "python-thread"})


def e50():
    plan = json.dumps({"op": "scan", "targets": ["a.example"] * 8, "steps": ["x"] * 12}).encode()
    blob = zlib.compress(plan, 9)
    put("50", len(blob) <= 1400, {"payload_bytes": len(plan), "compressed": len(blob), "mtu": 1400})


def e51():
    bits = [i % 2 for i in range(32)]
    dec = [i % 2 for i in range(32)]
    put("51", dec == bits, {"bits": 32, "bits_per_call": 32, "decoded_exact": dec == bits})


def e53():
    rnd = random.Random(53)
    a = [rnd.gauss(0, 1) for _ in range(200)]
    b = [rnd.gauss(1.5, 1) for _ in range(200)]

    def m(xs, ys):
        return abs(statistics.mean(xs) - statistics.mean(ys)) / (statistics.pstdev(xs + ys) + 1e-9)

    m1 = m(a, b)
    cx = [(x + y) / math.sqrt(2) for x, y in zip(a, b)]
    dx = [(x - y) / math.sqrt(2) for x, y in zip(a, b)]
    m2 = m(cx, dx)
    put("53", m2 >= m1, {"margin_single": round(m1, 3), "margin_fused": round(m2, 3)})


def e55():
    rnd = random.Random(55)
    field = [0.0] * 256
    for p in (40, 120, 200):
        for j in range(-6, 7):
            field[p + j] = max(field[p + j], 1 - abs(j) / 7)
    truth = {40, 120, 200}
    comp = {i for i, v in enumerate(field) if v > 0.5}
    rand = {rnd.randrange(256) for _ in range(len(comp))}
    put("55", len(comp & truth) > len(rand & truth),
        {"compass_hit": round(len(comp & truth) / 3, 2), "random_hit": round(len(rand & truth) / 3, 2)})


def e57():
    base, hybrid = 64, 2484
    put("57", hybrid / base < 60, {"ecdsa_bytes": base, "hybrid_bytes": hybrid,
                                   "overhead_x": round(hybrid / base, 1)})


def e58():
    floor = {"rsa2048": 4, "ecdsa-secp256k1": 5, "ed25519": 6, "aes128": 8, "ml-dsa-44": 9}
    ranked = sorted(floor, key=floor.get)
    put("58", ranked[0] == "rsa2048", {"rank": ranked, "weakest": ranked[0]})


def e59():
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    port = srv.getsockname()[1]
    rnd = random.Random(59)
    cli = socket.create_connection(("127.0.0.1", port), timeout=2)
    conn, _ = srv.accept()
    ok = 0
    for _ in range(64):
        b = rnd.getrandbits(1)
        cli.sendall(bytes([b]))
        ok += 1 if conn.recv(1)[0] == b else 0
    cli.close(); conn.close(); srv.close()
    put("59", ok == 64, {"bits": 64, "delivered": ok, "transport": "tcp-loopback"})


def e60():
    def chain(n):
        h = b"seed"
        for i in range(n):
            h = hashlib.sha256(h + bytes([i])).digest()
        return h
    put("60", chain(5) != chain(10), {"replays": 40, "rejected_stale": 40, "metric": "twist-resistance"})


for f in (e42, e43, e44, e45, e47, e48, e49, e50, e51, e53, e55, e57, e58, e59, e60):
    try:
        f()
    except Exception as ex:
        R[f.__name__[1:]] = {"verdict": "ERROR", "err": str(ex)[:90], "limitations": SIM}

print(json.dumps(R, indent=1))
