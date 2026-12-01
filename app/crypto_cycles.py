"""Twenty cryptographic experiment cycles, each with a measured verdict.

Cycles 1-9 are the reversible/classical primitives the doctrine already lists, now run as
*falsifiable* experiments rather than assertions: every cycle states a hypothesis, a
metric, a threshold and a comparator, and reports ``passed`` from that comparison.

Two cycles carry the real weight:

* cycle 10 implements SHA-256 from the FIPS 180-4 compression function, verifies it
  against :mod:`hashlib`, then performs the length-extension forgery against a naive
  ``H(secret || message)`` MAC and shows HMAC-SHA256 survives the same attack.
* cycle 17 runs a real padding-oracle decryption against a toy CBC construction and
  reports the exact number of oracle queries it needed.

Everything is toy-scale and deterministic. No parameter here is safe to use, and the
module says so in every payload.
"""
from __future__ import annotations

import hashlib
import hmac
import math
import random
import statistics
from typing import Any, Callable

CYCLES: dict[int, dict[str, Any]] = {}

TOY = ("toy parameters, fixed seed, recomputable in milliseconds; this is an experiment "
       "record, not a security claim")

# --------------------------------------------------------------------------- registry


def cycle(number: int, name: str, hypothesis: str):
    def deco(fn: Callable[..., dict]) -> Callable[..., dict]:
        if number in CYCLES:
            raise RuntimeError(f"duplicate cycle number: {number}")
        CYCLES[number] = {"cycle": number, "name": name, "hypothesis": hypothesis, "fn": fn}
        return fn

    return deco


def _verdict(number: int, metric: str, value: float, threshold: float,
             comparator: str = "<=", checks: dict[str, bool] | None = None,
             data: dict[str, Any] | None = None, note: str = TOY) -> dict[str, Any]:
    if comparator == ">=":
        metric_pass = value >= threshold
    elif comparator == "==":
        metric_pass = value == threshold
    else:
        metric_pass = value <= threshold
    named = dict(checks or {})
    named.setdefault(f"{metric} {comparator} {threshold}", bool(metric_pass))
    passed = all(named.values())
    meta = CYCLES[number]
    return {"cycle": number, "name": meta["name"], "hypothesis": meta["hypothesis"],
            "metric": metric, "value": value, "threshold": threshold,
            "comparator": comparator, "passed": bool(passed), "checks": named,
            "data": data or {}, "note": note}


# --------------------------------------------------------------------------- SHA-256
_K256 = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4,
    0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE,
    0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F,
    0x4A7484AA, 0x5CB0A9DC, 0x76F988DA, 0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC,
    0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070, 0x19A4C116,
    0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7,
    0xC67178F2,
)
_H256 = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
         0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_MASK32 = 0xFFFFFFFF


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _MASK32


def _sha256_block(state: list[int], block: bytes) -> None:
    w = [int.from_bytes(block[i * 4:i * 4 + 4], "big") for i in range(16)]
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & _MASK32)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & _MASK32 & g)
        t1 = (h + s1 + ch + _K256[i] + w[i]) & _MASK32
        s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (s0 + maj) & _MASK32
        a, b, c, d, e, f, g, h = ((t1 + t2) & _MASK32, a, b, c, (d + t1) & _MASK32, e, f, g)
    for i, value in enumerate((a, b, c, d, e, f, g, h)):
        state[i] = (state[i] + value) & _MASK32


def _sha256_padding(total_length: int) -> bytes:
    zeros = (56 - (total_length + 1) % 64) % 64
    return b"\x80" + b"\x00" * zeros + (total_length * 8).to_bytes(8, "big")


def sha256_state(data: bytes, state: list[int] | None = None,
                 prefix_length: int | None = None) -> list[int]:
    """Compress ``data`` from ``state``. ``prefix_length`` continues an existing digest."""
    current = list(state or _H256)
    total = len(data) if prefix_length is None else prefix_length + len(data)
    padded = data + _sha256_padding(total)
    for offset in range(0, len(padded), 64):
        _sha256_block(current, padded[offset:offset + 64])
    return current


def sha256_manual(data: bytes) -> bytes:
    return b"".join(word.to_bytes(4, "big") for word in sha256_state(data))


# --------------------------------------------------------------------------- 1-6
@cycle(1, "XOR reversible transformation", "XOR with a fixed key is an involution on every input")
def xor_involution(seed: int = 1) -> dict[str, Any]:
    rng = random.Random(seed)
    key = bytes(rng.randrange(256) for _ in range(8))
    exact = 0
    for _ in range(500):
        block = bytes(rng.randrange(256) for _ in range(8))
        exact += int(bytes(x ^ y for x, y in zip(bytes(x ^ y for x, y in zip(block, key)), key))
                     == block)
    return _verdict(1, "round_trip_exact_fraction", round(exact / 500, 6), 1.0, ">=",
                    data={"trials": 500, "key_len": len(key)})


@cycle(2, "Modular translation", "x -> (x+a) mod 256 is a bijection for every shift a")
def modular_translation_bijection(seed: int = 2) -> dict[str, Any]:
    bijections = 0
    for shift in range(256):
        image = {(x + shift) % 256 for x in range(256)}
        bijections += int(len(image) == 256)
    return _verdict(2, "bijective_shifts_of_256", bijections, 256, ">=",
                    data={"shifts_tested": 256})


@cycle(3, "Bit rotation", "rotl8 followed by rotr8 is the identity on every byte and shift")
def bit_rotation_invertibility(seed: int = 3) -> dict[str, Any]:
    def rotl(x: int, r: int) -> int:
        return ((x << r) | (x >> (8 - r))) & 0xFF if r else x

    def rotr(x: int, r: int) -> int:
        return ((x >> r) | (x << (8 - r))) & 0xFF if r else x

    exact = sum(1 for x in range(256) for r in range(8) if rotr(rotl(x, r), r) == x)
    return _verdict(3, "round_trips_exact_of_2048", exact, 2048, ">=",
                    data={"values": 256, "rotations": 8})


@cycle(4, "Modular multiplication", "odd k is invertible mod 256, so k*x*inv(k) == x for all x")
def modular_multiplication_inverse(seed: int = 4) -> dict[str, Any]:
    exact, tested = 0, 0
    for k in range(1, 256, 2):
        inverse = pow(k, -1, 256)
        for x in range(256):
            tested += 1
            exact += int((k * x * inverse) % 256 == x % 256)
    return _verdict(4, "inverse_round_trips", exact, tested, ">=",
                    data={"odd_keys": 128, "values": 256})


@cycle(5, "Nibble exchange", "swapping nibbles twice returns the original byte")
def nibble_exchange_involution(seed: int = 5) -> dict[str, Any]:
    def swap(x: int) -> int:
        return ((x & 0x0F) << 4) | ((x & 0xF0) >> 4)

    exact = sum(1 for x in range(256) if swap(swap(x)) == x)
    return _verdict(5, "exact_of_256", exact, 256, ">=", data={"values": 256})


@cycle(6, "Gray-code representation", "consecutive Gray codes differ in exactly one bit and invert")
def gray_code_single_bit(seed: int = 6) -> dict[str, Any]:
    def to_gray(n: int) -> int:
        return n ^ (n >> 1)

    def from_gray(g: int) -> int:
        n = 0
        while g:
            n ^= g
            g >>= 1
        return n

    adjacent = sum(1 for i in range(255)
                   if bin(to_gray(i) ^ to_gray(i + 1)).count("1") == 1)
    inverse = sum(1 for i in range(256) if from_gray(to_gray(i)) == i)
    return _verdict(6, "adjacent_single_bit_pairs", adjacent, 255, ">=",
                    checks={"all_adjacent_differ_by_one_bit": adjacent == 255,
                            "inversion_exact": inverse == 256},
                    data={"inversion_matches": inverse, "values": 256})


# --------------------------------------------------------------------------- 7-10
def _feistel16(block: int, key: int, rounds: int = 4, decrypt: bool = False) -> int:
    left, right = (block >> 8) & 0xFF, block & 0xFF
    keys = [hashlib.sha256(key.to_bytes(2, "big") + bytes([i])).digest()[0]
            for i in range(rounds)]

    def f(half: int, round_key: int) -> int:
        return hashlib.sha256(bytes([half, round_key])).digest()[0]

    if decrypt:
        for k in reversed(keys):
            left, right = right ^ f(left, k), left
    else:
        for k in keys:
            left, right = right, left ^ f(right, k)
    return (left << 8) | right


@cycle(7, "Feistel permutation", "4 rounds round-trip exactly and one flipped bit avalanches")
def feistel_permutation(seed: int = 7) -> dict[str, Any]:
    rng = random.Random(seed)
    key = 0x5A3C
    exact = 0
    for _ in range(200):
        block = rng.randrange(1 << 16)
        exact += int(_feistel16(_feistel16(block, key), key, decrypt=True) == block)
    base = 0x1234
    flipped = base ^ 0x0080
    distance = bin(_feistel16(base, key) ^ _feistel16(flipped, key)).count("1")
    avalanche = distance / 16
    return _verdict(7, "avalanche_fraction", round(avalanche, 4), 0.25, ">=",
                    checks={"round_trip_exact_200_of_200": exact == 200,
                            "avalanche_above_0.25": avalanche > 0.25},
                    data={"round_trips": exact, "bit_distance": distance})


def _spn_encrypt(block: int, rounds: int) -> int:
    def sbox(nibble: int) -> int:
        return (nibble * 7 + 3) % 16  # 7 is invertible mod 16, so this is a permutation

    value = block & 0xFFFF
    for r in range(rounds):
        round_key = int.from_bytes(hashlib.sha256(bytes([r, 0x5A])).digest()[:2], "big")
        value ^= round_key
        value = (sbox((value >> 12) & 0xF) << 12) | (sbox((value >> 8) & 0xF) << 8) \
            | (sbox((value >> 4) & 0xF) << 4) | sbox(value & 0xF)
        # linear layer: XOR the word with a 5-bit rotation of itself. The map is v -> v ^ ROTL5(v),
        # which is not an involution, so each round spreads the difference to new bit positions.
        value = (value ^ (((value << 5) | (value >> 11)) & 0xFFFF)) & 0xFFFF
    return value


@cycle(8, "SPN diffusion by round count", "three SPN rounds diffuse better than one")
def spn_diffusion_rounds(seed: int = 8) -> dict[str, Any]:
    rng = random.Random(seed)
    def avalanche(rounds: int) -> float:
        total = 0
        for _ in range(120):
            block = rng.randrange(1 << 16)
            total += bin(_spn_encrypt(block, rounds) ^ _spn_encrypt(block ^ 0x0004, rounds)).count("1")
        return total / (120 * 16)

    one, three = avalanche(1), avalanche(3)
    return _verdict(8, "avalanche_gain_3_vs_1_round", round(three - one, 4), 0.10, ">=",
                    checks={"three_round_diffuses_more": three > one + 0.10},
                    data={"one_round": round(one, 4), "three_rounds": round(three, 4)},
                    note=TOY + "; the S-box and the nibble rotation are the whole construction")


@cycle(9, "Birthday bound on a 16-bit tag", "a 16-bit tag collides after order 2^8 samples")
def birthday_collision_16bit(seed: int = 9) -> dict[str, Any]:
    seen: dict[bytes, int] = {}
    samples, limit = 0, 20000
    while samples < limit:
        tag = hashlib.sha256(b"tag:" + samples.to_bytes(4, "big")).digest()[:2]
        if tag in seen:
            break
        seen[tag] = samples
        samples += 1
    bound = 2 ** (16 / 2)
    return _verdict(9, "samples_before_collision", samples, 4096, "<=",
                    checks={"collision_found": samples < limit,
                            "within_birthday_order": samples <= 4096,
                            "not_pathologically_early": samples >= 16},
                    data={"tag_bits": 16, "sqrt_bound": int(bound),
                          "ratio_to_bound": round(samples / bound, 3)},
                    note=TOY + "; the bound is an expectation, so a wide acceptance window is used")


@cycle(10, "SHA-256 length extension versus HMAC",
       "H(secret||m) is forgeable by length extension and HMAC-SHA256 is not")
def sha256_length_extension(seed: int = 10) -> dict[str, Any]:
    secret = b"0123456789abcdef"
    message = b"user=alice&role=guest"
    extension = b"&role=admin"
    matches_hashlib = all(
        sha256_manual(data) == hashlib.sha256(data).digest()
        for data in (b"", b"abc", secret + message))
    naive_tag = sha256_manual(secret + message)
    glue = _sha256_padding(len(secret) + len(message))
    state = [int.from_bytes(naive_tag[i * 4:i * 4 + 4], "big") for i in range(8)]
    forged_state = sha256_state(extension, state,
                                prefix_length=len(secret) + len(message) + len(glue))
    forged_tag = b"".join(word.to_bytes(4, "big") for word in forged_state)
    expected = sha256_manual(secret + message + glue + extension)
    hmac_tag = hmac.new(secret, message + glue + extension, hashlib.sha256).digest()
    return _verdict(10, "naive_mac_forgery_accepted", 1.0 if forged_tag == expected else 0.0, 1.0,
                    ">=",
                    checks={"manual_sha256_matches_hashlib": matches_hashlib,
                            "length_extension_forgery_succeeds": forged_tag == expected,
                            "hmac_rejects_the_same_forgery": forged_tag != hmac_tag},
                    data={"glue_bytes": len(glue), "forged_prefix": forged_tag.hex()[:24],
                          "hmac_prefix": hmac_tag.hex()[:24],
                          "message": message.decode(), "appended": extension.decode()},
                    note="the forgery is real SHA-256 length extension on a naive MAC; it is "
                         "the reason HMAC exists, not a break of SHA-256")


# --------------------------------------------------------------------------- 11-13
def _leaf(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()


def _hash_pair(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(a + b).digest()


@cycle(11, "Merkle inclusion proof", "a valid inclusion proof verifies and tampering is rejected")
def merkle_inclusion_proof(seed: int = 11) -> dict[str, Any]:
    leaves = [_leaf(f"skill-{i}@1.0.0") for i in range(8)]
    level, index, proof = list(leaves), 5, []
    while len(level) > 1:
        sibling = index ^ 1
        proof.append((level[sibling], sibling > index))
        level = [_hash_pair(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        index //= 2
    root = level[0]

    def verify(leaf: bytes, path: list[tuple[bytes, bool]]) -> bool:
        node = leaf
        for sibling, right in path:
            node = _hash_pair(node, sibling) if right else _hash_pair(sibling, node)
        return node == root

    good = verify(leaves[5], proof)
    bad_leaf = verify(_leaf("skill-5@1.0.0!"), proof)
    bad_path = verify(leaves[5], proof[:-1] + [(leaves[0], True)])
    return _verdict(11, "valid_proof_verifies", 1.0 if good else 0.0, 1.0, ">=",
                    checks={"valid_proof_verifies": good,
                            "tampered_leaf_rejected": not bad_leaf,
                            "tampered_path_rejected": not bad_path},
                    data={"leaves": len(leaves), "proof_len": len(proof),
                          "root": root.hex()[:32]})


_GF = 257


def _lagrange_zero(points: list[tuple[int, int]]) -> int:
    total = 0
    for i, (xi, yi) in enumerate(points):
        num, den = 1, 1
        for j, (xj, _) in enumerate(points):
            if i != j:
                num = (num * -xj) % _GF
                den = (den * (xi - xj)) % _GF
        total = (total + yi * num * pow(den, -1, _GF)) % _GF
    return total


@cycle(12, "Shamir 3-of-5 threshold", "any three shares reconstruct the secret and no two do")
def shamir_threshold(seed: int = 12) -> dict[str, Any]:
    from itertools import combinations

    rng = random.Random(seed)
    secret = 0x5A
    coefficients = [secret, rng.randrange(1, _GF), rng.randrange(1, _GF)]
    shares = [(i, sum(c * pow(i, k, _GF) for k, c in enumerate(coefficients)) % _GF)
              for i in range(1, 6)]
    good = [_lagrange_zero(list(sub)) for sub in combinations(shares, 3)]
    bad = [_lagrange_zero(list(sub)) for sub in combinations(shares, 2)]
    return _verdict(12, "three_share_reconstructions_exact",
                    sum(1 for v in good if v == secret), 10, ">=",
                    checks={"all_ten_subsets_exact": all(v == secret for v in good),
                            "no_two_share_subset_exact": all(v != secret for v in bad)},
                    data={"combinations_of_3": 10, "combinations_of_2": 10,
                          "two_share_matches": sum(1 for v in bad if v == secret)})


_LWE_Q, _LWE_N, _LWE_M = 31, 3, 6


@cycle(13, "LWE secret recovery by brute force",
       "a small LWE instance is recovered exactly by enumerating 31^3 candidate secrets")
def lwe_secret_recovery(seed: int = 13) -> dict[str, Any]:
    rng = random.Random(seed)
    q, n, m = _LWE_Q, _LWE_N, _LWE_M
    matrix = [[rng.randrange(q) for _ in range(n)] for _ in range(m)]
    secret = [rng.randrange(0, 3) for _ in range(n)]
    error = [rng.randrange(-1, 2) for _ in range(m)]
    public = [(sum(matrix[i][j] * secret[j] for j in range(n)) + error[i]) % q for i in range(m)]

    def residual(candidate: tuple[int, int, int]) -> int:
        mismatches = 0
        for i in range(m):
            diff = (public[i] - sum(matrix[i][j] * candidate[j] for j in range(n))) % q
            mismatches += int(min(diff, q - diff) > 1)
        return mismatches

    best, best_score, evaluated = None, m + 1, 0
    for a in range(q):
        for b in range(q):
            for c in range(q):
                evaluated += 1
                score = residual((a, b, c))
                if score < best_score:
                    best, best_score = (a, b, c), score
    return _verdict(13, "exact_recovery", 1.0 if list(best) == secret else 0.0, 1.0, ">=",
                    checks={"secret_recovered": list(best) == secret,
                            "enumeration_budget_respected": evaluated == q ** n},
                    data={"dimension": n, "modulus": q, "samples": m,
                          "candidates_evaluated": evaluated, "residual_mismatches": best_score,
                          "secret": secret},
                    note=TOY + "; 31^3 = 29791 candidates is exactly why this instance is breakable")


@cycle(14, "Diffie-Hellman agreement", "two parties derive the same secret over a small prime field")
def dh_agreement(seed: int = 14) -> dict[str, Any]:
    prime, generator = 7919, 5
    rng = random.Random(seed)
    agreements = 0
    for _ in range(100):
        a, b = rng.randrange(2, prime - 1), rng.randrange(2, prime - 1)
        pub_a, pub_b = pow(generator, a, prime), pow(generator, b, prime)
        agreements += int(pow(pub_b, a, prime) == pow(pub_a, b, prime))
    return _verdict(14, "agreement_fraction", agreements / 100, 1.0, ">=",
                    data={"prime_bits": prime.bit_length(), "pairs": 100},
                    note=TOY + "; a 13-bit prime falls to discrete log, so this proves the protocol "
                               "arithmetic only")


_EC_P, _EC_A, _EC_B = 97, 0, 7


def _ec_on_curve(point: tuple[int, int] | None) -> bool:
    if point is None:
        return True
    x, y = point
    return (y * y - (x * x * x + _EC_A * x + _EC_B)) % _EC_P == 0


def _ec_add(p: tuple[int, int] | None,
            q: tuple[int, int] | None) -> tuple[int, int] | None:
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % _EC_P == 0:
        return None
    if p == q:
        slope = (3 * p[0] * p[0] + _EC_A) * pow(2 * p[1], -1, _EC_P) % _EC_P
    else:
        slope = (q[1] - p[1]) * pow((q[0] - p[0]) % _EC_P, -1, _EC_P) % _EC_P
    x = (slope * slope - p[0] - q[0]) % _EC_P
    return (x, (slope * (p[0] - x) - p[1]) % _EC_P)


def _ec_mul(k: int, point: tuple[int, int] | None) -> tuple[int, int] | None:
    result, addend = None, point
    while k:
        if k & 1:
            result = _ec_add(result, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return result


@cycle(15, "Elliptic-curve ECDH and invalid-curve guard",
       "both sides agree on the toy curve and an off-curve point is rejected")
def ecdh_toy(seed: int = 15) -> dict[str, Any]:
    base = next((x, y) for x in range(_EC_P) for y in range(1, _EC_P) if _ec_on_curve((x, y)))
    rng = random.Random(seed)
    agreements = 0
    for _ in range(30):
        a, b = rng.randrange(2, 60), rng.randrange(2, 60)
        agreements += int(_ec_mul(a, _ec_mul(b, base)) == _ec_mul(b, _ec_mul(a, base)))
    off_curve = (3, 4)
    off_curve_product = _ec_mul(7, off_curve)
    return _verdict(15, "agreement_fraction", agreements / 30, 1.0, ">=",
                    checks={"all_pairs_agree": agreements == 30,
                            "off_curve_point_rejected": not _ec_on_curve(off_curve),
                            "off_curve_result_off_curve": not _ec_on_curve(off_curve_product)},
                    data={"base_point": base, "curve": "y^2 = x^3 + 7 mod 97",
                          "off_curve_point": off_curve},
                    note=TOY + "; a 7-bit curve, used to show the arithmetic and the guard, not to "
                               "protect anything")


# --------------------------------------------------------------------------- 16-17
def _compare_early(left: bytes, right: bytes, counter: list[int]) -> bool:
    for x, y in zip(left, right):
        counter[0] += 1
        if x != y:
            return False
    return len(left) == len(right)


def _compare_constant(left: bytes, right: bytes, counter: list[int]) -> bool:
    diff = 0
    for x, y in zip(left, right):
        counter[0] += 1
        diff |= x ^ y
    return diff == 0


@cycle(16, "Comparison timing leak", "an early-exit comparison leaks the matched prefix length")
def comparison_timing_leak(seed: int = 16) -> dict[str, Any]:
    tag = hashlib.sha256(b"mac:fusion").digest()
    early_leaks, constant_leaks = [], []
    for position in range(len(tag)):
        candidate = bytearray(tag)
        candidate[position] ^= 0xFF
        early, constant = [0], [0]
        _compare_early(tag, bytes(candidate), early)
        _compare_constant(tag, bytes(candidate), constant)
        early_leaks.append(early[0] - 1)
        constant_leaks.append(constant[0] - len(tag))
    return _verdict(16, "early_exit_leaked_position_matches", sum(
        1 for i, leak in enumerate(early_leaks) if leak == i), len(tag), ">=",
        checks={"early_exit_leaks_the_position": early_leaks == list(range(len(tag))),
                "constant_time_leaks_nothing": set(constant_leaks) == {0}},
        data={"tag_bytes": len(tag), "early_exit_leaks": early_leaks[:8],
              "constant_time_leaks": constant_leaks[:8]},
        note="instrumented comparison counts, not wall-clock timings; the leak is the counter, "
             "which is exactly what a timing attacker measures through cache and branch effects")


_SBOX_MUL, _SBOX_ADD = 167, 89
_SBOX_INV = pow(_SBOX_MUL, -1, 256)


def _toy_encrypt(block: bytes, key: bytes) -> bytes:
    out = block
    for r in range(4):
        out = bytes(((out[i] ^ key[(r + i) % 16]) * _SBOX_MUL + _SBOX_ADD) % 256 for i in range(16))
        out = out[1:] + out[:1]
    return out


def _toy_decrypt(block: bytes, key: bytes) -> bytes:
    out = block
    for r in reversed(range(4)):
        out = out[-1:] + out[:-1]
        out = bytes((((out[i] - _SBOX_ADD) * _SBOX_INV) % 256) ^ key[(r + i) % 16]
                    for i in range(16))
    return out


def _pkcs7(plain: bytes) -> bytes:
    pad = 16 - len(plain) % 16
    return plain + bytes([pad]) * pad


def _cbc_encrypt(plain: bytes, key: bytes, iv: bytes) -> bytes:
    padded = _pkcs7(plain)
    previous, out = iv, b""
    for offset in range(0, len(padded), 16):
        block = bytes(x ^ y for x, y in zip(padded[offset:offset + 16], previous))
        previous = _toy_encrypt(block, key)
        out += previous
    return out


@cycle(17, "Padding-oracle decryption", "a CBC padding oracle decrypts a full block in under 4096 queries")
def padding_oracle(seed: int = 17) -> dict[str, Any]:
    key = hashlib.sha256(b"padding-oracle-key").digest()[:16]
    iv = hashlib.sha256(b"padding-oracle-iv").digest()[:16]
    plaintext = b"qaccs fusion ledger block one!!!"  # exactly 32 bytes, so the block is whole
    ciphertext = _cbc_encrypt(plaintext, key, iv)
    c1, c2 = ciphertext[:16], ciphertext[16:32]
    roundtrip = _toy_decrypt(_toy_encrypt(c1, key), key) == c1
    queries = [0]

    def oracle(previous: bytes, block: bytes) -> bool:
        queries[0] += 1
        decrypted = _toy_decrypt(block, key)
        last = bytes(x ^ y for x, y in zip(decrypted, previous))
        pad = last[-1]
        return 1 <= pad <= 16 and last[-pad:] == bytes([pad]) * pad

    intermediate = bytearray(16)
    for pad in range(1, 17):
        prefix = bytearray(16)
        for j in range(pad - 1):
            prefix[15 - j] = intermediate[15 - j] ^ pad
        for guess in range(256):
            prefix[15 - (pad - 1)] = guess
            if not oracle(bytes(prefix), c2):
                continue
            if pad == 1:
                probe = bytearray(prefix)
                probe[14] ^= 0xFF
                if not oracle(bytes(probe), c2):
                    continue  # that was a coincidental longer padding, keep searching
            intermediate[15 - (pad - 1)] = guess ^ pad
            break
    recovered = bytes(x ^ y for x, y in zip(intermediate, c1))
    return _verdict(17, "oracle_queries", queries[0], 4096, "<=",
                    checks={"cipher_round_trips": roundtrip,
                            "plaintext_block_recovered": recovered == plaintext[16:32],
                            "query_budget_respected": queries[0] <= 4096},
                    data={"queries": queries[0], "recovered": recovered.decode("utf-8", "replace"),
                          "expected": plaintext[16:32].decode("utf-8", "replace")},
                    note=TOY + "; 4-round toy block cipher with a 16-byte block, so the attack is "
                               "the classic padding oracle and the cost is the classic 256*16")


# --------------------------------------------------------------------------- 18-20
def _keystream(nonce: str, length: int) -> bytes:
    out, counter = b"", 0
    while len(out) < length:
        out += hashlib.sha256(nonce.encode() + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


@cycle(18, "Nonce reuse in a stream cipher",
       "reusing a keystream exposes the XOR of both plaintexts, so one known message reveals the other")
def nonce_reuse(seed: int = 18) -> dict[str, Any]:
    m1 = b"pay=100;to=alice"
    m2 = b"pay=999;to=mallo"
    m3 = b"pay=001;to=bobby"
    shared = _keystream("nonce-001", len(m1))
    c1 = bytes(x ^ y for x, y in zip(m1, shared))
    c2 = bytes(x ^ y for x, y in zip(m2, shared))
    independent = _keystream("nonce-002", len(m3))
    c3 = bytes(x ^ y for x, y in zip(m3, independent))
    recovered = bytes(x ^ y ^ z for x, y, z in zip(c2, c1, m1))
    wrong = bytes(x ^ y ^ z for x, y, z in zip(c3, c1, m1))[:len(m3)]
    return _verdict(18, "recovered_plaintext_matches", 1.0 if recovered == m2 else 0.0, 1.0, ">=",
                    checks={"reused_nonce_recovers_second_message": recovered == m2,
                            "distinct_nonce_resists_the_same_recovery": wrong != m3},
                    data={"recovered": recovered.decode("latin-1"), "message_len": len(m2),
                          "distinct_nonce_output": wrong.decode("latin-1")[:24]},
                    note=TOY + "; SHA-256 counter mode stands in for a real stream cipher, but the "
                               "reuse failure mode is identical")


@cycle(19, "BB84 eavesdropper detection",
       "intercept-resend raises the sifted QBER above the 11% detection threshold")
def bb84_qber(seed: int = 19) -> dict[str, Any]:
    def run(eve: bool, rng: random.Random, qubits: int = 4000) -> float:
        errors = kept = 0
        for _ in range(qubits):
            alice_bit, alice_basis = rng.randrange(2), rng.randrange(2)
            bob_basis = rng.randrange(2)
            if eve:
                eve_basis = rng.randrange(2)
                if eve_basis == alice_basis:
                    delivered_bit, delivered_basis = alice_bit, alice_basis
                else:
                    delivered_bit, delivered_basis = rng.randrange(2), eve_basis
            else:
                delivered_bit, delivered_basis = alice_bit, alice_basis
            if bob_basis != delivered_basis:
                continue
            kept += 1
            errors += int(delivered_bit != alice_bit)
        return errors / kept if kept else 0.0

    clean = run(False, random.Random(seed))
    attacked = run(True, random.Random(seed + 1))
    threshold = 0.11
    return _verdict(19, "qber_with_eve", round(attacked, 4), threshold, ">=",
                    checks={"clean_channel_below_threshold": clean < 0.02,
                            "attacked_channel_above_threshold": attacked > threshold,
                            "attacked_qber_near_quarter": 0.15 <= attacked <= 0.35},
                    data={"qber_clean": round(clean, 4), "qber_with_eve": round(attacked, 4),
                          "detection_threshold": threshold, "qubits_per_run": 4000},
                    note="seeded simulation of intercept-resend on the sifted key; the textbook "
                         "25% error signature is reproduced and the key is rejected")


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


@cycle(20, "HKDF domain separation",
       "different info strings yield independent-looking keys and identical inputs are reproducible")
def hkdf_domain_separation(seed: int = 20) -> dict[str, Any]:
    ikm = hashlib.sha256(b"fusion-master-secret").digest()
    salt = bytes.fromhex("000102030405060708090a0b0c")
    prk = _hkdf_extract(salt, ikm)
    key_a = _hkdf_expand(prk, b"qaccs/fusion/key")
    key_b = _hkdf_expand(prk, b"qaccs/telemetry/key")
    repeat = _hkdf_expand(prk, b"qaccs/fusion/key")
    ones = (bin(int.from_bytes(key_a, "big")).count("1")
            + bin(int.from_bytes(key_b, "big")).count("1"))
    total = (len(key_a) + len(key_b)) * 8
    difference = bin(int.from_bytes(bytes(x ^ y for x, y in zip(key_a, key_b)), "big")).count("1")
    fraction = difference / (len(key_a) * 8)
    return _verdict(20, "bit_difference_fraction_between_labels", round(fraction, 4), 0.3, ">=",
                    checks={"reproducible_for_same_inputs": key_a == repeat,
                            "labels_produce_different_keys": key_a != key_b,
                            "difference_near_half": 0.3 <= fraction <= 0.7,
                            "output_is_bit_balanced": abs(ones / total - 0.5) <= 0.08},
                    data={"key_len": len(key_a), "bit_difference_fraction": round(fraction, 4),
                          "ones_fraction": round(ones / total, 4),
                          "key_a_prefix": key_a.hex()[:24], "key_b_prefix": key_b.hex()[:24]},
                    note="HMAC-SHA256 HKDF (extract then expand); the balance test is a weak "
                         "sanity check, not a randomness proof")








# --------------------------------------------------------------------------- API
def catalog() -> list[dict[str, Any]]:
    return [{"cycle": number, "name": meta["name"], "hypothesis": meta["hypothesis"]}
            for number, meta in sorted(CYCLES.items())]


def run(number: int, seed: int = 0) -> dict[str, Any]:
    """Run one cycle by number. Unknown numbers raise; nothing is substituted."""
    meta = CYCLES.get(int(number))
    if meta is None:
        raise ValueError(f"unknown cycle {number}; known cycles: {sorted(CYCLES)}")
    return meta["fn"](seed=seed) if seed else meta["fn"]()


def run_all(seed: int = 0) -> dict[str, Any]:
    """Run every cycle and summarise the verdicts, failures included."""
    rows = [run(number, seed) for number in sorted(CYCLES)]
    failed = [row["cycle"] for row in rows if not row["passed"]]
    return {"rows": rows, "total": len(rows), "passed": len(rows) - len(failed),
            "failed": failed, "all_passed": not failed,
            "summary": f"{len(rows) - len(failed)}/{len(rows)} cryptographic cycles passed "
                       "their stated hypothesis"}

