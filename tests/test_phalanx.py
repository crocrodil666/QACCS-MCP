"""PHALANX acceptance fixtures — every tool proved offline, synthetic keys under fixtures/."""
import base64
import json

from app import phalanx


def test_scope_exact_and_wildcard_only():
    assert phalanx.scope_check("a.example.com", ["*.example.com"])
    assert phalanx.scope_check("example.com", ["*.example.com"])
    assert not phalanx.scope_check("badexample.com", ["*.example.com"])
    assert phalanx.scope_check("1.2.3.4", ["1.2.3.4"])
    assert not phalanx.scope_check("1.2.3.5", ["1.2.3.4"])


def test_scope_empty_rules_is_out():
    assert not phalanx.scope_check("x.com", [])


def test_teleport_escapes_per_grammar():
    r = phalanx.teleport('<img src=x onerror="a()">', "attr_dq", "js_string")
    assert "&lt;" not in r["payload"] and "<" not in r["payload"]
    assert '\\"' in r["payload"]
    r2 = phalanx.teleport("a<b", "attr_dq", "attr_dq")
    assert "&lt;" in r2["payload"]


def test_teleport_rejects_unknown_context():
    try:
        phalanx.teleport("x", "nope", "js_string")
        assert False
    except ValueError:
        pass


PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 40


def test_packetwrap_png_roundtrip_keeps_image_bytes():
    agent = b"console.log('pw')"
    blob = phalanx.wrap_png(PNG, agent)
    assert blob.startswith(PNG)
    assert phalanx.unwrap_png(blob) == agent


def test_packetwrap_rejects_non_png():
    try:
        phalanx.wrap_png(b"GIF89a", b"x")
        assert False
    except ValueError:
        pass


def test_shard_roundtrip_n_of_n():
    secret = bytes(range(32))
    shares = phalanx.shard(secret, 4)
    assert len(shares) == 4
    assert all(s != secret.hex() for s in shares)
    assert phalanx.recombine(shares) == secret.hex()
    assert phalanx.recombine(list(reversed(shares))) == secret.hex()


def test_resurrect_orders_fragments_and_votes_format():
    blob = b"-----BEGIN PRIVATE KEY-----\nAAAA\n"
    half = len(blob) // 2
    frags = [{"offset": half, "hex": blob[half:].hex()}, {"offset": 0, "hex": blob[:half].hex()}]
    r = phalanx.resurrect(frags)
    assert r["format"] == "pkcs8"
    assert r["bytes"] == len(blob)


def test_resurrect_marks_unknown():
    assert phalanx.resurrect([{"offset": 0, "hex": b"zzzz".hex()}])["format"] == "unknown"


def _jwt(header: dict, body: dict) -> str:
    def e(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{e(header)}.{e(body)}.sig"


def test_jwtflags_flags_alg_none_and_missing_exp():
    assert phalanx.jwt_flags(_jwt({"alg": "none"}, {"sub": "1"}))["risk"] == "alg-none"
    assert phalanx.jwt_flags(_jwt({"alg": "HS256"}, {"sub": "1"}))["risk"] == "no-exp"
    assert phalanx.jwt_flags(_jwt({"alg": "HS256", "kid": "k"}, {"exp": 1}))["risk"] == "ok"
    assert phalanx.jwt_flags("not.a.jwt")["valid_shape"] is False
