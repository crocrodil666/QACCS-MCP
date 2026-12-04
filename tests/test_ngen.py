"""New-gen primitives: a hit must be proved by derivation, never by pattern alone."""
from app import ngen


def test_evm_derivation_is_correct():
    # known vector: priv 1 -> 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf
    assert ngen.evm_address("00" * 31 + "01").lower() == "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"


def test_scan_finds_and_proves_hex():
    blob = b"const k='0x" + (b"00" * 31 + b"01") + b"'"
    r = ngen.scan(blob)
    assert r["proved"] == 1
    assert r["hits"][0]["kind"] == "evm-hex"
    assert r["hits"][0]["address"].lower() == "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"


def test_scan_rejects_short_hex():
    assert ngen.scan(b"deadbeef")["count"] == 0


def test_pem_and_xpub_detected():
    r = ngen.scan(b"-----BEGIN EC PRIVATE KEY-----\nxx\n-----END EC PRIVATE KEY-----")
    assert any(h["kind"] == "pem" for h in r["hits"])
    r2 = ngen.scan(b"xpub" + b"A" * 108)
    assert any(h["kind"] == "xpub" for h in r2["hits"])


def test_mnemonic_word_count():
    m = b" ".join([b"abandon"] * 11 + [b"about"])
    r = ngen.scan(m)
    assert any(h["kind"] == "mnemonic" for h in r["hits"])


def test_sol_b58_roundtrip_is_64_bytes():
    raw = bytes(range(64))
    enc = ngen._b58e(raw)
    assert len(ngen._b58d(enc)) == 64
