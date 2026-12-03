"""Token-2022 extension profiler (charter 196-215 support)."""
from app.abilities import token2022


def _mint_buf(exts: list[tuple[int, bytes]]) -> bytes:
    raw = bytearray(82)
    raw += b"\x00" * (165 - len(raw))
    raw.append(1)  # AccountType::Mint
    for etype, data in exts:
        raw += etype.to_bytes(2, "little") + len(data).to_bytes(2, "little") + data
    return bytes(raw)


def test_parses_hook_and_delegate():
    hook = b"\x11" * 32 + b"\x22" * 32
    out = token2022.parse(_mint_buf([(18, hook), (14, b"\x33" * 32)]))
    assert out["has_hook"] and out["has_permanent_delegate"]
    assert out["gating_capable"] and out["clawback_capable"]
    assert not out["has_transfer_fee"]
    assert len(out["extensions"][0]["program"]) >= 32


def test_fee_bps_read_and_max():
    data = bytearray(108)
    data[106:108] = (250).to_bytes(2, "little")
    out = token2022.parse(_mint_buf([(1, bytes(data))]))
    assert out["fee_bps_max"] == 250
    assert out["has_transfer_fee"] and not out["has_hook"]


def test_metadata_pointer():
    out = token2022.parse(_mint_buf([(22, b"\x44" * 64)]))
    assert out["has_metadata_pointer"]


def test_no_tlv():
    assert token2022.parse(bytes(82) + b"\x00" * 84)["extensions"] == []
