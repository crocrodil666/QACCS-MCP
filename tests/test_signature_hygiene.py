"""Secret hygiene: sign round-trips that must not leak, per key kind.

Every test here derives a key, uses it, and then greps every observable surface -
the tool result, captured stdout, captured stderr - for the secret string.
Fail means the secret appeared anywhere. There is no partial credit.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

import app.tools  # noqa: F401  (registers the MCP surface)
from app import abilities
from app.registry import call_tool

ROOT = Path(__file__).resolve().parent.parent

#: A published test vector. The address is what the key DERIVES - the test computes
#: it fresh via the keyring rather than trusting the constant.
EVM_KEY = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"


def _evm_secret_for(seed: str) -> str:
    """The exact key bytes the keyring derives for a seed - the secret under test."""
    return "0x" + hashlib.sha256(
        f"qaccs-ability-keyring/evm/{seed}".encode()).hexdigest()


DRIVER = '''
import json, sys
sys.path.insert(0, {root!r})
kind, endpoint = {kind!r}, {endpoint!r}
import app.tools
from app.registry import call_tool
if kind == "evm":
    kr = call_tool("ability.keyring", {{"backend": "evm", "seed": {seed!r}}})
    addr = kr["data"]["identifiers"]["evm"]["identifier"]
    r = call_tool("ability.evm_sign_tx", {{"seed": {seed!r}, "endpoint": endpoint,
                                          "to": addr, "value_wei": 1}})
else:
    kr = call_tool("ability.keyring", {{"backend": "solana", "seed": {seed!r}}})
    addr = kr["data"]["identifiers"]["solana"]["identifier"]
    r = call_tool("ability.solana_sign_tx", {{"seed": {seed!r}, "endpoint": endpoint,
                                             "kind": "memo", "memo": "hygiene"}})
json.dump({{"address": addr, "tool_result": r, "identifiers": kr["data"]["identifiers"]}},
          sys.stdout, default=str)
'''


def _run_driver(kind: str, endpoint: str, seed: str) -> tuple[dict, str, str]:
    """Run the signing driver in a fresh interpreter; capture stdout/stderr."""
    script = DRIVER.format(root=str(ROOT), kind=kind, endpoint=endpoint, seed=seed)
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True,
                          timeout=180, cwd=str(ROOT))
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        data = {}
    return data, proc.stdout, proc.stderr


# --------------------------------------------------------------- key kinds
def _kp_b58(kp) -> str:
    """base58 of the 64-byte keypair via base58 lib (solders has no serializer)."""
    import base58
    return base58.b58encode(bytes(kp)).decode("ascii")


def test_solana_base58_kind_is_recognized_not_swallowed() -> None:
    """A base58 Solana secret must classify as solana_secret_key, deriving a pubkey."""
    from solders.keypair import Keypair

    kp = Keypair.from_seed(bytes(range(32)))
    b58 = _kp_b58(kp)
    from app import cybernetics

    scan = cybernetics.secret_scan(f"WALLET_SECRET={b58}")
    key_rows = [f for f in scan["findings"] if f["kind"] == "solana_secret_key"]
    assert key_rows, f"base58 secret not detected: {[f['kind'] for f in scan['findings']]}"
    assert key_rows[0].get("controls_pubkey") == str(kp.pubkey())
    assert key_rows[0]["severity"] == "critical"


def test_evm_hex_kind_is_recognized_and_derives_checksum_address() -> None:
    """The hex key must keep its evm_private_key kind even though an assignment
    pattern also matches - this is exactly the overlap that used to eat the kind."""
    from app import cybernetics

    scan = cybernetics.secret_scan(f"PRIVATE_KEY={EVM_KEY}")
    key_rows = [f for f in scan["findings"] if f["kind"] == "evm_private_key"]
    assert key_rows, f"hex key not detected: {[f['kind'] for f in scan['findings']]}"
    derived = key_rows[0]["controls_address"]
    assert derived.startswith("0x") and len(derived) == 42
    from app.abilities.keyring import checksum_address
    assert checksum_address(derived.lower()) == derived  # EIP-55 round-trips


def test_solana_base58_and_hex_kinds_are_distinct_findings() -> None:
    from solders.keypair import Keypair
    from app import cybernetics

    b58 = _kp_b58(Keypair.from_seed(bytes(range(1, 33))))
    scan = cybernetics.secret_scan(f"SOL_SEED={b58} EVM_KEY={EVM_KEY}")
    kinds = {f["kind"] for f in scan["findings"]}
    assert {"solana_secret_key", "evm_private_key"} <= kinds


def test_keyring_accepts_base58_inline_and_json_array_alike() -> None:
    """Both Solana encodings must load to the SAME pubkey - the kind distinction
    must never change the key the lab actually uses."""
    from solders.keypair import Keypair

    kp = Keypair.from_seed(bytes(range(64, 96)))
    b58 = _kp_b58(kp)
    payload = "[" + ",".join(str(b) for b in bytes(kp)) + "]"
    mon = pytest.MonkeyPatch()
    try:
        mon.setenv("SOLANA_KEYPAIR_JSON", b58)
        first = abilities.keyring.load_solana()
        mon.setenv("SOLANA_KEYPAIR_JSON", payload)
        second = abilities.keyring.load_solana()
    finally:
        mon.undo()
    assert str(first["pubkey"]) == str(second["pubkey"]) == str(kp.pubkey())
    assert first["encoding"] == "base58" and second["encoding"] == "json-array"


# --------------------------------------------------------------- EVM round trip
@pytest.fixture(scope="module")
def anvil():
    import shutil
    import subprocess
    import time

    import httpx

    anvil_bin = shutil.which("anvil")
    if not anvil_bin:  # pragma: no cover - exercised in the container acceptance run
        pytest.skip("anvil not on host")
    port = 47511
    proc = subprocess.Popen([anvil_bin, "--host", "127.0.0.1", "--port", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    endpoint = f"http://127.0.0.1:{port}"
    deadline = time.time() + 30
    while time.time() < deadline:
        try:
            httpx.post(endpoint, json={"jsonrpc": "2.0", "id": 1,
                                       "method": "eth_chainId", "params": []}, timeout=2)
            break
        except Exception:
            time.sleep(0.3)
    yield endpoint
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:  # pragma: no cover
        proc.kill()


def test_evm_roundtrip_pubkey_matches_and_signature_verifies(anvil) -> None:
    seed = "hygiene-evm-1"
    secret = _evm_secret_for(seed)
    data, stdout, stderr = _run_driver("evm", anvil, seed)
    assert data, f"driver produced no JSON: {stderr[-400:]}"
    assert data["tool_result"]["ok"] is True, data["tool_result"]["summary"]

    # 1. the returned address matches the one the keyring derives
    assert data["tool_result"]["data"]["from_address"] == data["address"]
    assert data["tool_result"]["data"]["checks"]["address_matches_keyring"] is True

    # 2. the signature verifies: recovering the signer from the raw tx gives the address
    from eth_account import Account
    raw = data["tool_result"]["data"]["raw_transaction"]
    assert Account.recover_transaction(raw).lower() == data["address"].lower()

    # 3. the secret string appears nowhere: not in stdout, stderr, or the result
    haystack = json.dumps(data) + stdout + stderr
    assert secret not in haystack, "the private key leaked into observable output"
    assert secret[2:] not in haystack, "the private key (no 0x) leaked into output"


def test_evm_default_blocks_real_send(anvil) -> None:
    """BROADCAST_ALLOWED=false (the default): payload returned, nothing sent."""
    seed = "hygiene-evm-gate"
    result = call_tool("ability.evm_sign_tx",
                       {"seed": seed, "endpoint": anvil, "to": "0x" + "11" * 20,
                        "value_wei": 10, "broadcast": True})
    data = result["data"]
    assert result["ok"] is True
    # The signed payload IS returned even when sending is refused.
    assert data["raw_transaction"].startswith("0x") and len(data["raw_transaction"]) > 20
    assert data["broadcast_gate"]["requested"] is True
    assert data["broadcast_gate"]["allowed"] is False
    assert data.get("broadcast", {}).get("sent") is not True
    assert "not enabled" in data["broadcast_gate"]["reason"]


def test_solana_roundtrip_pubkey_matches_and_no_secret_in_output() -> None:
    seed = "hygiene-sol-1"
    endpoint, proc = _solana_validator()
    try:
        from solders.keypair import Keypair

        data, stdout, stderr = _run_driver("solana", endpoint, seed)
        assert data, f"driver produced no JSON: {stderr[-400:]}"
        assert data["tool_result"]["ok"] is True, data["tool_result"]["summary"]

        expected = Keypair.from_seed(hashlib.sha256(
            f"qaccs-ability-keyring/solana/{seed}".encode()).digest())
        assert data["address"] == str(expected.pubkey())
        assert data["tool_result"]["data"]["checks"]["pubkey_matches_keyring"] is True
        assert data["tool_result"]["data"].get("signature", "")

        hay = json.dumps(data) + stdout + stderr
        derived_hex = hashlib.sha256(
            f"qaccs-ability-keyring/solana/{seed}".encode()).hexdigest()
        assert derived_hex not in hay, "the derived seed leaked into output"
        assert bytes(expected).hex() not in hay, "the private key bytes leaked into output"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:  # pragma: no cover
            proc.kill()


def _solana_validator():
    """Boot a local validator or skip; yields (endpoint, proc)."""
    import shutil
    import subprocess
    import time

    import httpx

    val = shutil.which("solana-test-validator")
    if not val:  # pragma: no cover - exercised in the container acceptance run
        pytest.skip("solana-test-validator not on host")
    proc = subprocess.Popen(
        [val, "--ledger", str(ROOT / "data" / "work" / "val-ledger"), "--reset",
         "--rpc-port", "48901", "--faucet-port", "48902", "--quiet"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 120
    endpoint = "http://127.0.0.1:48901"
    while time.time() < deadline:
        try:
            if httpx.post(endpoint, json={"jsonrpc": "2.0", "id": 1,
                                          "method": "getHealth", "params": []},
                          timeout=2).status_code == 200:
                return endpoint, proc
        except Exception:
            time.sleep(0.5)
    proc.terminate()
    pytest.skip("solana-test-validator did not become healthy")


def test_solana_base58_env_key_used_verbatim() -> None:
    """A base58 secret supplied via env must be used as-is: same pubkey out."""
    from solders.keypair import Keypair

    kp = Keypair.from_seed(bytes(range(128, 160)))
    b58 = _kp_b58(kp)
    mon = pytest.MonkeyPatch()
    try:
        mon.setenv("SOLANA_KEYPAIR_JSON", b58)
        loaded = abilities.keyring.load_solana()
    finally:
        mon.undo()
    assert str(loaded["pubkey"]) == str(kp.pubkey())
    assert "base58" in loaded["source"]
