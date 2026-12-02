"""Signing: build, sign, simulate - and broadcast only when both gates open.

Every signing entry point returns the same contract:

* ``tx_base64`` / ``raw_transaction`` - the signed bytes,
* ``simulation`` - what the node said would happen, always attempted first, with a
  plain ``verdict``/``clean`` flag beside the raw error,
* ``broadcast`` - absent unless the caller passed ``broadcast=True`` *and* the
  operator turned on ``QACCS_ALLOW_BROADCAST``; on a broadcast it carries the
  signature, the fee actually paid and the measured balance delta,
* ``checks`` - the invariants this ability owns: the payload exists, it recovers to
  the signer, and nothing was sent unless the gate opened on a clean simulation.

``checks`` deliberately does not score the chain's opinion of the transaction. A
derived demo key holds no funds, so ``eth_call`` reverts with "insufficient funds"
while the signed payload is perfectly valid; that lands in ``simulation.verdict``
as data instead of turning a good signature into a failed tool call, and the
broadcast branch still refuses to send on it.

Read-only is the default in two independent places, so neither a model nor a
tool argument alone can move funds.
"""
from __future__ import annotations

import base64
import time
from typing import Any

from .. import toolchain
from ..config import SETTINGS
from . import ability, forks, keyring, rpc

MEMO_PROGRAM = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"

#: Signatures this process has already submitted. Submission is checked against the
#: chain too; this is the cheap first line against a double send in one process.
_SENT: set[str] = set()


def _already_sent(signature: str) -> bool:
    return signature in _SENT


def _mark_sent(signature: str) -> None:
    if signature:
        _SENT.add(signature)


def _sent(result: dict[str, Any]) -> bool:
    """True only when this call really broadcast: an absent block means nothing sent."""
    return bool((result.get("broadcast") or {}).get("sent"))


def _gate(broadcast: bool, endpoint: str) -> tuple[bool, str]:
    """Both switches must be on: the call argument and the operator env switch."""
    if not broadcast:
        return False, "read-only: pass broadcast=true to send (default is simulation only)"
    if not SETTINGS.broadcast_allowed:
        return False, "QACCS_ALLOW_BROADCAST is not enabled on this host"
    if not SETTINGS.broadcast_allow_remote and not rpc.is_loopback(endpoint):
        return False, (f"{endpoint} is not a loopback fork; set "
                       "QACCS_BROADCAST_ALLOW_REMOTE=true to allow it")
    return True, "both gates open"


def _resolve(chain: str, endpoint: str) -> str:
    if endpoint:
        return rpc.normalize(endpoint)
    for row in reversed(forks.list_forks()):
        if row["chain"] == chain and row["alive"]:
            return row["endpoint"]
    configured = SETTINGS.solana_rpc_url if chain == "solana" else SETTINGS.evm_rpc_url
    if configured:
        return rpc.normalize(configured)
    raise ValueError(f"no {chain} endpoint: boot a fork with ability.{chain}_fork_up, pass "
                     "endpoint=..., or set the matching *_RPC_URL")


def _balance_solana(endpoint: str, pubkey: str) -> int | None:
    probe = rpc.probe(endpoint, "getBalance", [pubkey])
    return int(probe["result"]["value"]) if probe["ok"] and probe["result"] else None



@ability("ability.solana_sign_tx", "Sign a Solana transaction", 45,
         requires=("solana-test-validator",), writes=True, chain="solana")
def solana_sign_tx(to: str = "", lamports: int = 1000, kind: str = "transfer",
                   memo: str = "", endpoint: str = "", seed: str = "",
                   broadcast: bool = False, timeout: int = 60) -> dict[str, Any]:
    """Build, sign and simulate a Solana transaction; broadcast only when gated open."""
    try:
        from solders.hash import Hash  # type: ignore
        from solders.instruction import AccountMeta, Instruction  # type: ignore
        from solders.pubkey import Pubkey  # type: ignore
        from solders.system_program import TransferParams, transfer  # type: ignore
        from solders.transaction import Transaction  # type: ignore
    except ImportError as exc:  # pragma: no cover - the image installs the pins
        raise toolchain.ToolchainMissing(
            "python packages solders/solana are required for Solana signing") from exc
    target = _resolve("solana", endpoint)
    key = keyring.load_solana(seed)
    signer = key["keypair"]
    destination = to or str(signer.pubkey())
    blockhash_probe = rpc.probe(target, "getLatestBlockhash",
                                [{"commitment": "confirmed"}], timeout=15)
    if not blockhash_probe["ok"]:
        raise ValueError(f"no recent blockhash from {target}: {blockhash_probe['error']}")
    blockhash = Hash.from_string(blockhash_probe["result"]["value"]["blockhash"])
    if kind == "memo":
        instructions = [Instruction(Pubkey.from_string(MEMO_PROGRAM),
                                    memo.encode("utf-8")[:200],
                                    [AccountMeta(signer.pubkey(), True, True)])]
    else:
        instructions = [transfer(TransferParams(from_pubkey=signer.pubkey(),
                                                to_pubkey=Pubkey.from_string(destination),
                                                lamports=int(lamports)))]
    tx = Transaction.new_signed_with_payer(instructions, signer.pubkey(), [signer], blockhash)
    payload = base64.b64encode(bytes(tx)).decode("ascii")
    message_b64 = base64.b64encode(bytes(tx.message)).decode("ascii")
    signature = str(tx.signatures[0]) if tx.signatures else ""
    fee_probe = rpc.probe(target, "getFeeForMessage", [message_b64, {"commitment": "confirmed"}])
    fee_lamports = (fee_probe["result"] or {}).get("value") if fee_probe["ok"] else None
    before = _balance_solana(target, str(signer.pubkey()))
    simulation = rpc.probe(target, "simulateTransaction",
                           [payload, {"encoding": "base64", "sigVerify": False,
                                      "replaceRecentBlockhash": True,
                                      "commitment": "confirmed"}], timeout=30)
    sim_value = ((simulation.get("result") or {}).get("value") or {}) if simulation["ok"] else {}
    # Never send on a dirty simulation: a failed probe or an on-chain err is enough
    # to stop, because the only thing worse than not sending is sending something
    # the node already told us would fail.
    simulation_clean = bool(simulation["ok"]) and sim_value.get("err") is None
    result: dict[str, Any] = {
        "chain": "solana", "kind": kind, "endpoint": target,
        "from_pubkey": str(signer.pubkey()), "to_pubkey": destination,
        "lamports": int(lamports) if kind != "memo" else 0,
        "signature": signature, "tx_base64": payload, "blockhash": str(blockhash),
        "fee_lamports": fee_lamports, "balance_before": before, "key_source": key["source"],
        "simulation": {"ran": simulation["ok"], "error": simulation.get("error", ""),
                       "err": sim_value.get("err"),
                       "units_consumed": sim_value.get("unitsConsumed"),
                       "logs": (sim_value.get("logs") or [])[-8:],
                       "account_delta": sim_value.get("accounts"),
                       "verdict": "clean" if simulation_clean else "not clean",
                       "clean": simulation_clean},
    }
    allowed, reason = _gate(broadcast, target)
    result["broadcast_gate"] = {"requested": bool(broadcast), "allowed": allowed,
                               "reason": reason}
    if broadcast and allowed:
        if not simulation_clean:
            result["broadcast"] = {"sent": False, "already_seen": False,
                                   "reason": (f"refused to send: simulation not clean "
                                              f"(ok={simulation['ok']}, err={sim_value.get('err')})")}
        else:
            result["broadcast"] = _send_solana(target, payload, str(signer.pubkey()), before,
                                               timeout, signature_hint=signature)
    result["checks"] = {
        "signed": bool(signature),
        "simulated": bool(simulation["ok"]),
        "pubkey_matches_keyring": result["from_pubkey"] == key["pubkey"],
        # A refused send is the correct outcome, so it passes; a real send only
        # passes when the gate opened and the simulation was clean.
        "no_send_without_gate": (not _sent(result)) or allowed,
        "no_send_after_dirty_simulation": (not _sent(result)) or simulation_clean,
    }
    result["passed"] = all(result["checks"].values())
    return result


@ability("ability.solana_sim_tx", "Simulate a raw Solana message", 45,
         requires=("solana-test-validator",), chain="solana")
def solana_sim_tx(message_b64: str = "", endpoint: str = "", seed: str = "",
                  broadcast: bool = False, timeout: int = 60) -> dict[str, Any]:
    """Deserialize a base64 wire message, (optionally) sign it, and simulate it.

    Pure evaluation primitive for bespoke program instructions on a fork:
    ``simulateTransaction`` only - nothing is ever broadcast here, the
    ``broadcast`` argument is accepted for interface parity with
    :func:`solana_sign_tx` but ignored, keeping this tool strictly read-only.
    Unsigned messages are accepted: the simulation runs with ``sigVerify``
    false and ``replaceRecentBlockhash`` true, so fee payer derivability and
    freshness stay honest while no key material is involved.
    """
    target = _resolve("solana", endpoint)
    probe_err: str | None = None
    try:
        raw = base64.b64decode(message_b64)
        # Frame as a zero-signature transaction wire: ShortVec(0) + message.
        # With sigVerify=false + replaceRecentBlockhash=true nodes simulate it.
        payload = base64.b64encode(b"\x00" + raw).decode("ascii")
        try:
            from solders.transaction import Transaction  # type: ignore
            from solders.versioned_message import VersionedMessage  # type: ignore
            versioned = VersionedMessage.deserialize(raw)
            key = keyring.load_solana(seed)
            signer = key["keypair"]
            tx = Transaction([signer.pubkey()], versioned)
            tx.partial_sign([signer], versioned.recent_blockhash())
            payload = base64.b64encode(bytes(tx)).decode("ascii")
        except ImportError:
            pass
        sim = rpc.probe(target, "simulateTransaction",
                        [payload, {"encoding": "base64", "sigVerify": False,
                                   "replaceRecentBlockhash": True,
                                   "commitment": "processed"}], timeout=timeout)
        value = ((sim.get("result") or {}).get("value") or {}) if sim["ok"] else {}
        if not sim["ok"]:
            probe_err = str(sim.get("error") or "simulation probe failed")[:180]
        return _sim_response(target, value, bool(sim["ok"]), probe_err)
    except toolchain.ToolchainMissing:
        raise
    except Exception as exc:  # noqa: BLE001
        return {"chain": "solana", "tool": "ability.solana_sim_tx",
                "endpoint": target, "simulated": False, "clean": False,
                "err": f"{type(exc).__name__}: {exc}", "logs": [],
                "passed": False}


def _sim_response(target: str, value: dict, ok: bool,
                  probe_err: str | None = None) -> dict:
    logs = value.get("logs") or []
    err = value.get("err")
    clean = bool(ok) and err is None
    return {"chain": "solana", "tool": "ability.solana_sim_tx",
            "endpoint": target, "simulated": True, "clean": clean,
            "err": err if err is not None else probe_err,
            "probe_ok": ok,
            "units_consumed": value.get("unitsConsumed"),
            "logs": logs, "return_data": value.get("returnData"),
            "accounts_b64": value.get("accounts"),
            "passenger_note": "read-only simulation; no submission path exists here",
            "passed": clean}


def _send_solana(target: str, payload: str, pubkey: str, before: int | None,
                 timeout: int, signature_hint: str = "") -> dict[str, Any]:
    # Unseen check: if the RPC already knows this signature, never send it again.
    if signature_hint:
        prior = rpc.probe(target, "getSignatureStatuses",
                          [[signature_hint], {"searchTransactionHistory": True}], timeout=15)
        value = ((prior.get("result") or {}).get("value") or [None])[0] if prior["ok"] else None
        if value and value.get("confirmationStatus"):
            return {"sent": False, "already_seen": True,
                    "reason": f"signature {signature_hint[:16]}... is already on chain"}
    if signature_hint and _already_sent(signature_hint):
        return {"sent": False, "already_seen": True,
                "reason": "this process already submitted that signature"}
    sent = rpc.probe(target, "sendTransaction",
                     [payload, {"encoding": "base64", "preflightCommitment": "confirmed"}],
                     timeout=30)
    row: dict[str, Any] = {"sent": sent["ok"], "error": sent["error"]}
    if not sent["ok"]:
        return row
    signature = sent["result"]
    _mark_sent(signature)
    row["tx_signature"] = signature
    deadline = time.time() + timeout
    while time.time() < deadline:
        status = rpc.probe(target, "getSignatureStatuses",
                           [[signature], {"searchTransactionHistory": True}])
        value = ((status.get("result") or {}).get("value") or [None])[0]
        if value and value.get("confirmationStatus") in {"confirmed", "finalized"}:
            row["confirmation_status"] = value.get("confirmationStatus")
            break
        time.sleep(0.25)
    detail = rpc.probe(target, "getTransaction",
                       [signature, {"encoding": "json", "maxSupportedTransactionVersion": 0,
                                    "commitment": "confirmed"}], timeout=30)
    receipt = detail.get("result") if detail["ok"] else None
    if receipt:
        meta = receipt.get("meta") or {}
        row["fee_paid_lamports"] = meta.get("fee")
        row["slot"] = receipt.get("slot")
    after = _balance_solana(target, pubkey)
    row["balance_after"] = after
    row["balance_delta"] = None if before is None or after is None else after - before
    return row


def _evm_hex(value: int) -> str:
    return hex(int(value))


def _recovers_to(raw_hex: str, address: str) -> bool:
    """Recover the signer from the raw transaction.

    A payload whose signature does not recover to the expected address is not a
    signature, so this is the honest test that signing worked - it never looks at
    the key, only at what the signed bytes prove.
    """
    try:
        from eth_account import Account  # type: ignore

        return Account.recover_transaction(raw_hex).lower() == address.lower()
    except Exception:  # noqa: BLE001 - an unrecoverable payload is simply not a pass
        return False


def _evm_key_bytes(private_key: Any) -> bytes:
    """The 32 raw key bytes, whatever shape the keyring handed back.

    ``eth_keys.PrivateKey`` implements ``__index__``, so ``bytes(pk)`` does not
    mean "serialise me" - it means "build a bytes object that long", i.e. a
    2**256-byte allocation that raises OverflowError instead of signing. Always
    go through ``to_bytes()`` (or the raw buffer) and never through ``bytes(pk)``.
    """
    if isinstance(private_key, (bytes, bytearray, memoryview)):
        raw = bytes(private_key)
    elif isinstance(private_key, str):
        cleaned = private_key[2:] if private_key.startswith("0x") else private_key
        raw = bytes.fromhex(cleaned)
    elif hasattr(private_key, "to_bytes"):
        raw = private_key.to_bytes()
    else:  # last resort: an int-like key
        raw = int(private_key).to_bytes(32, "big")
    if len(raw) != 32:
        raise ValueError(f"EVM private key must be 32 bytes, got {len(raw)}")
    return raw


def _balance_evm(endpoint: str, address: str) -> int | None:
    probe = rpc.probe(endpoint, "eth_getBalance", [address, "latest"])
    return int(str(probe["result"]), 16) if probe["ok"] and probe["result"] else None


@ability("ability.evm_sign_tx", "Sign an EVM transaction", 47, requires=("anvil",),
         writes=True, chain="evm")
def evm_sign_tx(to: str = "", value_wei: int = 0, data: str = "0x", endpoint: str = "",
                seed: str = "", gas: int = 0, broadcast: bool = False, timeout: int = 60
                ) -> dict[str, Any]:
    """Build, sign and simulate an EVM transaction; broadcast only when gated open."""
    try:
        from eth_account import Account  # type: ignore
    except ImportError as exc:  # pragma: no cover - the image installs the pins
        raise toolchain.ToolchainMissing(
            "python package eth-account is required for EVM signing") from exc
    target = _resolve("evm", endpoint)
    key = keyring.load_evm(seed)
    signer = Account.from_key(_evm_key_bytes(key["private_key"]))
    payload_data = data if data.startswith("0x") else "0x" + data
    if not to and payload_data in {"0x", ""}:
        raise ValueError("give a recipient address, or calldata for a deployment")
    chain_probe = rpc.probe(target, "eth_chainId", [])
    gas_probe = rpc.probe(target, "eth_gasPrice", [])
    nonce_probe = rpc.probe(target, "eth_getTransactionCount", [signer.address, "pending"])
    if not (chain_probe["ok"] and gas_probe["ok"] and nonce_probe["ok"]):
        raise ValueError(f"{target} did not answer chainId/gasPrice/nonce")
    chain_id = int(str(chain_probe["result"]), 16)
    gas_price = int(str(gas_probe["result"]), 16)
    nonce = int(str(nonce_probe["result"]), 16)
    call = {"from": signer.address, "to": to or None, "value": _evm_hex(value_wei),
            "data": payload_data}
    estimate = rpc.probe(target, "eth_estimateGas", [call])
    gas_limit = int(gas) if gas else (
        int(str(estimate["result"]), 16) if estimate["ok"] and estimate["result"] else 21000)
    tx = {"nonce": nonce, "gas": gas_limit, "gasPrice": gas_price, "chainId": chain_id,
          "value": int(value_wei), "data": payload_data}
    if to:
        tx["to"] = to
    signed = signer.sign_transaction(tx)
    raw = getattr(signed, "raw_transaction", None) or getattr(signed, "rawTransaction")
    raw_hex = raw.hex() if isinstance(raw, (bytes, bytearray)) else str(raw)
    if not raw_hex.startswith("0x"):
        raw_hex = "0x" + raw_hex
    simulated = rpc.probe(target, "eth_call", [call, "latest"])
    simulation_clean = bool(simulated["ok"]) and not (
        isinstance(simulated.get("result"), str) and simulated["result"] == "")
    before = _balance_evm(target, signer.address)
    result: dict[str, Any] = {
        "chain": "evm", "endpoint": target, "from_address": signer.address,
        "to_address": to, "value_wei": int(value_wei), "nonce": nonce,
        "chain_id": chain_id, "gas_limit": gas_limit, "gas_price_wei": gas_price,
        "raw_transaction": raw_hex, "tx_hash": "0x" + bytes(signed.hash).hex(),
        "fee_cap_wei": gas_limit * gas_price, "balance_before": before,
        "key_source": key["source"],
        "simulation": {"ran": simulated["ok"], "error": simulated.get("error", ""),
                       "return_data": simulated.get("result"),
                       "estimate_gas": estimate.get("result") if estimate["ok"] else None,
                       # The node's answer, stated plainly: a demo key that holds no
                       # funds reverts here while the signed payload stays valid, and
                       # that has to be readable without guessing from the error text.
                       "verdict": "clean" if simulation_clean else "not clean",
                       "clean": simulation_clean},
    }
    allowed, reason = _gate(broadcast, target)
    result["broadcast_gate"] = {"requested": bool(broadcast), "allowed": allowed,
                                "reason": reason}
    if broadcast and allowed:
        if not simulation_clean:
            result["broadcast"] = {"sent": False, "already_seen": False,
                                   "reason": (f"refused to send: eth_call simulation not clean "
                                              f"(ok={simulated['ok']})")}
        else:
            result["broadcast"] = _send_evm(target, raw_hex, signer.address, before, timeout,
                                            tx_hash="0x" + bytes(signed.hash).hex())
    result["checks"] = {
        "signed": bool(raw_hex),
        # The signed bytes must prove the signer, not merely exist.
        "signature_recovers_to_signer": _recovers_to(raw_hex, signer.address),
        "address_matches_keyring": result["from_address"] == key["address"],
        # Nothing is sent unless the gate opened - a refusal is what should happen,
        # so it is a pass, and a send is only a pass when the gate allowed it.
        "no_send_without_gate": (not _sent(result)) or allowed,
        # Same rule against the chain's own answer: a dirty simulation can never
        # justify a send, whichever switch was flipped.
        "no_send_after_dirty_simulation": (not _sent(result)) or simulation_clean,
    }
    result["passed"] = all(result["checks"].values())
    return result


def _send_evm(target: str, raw_hex: str, address: str, before: int | None,
              timeout: int, tx_hash: str = "") -> dict[str, Any]:
    # Unseen check: a receipt for this hash means someone already landed it.
    if tx_hash:
        prior = rpc.probe(target, "eth_getTransactionReceipt", [tx_hash], timeout=15)
        if prior["ok"] and prior.get("result"):
            return {"sent": False, "already_seen": True,
                    "reason": f"tx {tx_hash[:18]}... already has a receipt"}
    if tx_hash and _already_sent(tx_hash):
        return {"sent": False, "already_seen": True,
                "reason": "this process already submitted that transaction"}
    sent = rpc.probe(target, "eth_sendRawTransaction", [raw_hex], timeout=30)
    row: dict[str, Any] = {"sent": sent["ok"], "error": sent["error"]}
    if not sent["ok"]:
        return row
    tx_hash = sent["result"]
    _mark_sent(tx_hash)
    row["tx_signature"] = tx_hash
    receipt: dict[str, Any] | None = None
    deadline = time.time() + timeout
    while time.time() < deadline:
        probe = rpc.probe(target, "eth_getTransactionReceipt", [tx_hash], timeout=15)
        if probe["ok"] and probe["result"]:
            receipt = probe["result"]
            break
        time.sleep(0.25)
    if receipt:
        gas_used = int(str(receipt.get("gasUsed", "0x0")), 16)
        effective = int(str(receipt.get("effectiveGasPrice", "0x0")), 16)
        row["status"] = int(str(receipt.get("status", "0x0")), 16)
        row["gas_used"] = gas_used
        row["fee_paid_wei"] = gas_used * effective
        row["block_number"] = int(str(receipt.get("blockNumber", "0x0")), 16)
    after = _balance_evm(target, address)
    row["balance_after"] = after
    row["balance_delta"] = None if before is None or after is None else after - before
    return row

