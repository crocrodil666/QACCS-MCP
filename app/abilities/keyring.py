"""Key material: loaded from disk, derived in memory, never printed.

The contract for every entry point in this module is the same - a caller gets a
public identifier (Solana pubkey or EVM address) and a statement about the file
it came from. Private key bytes exist only inside this process, only long enough
to sign, and every path that reads them registers them with
:func:`app.toolchain.register_secret` so any captured stream is redacted.

File permissions are enforced, not assumed: a key file that is group- or
world-readable is repaired to 0600 and the repair is reported.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from .. import toolchain
from ..config import SETTINGS
from . import ability

SOLANA_KEYPAIR_ENV = "SOLANA_KEYPAIR_PATH"
EVM_PRIVATE_KEY_ENV = "EVM_PRIVATE_KEY_PATH"
#: Inline variants: key material may arrive through the environment instead of a
#: file, which is how a deployed instance receives it without a writable secret file.
SOLANA_KEYPAIR_JSON_ENV = "SOLANA_KEYPAIR_JSON"
EVM_PRIVATE_KEY_JSON_ENV = "EVM_PRIVATE_KEY_JSON"

_B58_ALPHABET = set("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")

_KEY_SALT = "qaccs-ability-keyring/1"


class KeyMaterialError(RuntimeError):
    """Key material could not be loaded safely."""


def _secure_file(path: Path) -> dict[str, Any]:
    """Stat a key file, repair loose permissions to 0600, and read it."""
    try:
        st = path.stat()
    except OSError as exc:
        raise KeyMaterialError(f"{path} is not readable: {exc.strerror or exc}") from exc
    mode = stat.S_IMODE(st.st_mode)
    repaired = False
    if mode & 0o077:
        try:
            path.chmod(0o600)
            repaired = True
            mode = stat.S_IMODE(path.stat().st_mode)
        except OSError:
            repaired = False
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise KeyMaterialError(f"{path} could not be read: {exc.strerror or exc}") from exc
    toolchain.register_secret(text)
    return {"file": str(path), "mode": f"{mode:04o}", "mode_600": mode == 0o600,
            "repaired_mode": repaired, "bytes": st.st_size, "text": text}


def checksum_address(address: str) -> str:
    """EIP-55 checksum without pulling a web3 client into the hot path."""
    body = address.lower().replace("0x", "")
    try:
        from Crypto.Hash import keccak  # type: ignore
    except ImportError:  # pragma: no cover - the image installs the pin
        return "0x" + body
    digest = keccak.new(digest_bits=256)
    digest.update(body.encode("ascii"))
    hashed = digest.hexdigest()
    out = "".join(ch.upper() if ch.isalpha() and int(hashed[i], 16) >= 8 else ch
                  for i, ch in enumerate(body))
    return "0x" + out


def _derived_seed(backend: str, seed: str) -> bytes:
    return hashlib.sha256(f"{_KEY_SALT}/{backend}/{seed}".encode("utf-8")).digest()


def _solana_from_text(text: str, source: str) -> dict[str, Any]:
    try:
        from solders.keypair import Keypair  # type: ignore
    except ImportError as exc:  # pragma: no cover - the image installs the pin
        raise KeyMaterialError(
            "python package 'solders' is required to read Solana keypairs "
            "(pinned in requirements.lock)") from exc
    cleaned = text.strip()
    raw: bytes
    if cleaned.startswith("["):
        try:
            parsed = json.loads(cleaned)
        except ValueError as exc:
            raise KeyMaterialError("Solana keypair files are JSON arrays of 32 or 64 bytes") from exc
        if not isinstance(parsed, list) or len(parsed) not in (32, 64):
            raise KeyMaterialError("Solana keypair JSON must hold 32 or 64 byte values")
        raw = bytes(int(v) & 0xFF for v in parsed)
        encoding = "json-array"
    else:
        # A bare base58 secret (64-byte form, 87-88 chars) is the common wallet
        # export shape; accept it alongside the JSON array.
        if not 80 <= len(cleaned) <= 100 or not all(c in _B58_ALPHABET for c in cleaned):
            raise KeyMaterialError(
                "Solana key material must be a JSON byte array or a base58 secret string")
        try:
            keypair = Keypair.from_base58_string(cleaned)
        except Exception as exc:  # noqa: BLE001 - a bad import is a named failure
            raise KeyMaterialError(f"not a valid base58 secret key: {exc}") from exc
        return {"pubkey": str(keypair.pubkey()), "source": f"{source} (base58)",
                "algorithm": "ed25519", "keypair": keypair, "encoding": "base58"}
    keypair = Keypair.from_seed(raw) if len(raw) == 32 else Keypair.from_bytes(raw)
    return {"pubkey": str(keypair.pubkey()), "source": source,
            "algorithm": "ed25519", "keypair": keypair, "encoding": encoding}


def _evm_from_text(text: str, source: str) -> dict[str, Any]:
    try:
        from eth_keys import keys  # type: ignore
    except ImportError as exc:  # pragma: no cover - the image installs the pin
        raise KeyMaterialError(
            "python package 'eth-keys' (via eth-account) is required to read EVM keys") from exc
    cleaned = text.strip()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64:
        raise KeyMaterialError("EVM private keys are 32 bytes of hex (64 characters)")
    try:
        private_key = keys.PrivateKey(bytes.fromhex(cleaned))
    except (ValueError, TypeError) as exc:
        raise KeyMaterialError(f"not a valid secp256k1 private key: {exc}") from exc
    return {"address": checksum_address(private_key.public_key.to_address()),
            "source": source, "algorithm": "secp256k1", "private_key": private_key}


def load_solana(seed: str = "") -> dict[str, Any]:
    """Load the Solana keypair: env file, inline env JSON/base58, then derived seed."""
    configured = os.environ.get(SOLANA_KEYPAIR_ENV, "").strip()
    if configured:
        info = _secure_file(Path(configured))
        loaded = _solana_from_text(info.pop("text"), f"env:{SOLANA_KEYPAIR_ENV}")
        return {**loaded, "file": info}
    inline = os.environ.get(SOLANA_KEYPAIR_JSON_ENV, "").strip()
    if inline:
        toolchain.register_secret(inline)
        return _solana_from_text(inline, f"env:{SOLANA_KEYPAIR_JSON_ENV}")
    if not seed:
        raise KeyMaterialError(
            f"{SOLANA_KEYPAIR_ENV} is not set; pass seed='...' to derive a deterministic "
            "demo keypair instead")
    try:
        from solders.keypair import Keypair  # type: ignore
    except ImportError as exc:  # pragma: no cover
        raise KeyMaterialError("python package 'solders' is required for Solana keys") from exc
    keypair = Keypair.from_seed(_derived_seed("solana", seed))
    return {"pubkey": str(keypair.pubkey()), "source": f"derived:seed={seed}",
            "algorithm": "ed25519", "keypair": keypair, "file": None}


def load_evm(seed: str = "") -> dict[str, Any]:
    """Load the EVM key: env file, inline env hex, then derived seed."""
    configured = os.environ.get(EVM_PRIVATE_KEY_ENV, "").strip()
    if configured:
        info = _secure_file(Path(configured))
        loaded = _evm_from_text(info.pop("text"), f"env:{EVM_PRIVATE_KEY_ENV}")
        return {**loaded, "file": info}
    inline = os.environ.get(EVM_PRIVATE_KEY_JSON_ENV, "").strip()
    if inline:
        toolchain.register_secret(inline)
        return _evm_from_text(inline, f"env:{EVM_PRIVATE_KEY_JSON_ENV}")
    if not seed:
        raise KeyMaterialError(
            f"{EVM_PRIVATE_KEY_ENV} is not set; pass seed='...' to derive a demo key")
    try:
        from eth_keys import keys  # type: ignore
    except ImportError as exc:  # pragma: no cover
        raise KeyMaterialError("python package 'eth-keys' is required for EVM keys") from exc
    private_key = keys.PrivateKey(_derived_seed("evm", seed))
    return {"address": checksum_address(private_key.public_key.to_address()),
            "source": f"derived:seed={seed}", "algorithm": "secp256k1",
            "private_key": private_key, "file": None}


def _public_view(backend: str, row: dict[str, Any]) -> dict[str, Any]:
    file_info = row.get("file") or {}
    return {"backend": backend, "identifier": row.get("pubkey") or row.get("address", ""),
            "pubkey": row.get("pubkey", ""), "address": row.get("address", ""),
            "source": row.get("source", ""), "algorithm": row.get("algorithm", ""),
            "file": ({key: file_info.get(key) for key in
                      ("file", "mode", "mode_600", "repaired_mode", "bytes")}
                     if file_info else None)}


@ability("ability.keyring", "Execution keyring", 41, requires=(), writes=False)
def keyring_tool(backend: str = "auto", seed: str = "") -> dict[str, Any]:
    """Load or derive the execution keypair; return public identifiers only."""
    selected = (backend or "auto").lower()
    if selected not in {"auto", "solana", "evm"}:
        raise KeyMaterialError("backend must be auto, solana or evm")
    rows: dict[str, Any] = {}
    errors: list[str] = []
    for name, loader in (("solana", load_solana), ("evm", load_evm)):
        if selected not in {"auto", name}:
            continue
        try:
            rows[name] = loader(seed)
        except KeyMaterialError as exc:
            errors.append(f"{name}: {exc}")
    if not rows:
        raise KeyMaterialError("; ".join(errors) or "no backend selected")
    public = {name: _public_view(name, row) for name, row in rows.items()}
    files = [row["file"] for row in rows.values() if row.get("file")]
    rendered = json.dumps(public, default=str).lower()
    checks = {
        "public_identifiers_only": not any(
            token in rendered for token in ("private", "keypair", "secret")),
        "key_files_mode_600": all(info["mode_600"] for info in files) if files else True,
        "sources_named": all(view["source"] for view in public.values()),
    }
    return {"identifiers": public, "checks": checks, "errors": errors,
            "broadcast_allowed": SETTINGS.broadcast_allowed,
            "note": ("identifiers are public by construction; key bytes never leave the "
                     "process and are redacted from every captured stream"),
            "passed": all(checks.values())}


