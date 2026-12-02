"""Build the PoC-fingerprint corpus index.

The corpus does not store exploit source. It stores what a fingerprint needs: the
four-byte selector of a config/admin getter and the topic0 of an admin event, so a
live contract can be matched against a family without reading it.

Every selector is *computed* here with keccak-256 rather than copied from a table,
and ``tests/test_corpus.py`` recomputes the whole file on every run. A hand-typed
selector that went wrong would therefore fail the suite instead of silently
matching nothing.

Usage: python scripts/build_corpus.py
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from Crypto.Hash import keccak  # type: ignore

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "corpus" / "patterns.json"

#: family -> (kind, signature). Families group by admin surface, which is the thing
#: worth enumerating siblings of.
SIGNATURES: dict[str, tuple[str, ...]] = {
    "config_getter": ("config()", "getAllConfig()", "getConfig()", "params()",
                      "settings()", "getParameters()", "feeConfig()", "limits()"),
    "ownership": ("owner()", "getOwner()", "pendingOwner()", "transferOwnership(address)",
                  "renounceOwnership()", "nominateNewOwner(address)",
                  "acceptOwnership()", "admin()", "getAdmin()"),
    "upgrade": ("implementation()", "upgradeTo(address)", "upgradeToAndCall(address,bytes)",
                "changeAdmin(address)", "proxyAdmin()", "setImplementation(address)"),
    "role_control": ("grantRole(bytes32,address)", "revokeRole(bytes32,address)",
                     "hasRole(bytes32,address)", "getRoleMember(bytes32,uint256)",
                     "getRoleMemberCount(bytes32)", "setRoleAdmin(bytes32,bytes32)",
                     "DEFAULT_ADMIN_ROLE()"),
    "mint_burn": ("mint(address,uint256)", "mint(uint256)", "burn(uint256)",
                  "burnFrom(address,uint256)", "setMinter(address)", "minter()"),
    "pausable": ("pause()", "unpause()", "paused()", "setPaused(bool)"),
    "oracle_keeper": ("latestAnswer()", "latestRoundData()", "getPrice()", "setPrice(uint256)",
                      "keeper()", "setKeeper(address)", "relayer()", "setRelayer(address)",
                      "oracle()", "setOracle(address)"),
    "withdraw": ("withdraw(uint256)", "withdraw()", "withdrawAll()", "sweep(address)",
                 "rescueTokens(address,uint256)", "emergencyWithdraw()"),
}

EVENTS: dict[str, str] = {
    "upgraded": "Upgraded(address)",
    "admin_changed": "AdminChanged(address,address)",
    "ownership_transferred": "OwnershipTransferred(address,address)",
    "role_granted": "RoleGranted(bytes32,address,address)",
    "role_revoked": "RoleRevoked(bytes32,address,address)",
    "paused": "Paused(address)",
    "unpaused": "Unpaused(address)",
    "minter_changed": "MinterChanged(address,address)",
    "keeper_changed": "KeeperChanged(address,address)",
}


def _keccak(signature: str) -> str:
    digest = keccak.new(digest_bits=256)
    digest.update(signature.encode("ascii"))
    return digest.hexdigest()


def build() -> dict:
    selectors = []
    for family, names in sorted(SIGNATURES.items()):
        for signature in names:
            selectors.append({"family": family, "signature": signature,
                              "selector": "0x" + _keccak(signature)[:8]})
    topics = [{"family": family, "signature": signature, "topic0": "0x" + _keccak(signature)}
              for family, signature in sorted(EVENTS.items())]
    body = {"schema": "qaccs-corpus/1.0",
            "note": ("Fingerprint index over admin/config/upgrade surfaces. Selectors and "
                     "topics are keccak-256 of the signature; nothing is hand-typed. This is "
                     "an index, not the historical PoC corpus itself - the count here is what "
                     "the build actually carries."),
            "selectors": selectors, "topics": topics,
            "families": sorted(SIGNATURES)}
    body["count"] = len(selectors) + len(topics)
    body["sha256"] = hashlib.sha256(
        json.dumps({"selectors": selectors, "topics": topics}, sort_keys=True).encode()
    ).hexdigest()
    return body


if __name__ == "__main__":
    payload = build()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}: {payload['count']} entries "
          f"across {len(payload['families'])} families, sha256={payload['sha256'][:16]}")
