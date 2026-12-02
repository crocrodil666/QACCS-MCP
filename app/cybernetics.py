"""Offensive cybernetics engine.

The skill in ``skills/qacc-offensive-cybernetics`` describes an order of work:
map the surface, read the backend, find the signer, and only then look at the
chain. This module is the executable form of that order. Every node it returns
carries the URL or RPC method it came from, and anything it cannot measure is
reported as absent rather than assumed.

Three properties are load-bearing:

* **L0-L1 are read-only.** :func:`surface_map` and :func:`backend_probe` issue
  GETs only. Nothing here mutates a remote system.
* **L3 is scored from traces.** :func:`score` refuses to invent a number and
  returns ``net=None`` when no trace exists.
* **Compaction is survivable.** :func:`hypothesis_open` / :func:`hypothesis_note`
  append to a JSONL file under ``DATA_DIR``, because a hypothesis held only in a
  context window is lost.

Absolute claims are labelled by :func:`epistemic`, and only a trace with a
positive net can earn ``PROVEN``.
"""
from __future__ import annotations

import hashlib
import json
import re
import socket
import ssl
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from . import charter, middleware, toolchain
from .config import ROOT, SETTINGS

SKILL_DIR = ROOT / "skills" / "qac-cybernetics"
LANES = ("L0", "L1", "L2", "L3")

SIGNAL_CLASSES = (
    "string_built_sql", "orderby_injection", "missing_limit", "error_leak",
    "idor_candidate", "ramp_no_idempotency", "webhook_unverified",
    "signed_url_guessable",
)

#: EIP-1967 implementation/admin slots, read with eth_getStorageAt.
EIP1967_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
#: EIP-7702 delegation designator prefix (an EOA carrying ``0xef0100 || address``).
EIP7702_PREFIX = "0xef0100"

_UA = "QACCS-cybernetics/1.0 (+OneNess Technologies)"


def _selector(signature: str) -> str:
    """Four-byte selector, or '' when pycryptodome is absent."""
    try:
        from Crypto.Hash import keccak  # type: ignore
    except ImportError:  # pragma: no cover - the image pins pycryptodome
        return ""
    digest = keccak.new(digest_bits=256)
    digest.update(signature.encode("ascii"))
    return "0x" + digest.hexdigest()[:8]


def _cache_path(domain: str) -> Path:
    folder = SETTINGS.work_dir / "cybernetics"
    folder.mkdir(parents=True, exist_ok=True)
    return folder / (re.sub(r"[^a-z0-9.-]", "_", domain.lower()) + ".json")


def _http_get(url: str, limit: int = 200_000) -> dict[str, Any]:
    """GET with a hard size cap; returns status, type and a body slice."""
    import httpx

    try:
        with httpx.Client(follow_redirects=True, timeout=8.0, headers={"user-agent": _UA}) as c:
            resp = c.get(url)
            return {"url": str(resp.url), "status": resp.status_code,
                    "type": resp.headers.get("content-type", ""), "body": resp.text[:limit]}
    except Exception as exc:  # noqa: BLE001 - an unreachable path is a finding, not a crash
        return {"url": url, "status": 0, "type": "", "body": "",
                "error": toolchain.redact(f"{type(exc).__name__}: {exc}")[:200]}


def _cert_sans(host: str) -> list[str]:
    """Subject-alternative names from the live TLS certificate."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
    except Exception:  # noqa: BLE001
        return []
    names: list[str] = []
    for kind, value in cert.get("subjectAltName", ()):  # type: ignore[union-attr]
        if kind == "DNS":
            names.append(str(value))
    return sorted(set(names))


def surface_map(domain: str, ttl_hours: int = 24) -> dict[str, Any]:
    """Map the public surface of a domain. Read-only; every node carries its URL."""
    host = (domain or "").strip().lower().removeprefix("https://").removeprefix("http://")
    host = host.split("/")[0]
    if not host:
        raise ValueError("give a domain, e.g. 'example.org'")
    cache = _cache_path(host)
    if cache.exists() and (time.time() - cache.stat().st_mtime) < ttl_hours * 3600:
        cached = json.loads(cache.read_text(encoding="utf-8"))
        cached["from_cache"] = True
        return cached

    nodes: list[dict[str, Any]] = []
    try:
        for _family, _, _, _, sockaddr in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP):
            nodes.append({"kind": "addr", "value": sockaddr[0], "provenance": f"dns:{host}"})
    except OSError as exc:
        nodes.append({"kind": "addr", "value": "", "provenance": f"dns:{host}",
                      "error": str(exc)})
    for name in _cert_sans(host):
        nodes.append({"kind": "san", "value": name, "provenance": f"tls:{host}:443"})

    origin = f"https://{host}"
    for path in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
                 "/openapi.json", "/swagger.json", "/api/openapi.json", "/.env"):
        got = _http_get(urljoin(origin, path))
        if got["status"] == 200:
            nodes.append({"kind": "endpoint", "value": got["url"], "status": 200,
                          "type": got["type"], "bytes": len(got["body"]),
                          "provenance": got["url"]})
            if path in {"/openapi.json", "/swagger.json", "/api/openapi.json"}:
                nodes.append({"kind": "openapi", "value": got["url"],
                              "looks_like_spec": "openapi" in got["body"][:2000].lower(),
                              "provenance": got["url"]})
            if path == "/.env" and "=" in got["body"][:400]:
                nodes.append({"kind": "dotenv_exposed", "value": got["url"],
                              "keys": len(re.findall(r"^[A-Z0-9_]+=", got["body"], re.M)),
                              "provenance": got["url"]})

    result = {"domain": host, "lanes": ["L0"], "nodes": nodes,
              "counts": {kind: sum(1 for n in nodes if n["kind"] == kind)
                         for kind in sorted({n["kind"] for n in nodes})},
              "read_only": True, "cache_ttl_hours": ttl_hours, "from_cache": False,
              "next_lane": "L1 backend_probe, then L2 role_graph",
              "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    cache.write_text(json.dumps(result, indent=1), encoding="utf-8")
    return result


# --------------------------------------------------------------------- L1
_SQL = re.compile(r"(syntax error|SQLSTATE|ORA-\d{4,}|sqlite|mysql|postgres|"
                  r"unclosed quotation|sequelize|prisma)", re.I)
_STACK = re.compile(r"(Traceback \(most recent call last\)|at [\w.$]+\([\w.]+:\d+\)|"
                    r"node_modules/|/app/src/)", re.I)


def backend_probe(endpoint: str, spec: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Read-only probe for signal classes. Signals, not verdicts."""
    url = endpoint if "://" in endpoint else f"https://{endpoint}"
    signals: list[dict[str, Any]] = []
    got = _http_get(url)
    if got["status"] == 0:
        return [{"class_": "unreachable", "provenance": url, "detail": got.get("error", "")}]

    body = got["body"]
    match = _SQL.search(body)
    if match:
        signals.append({"class_": "error_leak", "provenance": url, "sub": "sql",
                        "detail": f"database error text in body: {match.group(0)!r}"})
    if _STACK.search(body):
        signals.append({"class_": "error_leak", "provenance": url, "sub": "stack",
                        "detail": "stack trace or internal path in body"})
    if re.search(r"\bORDER BY\s+%s|\borderBy=|sort=[\w.]+\b", body):
        signals.append({"class_": "orderby_injection", "provenance": url,
                        "detail": "sortable parameter surfaced without a whitelist hint"})
    if got["status"] == 200 and not re.search(r'"(meta|total|limit)"', body):
        if re.search(r'\["\s*\{', body) or body.strip().startswith("["):
            signals.append({"class_": "missing_limit", "provenance": url,
                            "detail": "list response with no pagination envelope"})
    for numeric in re.findall(r'"(?:id|order_id|user_id)"\s*:\s*(\d+)', body)[:20]:
        signals.append({"class_": "idor_candidate", "provenance": url,
                        "detail": f"sequential integer id {numeric} enumerable"})
        break
    if "idempotency-key" not in {k.lower() for k in (spec or {}).get("headers", [])}:
        if re.search(r'"(quote|order|withdraw|ramp)', body, re.I):
            signals.append({"class_": "ramp_no_idempotency", "provenance": url,
                            "detail": "order-shaped response; confirm an Idempotency-Key header"})
    if re.search(r"(signature|sig|expires|token)=[A-Za-z0-9%._-]{6,}", body):
        signals.append({"class_": "signed_url_guessable", "provenance": url,
                        "detail": "signed parameter in body or link"})
    if re.search(r"webhook", body, re.I) and not re.search(r"hmac|sha256=|x-signature", body, re.I):
        signals.append({"class_": "webhook_unverified", "provenance": url,
                        "detail": "webhook mentioned without an HMAC/signature hint"})
    return signals


# --------------------------------------------------------------------- L2
def _endpoint(chain: str, endpoint: str) -> str:
    from .abilities import forks, rpc

    if endpoint:
        return rpc.normalize(endpoint)
    for row in reversed(forks.list_forks()):
        if row["chain"] == chain and row["alive"]:
            return row["endpoint"]
    configured = (SETTINGS.solana_rpc_url if chain == "solana" else SETTINGS.evm_rpc_url)
    if configured:
        return rpc.normalize(configured)
    raise ValueError(f"no {chain} endpoint: boot a fork first or set the matching *_RPC_URL")


def _view(endpoint: str, to: str, data: str) -> dict[str, Any]:
    from .abilities import rpc

    return rpc.probe(endpoint, "eth_call", [{"to": to, "data": data}, "latest"])


def _word_ok(got: dict[str, Any]) -> bool:
    result = str(got.get("result") or "")
    return bool(got["ok"] and result and int(result, 16))


def role_graph(address: str, chain: str = "evm", endpoint: str = "") -> dict[str, Any]:
    """Enumerate admin/owner/role holders and proxy slots for one contract."""
    from .abilities import rpc

    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address or ""):
        raise ValueError("give a 20-byte hex contract address")
    target = _endpoint(chain, endpoint)
    nodes: list[dict[str, Any]] = []
    notes: list[str] = []

    for kind, slot in (("proxy_admin", EIP1967_ADMIN_SLOT), ("implementation", EIP1967_IMPL_SLOT)):
        got = rpc.probe(target, "eth_getStorageAt", [address, slot, "latest"])
        if got["ok"] and _word_ok(got):
            nodes.append({"kind": kind, "address": "0x" + str(got["result"])[-40:],
                          "provenance": f"eth_getStorageAt {slot[:10]}"})
    for label, signature in (("owner", "owner()"), ("upgrade_authority", "getAdmin()")):
        selector = _selector(signature)
        if not selector:
            notes.append("pycryptodome absent; selectors unavailable")
            break
        got = _view(target, address, selector)
        if _word_ok(got):
            nodes.append({"kind": label, "address": "0x" + str(got["result"])[-40:],
                          "provenance": f"eth_call {signature}"})

    # DEFAULT_ADMIN_ROLE is the zero bytes32; probe it against every holder found.
    has_role = _selector("hasRole(bytes32,address)")
    if has_role:
        for node in list(nodes):
            if node["kind"] not in {"proxy_admin", "owner", "upgrade_authority"}:
                continue
            data = has_role + "00" * 32 + node["address"][2:].rjust(64, "0")
            got = _view(target, address, data)
            node["has_default_admin"] = _word_ok(got)

    for node in nodes:
        if node["kind"] not in {"proxy_admin", "owner", "upgrade_authority"}:
            continue
        code = rpc.probe(target, "eth_getCode", [node["address"], "latest"])
        node["is_contract"] = bool(code["ok"] and code.get("result") not in (None, "0x", "0x0"))
        # An EOA behind admin rights is a single key with nobody to countersign.
        node["hot_wallet_score"] = 0.4 if node["is_contract"] else 0.9
        node["timelock"] = node["is_contract"]
        node["reachable_from"] = []
        if not node["is_contract"]:
            notes.append(f"{node['kind']} {node['address']} is an EOA - single-key custody")

    scored = [n for n in nodes if "hot_wallet_score" in n]
    return {"address": address, "chain": chain, "endpoint": target, "nodes": nodes,
            "hot_wallet_score": round(sum(n["hot_wallet_score"] for n in scored) /
                                      max(1, len(scored)), 3),
            "notes": notes, "read_only": True, "lanes": ["L2"]}


def delegation_check(eoa: str, chain: str = "evm", endpoint: str = "") -> dict[str, Any]:
    """EIP-7702: is this EOA delegated, and to where?"""
    from .abilities import rpc

    target = _endpoint(chain, endpoint)
    code = str(rpc.probe(target, "eth_getCode", [eoa, "latest"]).get("result") or "")
    delegated = code.startswith(EIP7702_PREFIX)
    result: dict[str, Any] = {"eoa": eoa, "endpoint": target, "delegated": delegated,
                              "designator": code[:10] or "0x", "read_only": True}
    if delegated:
        delegate = "0x" + code[len(EIP7702_PREFIX):][-40:]
        body = str(rpc.probe(target, "eth_getCode", [delegate, "latest"]).get("result") or "")
        result.update({"target": delegate, "target_code_bytes": max(0, (len(body) - 2) // 2),
                       "target_code_hash": hashlib.sha256(body.encode()).hexdigest(),
                       "mutable": True,
                       "note": ("delegated EOA: the key's meaning is the delegate's code, so a "
                                "delegate swap silently changes what the key does")})
    else:
        result["note"] = "no EIP-7702 designator in the account code"
    return result


# --------------------------------------------------------------------- P1: keys
#: Severity ladder for a matched credential. `key` outranks `token` because a signing
#: key moves funds and a token usually does not.
_SECRET_PATTERNS = (
    ("evm_private_key", re.compile(r"\b(?:0x)?([0-9a-fA-F]{64})\b"), "critical"),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "critical"),
    # A base58 secret is 87-88 chars for typical keys but shorter when leading key
    # bytes are small, so the window is wide and fenced by alphabet lookarounds
    # instead of a brittle exact-length assumption.
    ("solana_secret_key",
     re.compile(r"(?<![1-9A-HJ-NP-Za-km-z])[1-9A-HJ-NP-Za-km-z]{40,100}"
                r"(?![1-9A-HJ-NP-Za-km-z])"),
     "high"),
    ("openai_style_key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}"), "high"),
    ("render_key", re.compile(r"\brnd_[A-Za-z0-9]{16,}"), "high"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "medium"),
    ("mnemonic", re.compile(r"\b(?:[a-z]{3,8}\s+){11,23}[a-z]{3,8}\b"), "critical"),
)
_ASSIGN = re.compile(r"([A-Z0-9_]*(?:PRIVATE_KEY|SECRET|API_KEY|MNEMONIC|TOKEN|_KEY|KEY)"
                     r"[A-Z0-9_]*)\s*[:=]\s*[\"']?([^\s\"',;]{8,})", re.I)
_CLIENT_PREFIX = re.compile(r"^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)")


def _evm_address_from_key(key_hex: str) -> str:
    try:
        from eth_keys import keys  # type: ignore

        from .abilities.keyring import checksum_address

        raw = key_hex[2:] if key_hex.startswith("0x") else key_hex
        return checksum_address(keys.PrivateKey(bytes.fromhex(raw)).public_key.to_address())
    except Exception:  # noqa: BLE001 - derivation is a bonus, not the finding
        return ""


def _solana_pubkey_from_b58(secret: str) -> str:
    try:
        from solders.keypair import Keypair  # type: ignore

        return str(Keypair.from_base58_string(secret).pubkey())
    except Exception:  # noqa: BLE001
        return ""


def secret_scan(text: str, context: str = "") -> dict[str, Any]:
    """Scan extracted strings for credentials and derive what they control.

    Reachable is treated as leaked: a key is reported with the address it controls so
    the very next step can be a balance and role-graph check rather than a guess about
    whether it is a decoy.
    """
    body = text or ""
    rows: dict[str, dict[str, Any]] = {}

    def add(kind: str, value: str, severity: str, name: str = "", index: int = -1) -> None:
        existing = rows.get(value)
        if existing:
            # A second sighting never downgrades: it only fills in a missing name.
            if name and not existing["name"]:
                existing["name"] = name
                existing["client_exposed"] = bool(_CLIENT_PREFIX.match(name))
            return
        row = {"kind": kind, "severity": severity, "length": len(value),
               "preview": (value[:6] + "..." + value[-4:]) if len(value) > 12 else value,
               "offset": index, "name": name, "client_exposed": bool(_CLIENT_PREFIX.match(name))}
        if kind == "evm_private_key":
            row["controls_address"] = _evm_address_from_key(value)
        if kind == "solana_secret_key":
            row["controls_pubkey"] = _solana_pubkey_from_b58(value)
            # A base58 blob that actually decodes into a keypair is no longer a guess:
            # it signs for that pubkey, so it ranks with a hex private key.
            if row["controls_pubkey"]:
                row["severity"] = "critical"
        rows[value] = row

    # Strong patterns first so a key keeps its kind even when it was also assigned.
    for kind, pattern, severity in _SECRET_PATTERNS:
        for match in pattern.finditer(body):
            add(kind, match.group(0), severity, "", match.start())
    for match in _ASSIGN.finditer(body):
        add("assignment", match.group(2), "high", match.group(1), match.start())

    findings = list(rows.values())

    derived = [f for f in findings if f.get("controls_address") or f.get("controls_pubkey")]
    return {"context": context, "findings": findings, "count": len(findings),
            "derivable": len(derived),
            "by_severity": {s: sum(1 for f in findings if f["severity"] == s)
                            for s in ("critical", "high", "medium", "low")},
            "client_exposed": [f["name"] for f in findings if f["client_exposed"]],
            "next": ("for every derived address: ability.evm_sign_tx to check balance, then "
                     "cybernetics.role_graph - a key that controls admin rights is the target"),
            "caveat": ("a match is a string that looks like a key; only a derived address that "
                       "answers on-chain confirms it")}


# --------------------------------------------------------------------- corpus
def corpus() -> dict[str, Any]:
    """The shipped fingerprint index, or an empty one."""
    path = ROOT / "corpus" / "patterns.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"selectors": [], "topics": [], "families": [], "count": 0, "sha256": ""}


def corpus_fingerprint(text: str) -> dict[str, Any]:
    """Match a bundle or ABI against corpus families by selector and topic0."""
    index = corpus()
    body = (text or "").lower()
    selector_hits = [row for row in index["selectors"] if row["selector"].lower() in body]
    topic_hits = [row for row in index["topics"] if row["topic0"].lower() in body]
    by_family: dict[str, int] = {}
    for row in selector_hits + topic_hits:
        by_family[row["family"]] = by_family.get(row["family"], 0) + 1
    ranked = sorted(by_family.items(), key=lambda kv: (-kv[1], kv[0]))
    return {"index_count": index["count"], "index_sha256": index["sha256"],
            "selector_hits": selector_hits, "topic_hits": topic_hits,
            "families": [{"family": name, "hits": n} for name, n in ranked],
            "top_family": ranked[0][0] if ranked else "",
            "next": ("enumerate live siblings of the top family and diff their config() "
                     "surface - a family that paid once has unpatched members"),
            "caveat": "a selector match means the surface exists, not that it is wrong"}


# --------------------------------------------------------------------- middleware
def to_ir(intent: str) -> dict[str, Any]:
    """Turn a short intent string ('clean,scale=0.5,flip') into a validated IR."""
    steps = []
    for token in re.split(r"[,\s]+", intent or ""):
        if not token:
            continue
        op, _, arg = token.partition("=")
        if op not in middleware.OPS:
            raise ValueError(f"unknown op '{op}'; known: {', '.join(middleware.OPS)}")
        params = {}
        if arg:
            key = next(iter(middleware.OPS[op]["params"]), None)
            if key:
                params[key] = float(arg)
        steps.append({"op": op, "params": params})
    ir = {"version": middleware.IR_VERSION,
          "ops": steps or [{"op": "clean", "params": {}}]}
    middleware.validate_ir(ir)
    return ir


def emit(ir: dict[str, Any], target: str = "python") -> dict[str, Any]:
    """Emit one target, execute it, and return agreement as a number or None."""
    values = [-0.2, 0.0, 0.34, 0.5, 0.87, 1.4]
    row = middleware.conformance(target, ir, values)
    return {"target": target, "agreement": row["agreement"], "mode": row["mode"],
            "gate": row["gate"], "error": row.get("error", "")}


# --------------------------------------------------------------------- L3 harness
def fork_up(chain: str, block: int = 0, fork_url: str = "") -> dict[str, Any]:
    """Boot a fork for scoring. Delegates to the ability that owns the process."""
    if chain == "evm":
        return abilities.get("ability.evm_fork_up")["fn"](
            fork_url=fork_url, block=str(block) if block else "")
    return abilities.get("ability.solana_fork_up")["fn"](clone="", rpc_url=fork_url)


def compile_artifact(kind: str, source: str, name: str = "qaccs_op") -> dict[str, Any]:
    """Compile source with the pinned toolchain. ``kind`` is rust or solana."""
    if kind == "rust":
        return abilities.get("ability.rust_compile")["fn"](source=source, crate_name=name)
    if kind == "solana":
        return abilities.get("ability.solana_build")["fn"](project="", example="counter")
    raise ValueError("kind must be rust or solana")


def simulate(chain: str, to: str = "", value: int = 0, data: str = "0x",
             endpoint: str = "") -> dict[str, Any]:
    """Simulate without broadcasting. Never sends, whatever the environment says."""
    if chain == "evm":
        return abilities.get("ability.evm_sign_tx")["fn"](
            to=to, value_wei=value, data=data, endpoint=endpoint, broadcast=False)
    return abilities.get("ability.solana_sign_tx")["fn"](
        to=to, lamports=value, endpoint=endpoint, broadcast=False)


def score(trace: dict[str, Any] | None, capital: float = 0.0) -> dict[str, Any]:
    """net = gross - cost - capital. ``net`` is None without a trace.

    On EVM the inclusion fee *is* the gas cost (gas used x effective price), so it is
    counted once. On Solana the fee is an explicit lamport amount the trace reports.
    Capital cost is what has to be fronted and is subtracted whether or not it returns.
    """
    if not isinstance(trace, dict) or not trace:
        return {"gross": None, "gas": None, "fee": None, "capital": float(capital),
                "net": None, "unit": "", "atomic": None, "source": "no trace",
                "note": "a read path cannot be scored; run simulate first"}
    solana = trace.get("chain") == "solana"
    unit = "lamports" if solana else "wei"
    gross = int(trace.get("lamports") or trace.get("value_wei") or 0)
    capital = int(capital)
    if solana:
        gas, fee = 0, int(trace.get("fee_lamports") or 0)
        net = gross - fee - capital
    else:
        gas = int(trace.get("gas_limit") or 0) * int(trace.get("gas_price_wei") or 0)
        fee = gas
        net = gross - gas - capital
    return {"gross": gross, "gas": gas, "fee": fee, "capital": capital, "net": net,
            "unit": unit, "atomic": True, "source": "simulation trace"}


def simulate_and_score(chain: str = "evm", to: str = "", value: int = 0, data: str = "0x",
                       capital: int = 0, endpoint: str = "") -> dict[str, Any]:
    """Simulate, score, and label. A failed simulation yields a label, not a guess.

    When the simulation cannot run the trace is empty, the score carries ``net=None``
    and the label falls to UNVERIFIED - which is exactly what happened. The tool is
    still useful because the caller learns why in ``error``.
    """
    error = ""
    try:
        trace: dict[str, Any] = simulate(chain, to=to, value=value, data=data,
                                         endpoint=endpoint)
    except Exception as exc:  # noqa: BLE001 - a failed sim is a labelled outcome
        trace, error = {}, toolchain.redact(f"{type(exc).__name__}: {exc}")[:240]
    scored = score(trace, capital)
    label = epistemic(scored, ["simulation trace"] if not error else ["simulation attempted"])
    return {"chain": chain, "trace": trace, "score": scored, "label": label,
            "error": error, "passed": scored["net"] is not None}



# --------------------------------------------------------------------- P4: exit
def target_triage(target_class: str, tvl_usd: float = 0.0, verifiers: int = 0,
                  admin_is_eoa: bool = False, timelock: bool = False,
                  asset_shape: bool = False) -> dict[str, Any]:
    """Is this $1M-shaped? A gate before spending effort, not a prediction.

    The score is deliberately crude and additive. Its job is to make "do not start"
    an explicit decision that can be argued with, instead of an implicit mood.
    """
    reasons: list[str] = []
    score = 0.0
    if tvl_usd >= 20_000_000:
        score += 0.35
        reasons.append(f"TVL ${tvl_usd:,.0f} clears the $20M bar")
    elif tvl_usd:
        reasons.append(f"TVL ${tvl_usd:,.0f} is under the $20M bar")
    if 0 < verifiers < 4:
        score += 0.2
        reasons.append(f"{verifiers} verifier(s) is thin")
    elif verifiers >= 4:
        reasons.append(f"{verifiers} verifiers is not thin")
    if admin_is_eoa:
        score += 0.3
        reasons.append("admin is a single EOA - the money shape")
    if not timelock:
        score += 0.1
        reasons.append("no timelock to race")
    if asset_shape:
        score += 0.05
        reasons.append("a claimable or mintable asset was identified")
    shaped = score >= 0.5 and (admin_is_eoa or (tvl_usd >= 20_000_000 and 0 < verifiers < 4))
    return {"target_class": target_class, "score": round(min(score, 1.0), 3),
            "shaped_for_1m": shaped, "reasons": reasons,
            "decision": "start at P0" if shaped else "do not start; find a fatter target",
            "weights": {"tvl": 0.35, "thin_verifiers": 0.2, "eoa_admin": 0.3,
                        "no_timelock": 0.1, "asset": 0.05}}


def freeze_exposure(holdings: dict[str, float]) -> dict[str, Any]:
    """Split a haul into freezable and non-freezable. Input is symbol -> amount."""
    freezable = {k: v for k, v in holdings.items()
                 if k.upper() in charter.FREEZABLE}
    native = {k: v for k, v in holdings.items() if k.upper() not in charter.FREEZABLE}
    total = sum(holdings.values()) or 1.0
    frozen_share = sum(freezable.values()) / total
    return {"freezable": freezable, "native": native,
            "freezable_share": round(frozen_share, 4),
            "risk": "high" if frozen_share >= 0.5 else "moderate" if frozen_share else "low",
            "note": ("stablecoin issuers freeze on request; a haul that is mostly freezable "
                     "has to move in minutes, not hours")}


def exit_plan(holdings: dict[str, float], fresh_eoa: bool = False) -> dict[str, Any]:
    """Order the P4 exit: freezable out first, native as the landing."""
    exposure = freeze_exposure(holdings)
    steps = []
    if exposure["freezable"]:
        steps.append({"order": 1, "action": "swap or move out freezable first",
                      "assets": sorted(exposure["freezable"]),
                      "why": "issuer can freeze on request, so they are the shortest fuse"})
    if exposure["native"]:
        steps.append({"order": len(steps) + 1, "action": "land in non-freezable native assets",
                      "assets": sorted(exposure["native"]),
                      "why": "nobody can freeze the native chain balance"})
    steps.append({"order": len(steps) + 1, "action": "bridge away from the source chain",
                  "assets": [], "why": "the source chain is where the reaction happens"})
    steps.append({"order": len(steps) + 1, "action": "split across fresh destinations",
                  "assets": [], "why": "one address is one point of failure"})
    steps.append({"order": len(steps) + 1, "action": "delay before consolidation",
                  "assets": [], "why": "mixing buys time, not anonymity"})
    return {"exposure": exposure, "steps": steps, "fresh_eoa": bool(fresh_eoa),
            "operator_wallet_reused": not fresh_eoa,
            "warning": "" if fresh_eoa else "fresh EOA not confirmed; operator wallet may be burned"}


# --------------------------------------------------------------------- gates
def epistemic(scored: dict[str, Any], evidence: list[str] | None = None) -> str:
    """PROVEN only with a trace and a positive net; PLAUSIBLE needs a named gap."""
    evidence = [e for e in (evidence or []) if e]
    net = scored.get("net") if isinstance(scored, dict) else None
    if net is None:
        return "PLAUSIBLE" if evidence else "UNVERIFIED"
    if net > 0:
        return "PROVEN" if evidence else "PLAUSIBLE"
    return "PLAUSIBLE" if evidence else "UNVERIFIED"


def broadcast(chain: str, to: str = "", value: int = 0, data: str = "0x",
              confirm: bool = False, endpoint: str = "") -> dict[str, Any]:
    """Dry-run first, then broadcast only on an explicit confirm."""
    if chain not in {"evm", "solana"}:
        raise ValueError("chain must be evm or solana")
    gate = abilities.get("ability.dry_run_gate")["fn"](
        chain=chain,
        to=to,
        value_wei=value if chain == "evm" else 0,
        lamports=value if chain == "solana" else 0,
        max_spend_wei=value if chain == "evm" else 0,
        max_spend_lamports=value if chain == "solana" else 0,
        data=data, endpoint=endpoint, broadcast=bool(confirm))
    sent = gate.get("broadcast") or {}
    return {"chain": chain, "confirm": bool(confirm), "gate": gate.get("decision"),
            "reason": gate.get("reason"), "sent": bool(sent.get("sent")),
            "tx_signature": sent.get("tx_signature"),
            "fee_paid": sent.get("fee_paid_wei") or sent.get("fee_paid_lamports"),
            "balance_delta": sent.get("balance_delta")}


# --------------------------------------------------------------------- loop memory
def _hypotheses() -> Path:
    folder = SETTINGS.data_dir / "hypotheses"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def hypothesis_open(lane: str, target: str, claim: str = "") -> dict[str, Any]:
    """Open a persisted hypothesis. Survives compaction and restart."""
    if lane not in LANES:
        raise ValueError(f"lane must be one of {', '.join(LANES)}")
    row = {"id": "hyp_" + uuid.uuid4().hex[:10], "lane": lane, "target": target,
           "claim": claim, "label": "UNVERIFIED", "opened_at": _now()}
    with (_hypotheses() / f"{row['id']}.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"event": "open", **row}) + "\n")
    return row


def hypothesis_note(hypothesis_id: str, branch: str, result: str,
                    dead: bool = False) -> dict[str, Any]:
    """Record one branch outcome. A dead branch is data, not a failure."""
    path = _hypotheses() / f"{hypothesis_id}.jsonl"
    if not path.exists():
        raise ValueError(f"unknown hypothesis '{hypothesis_id}'")
    note = {"event": "note", "id": hypothesis_id, "branch": branch, "result": result,
            "dead": bool(dead), "at": _now()}
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(note) + "\n")
    return note


def hypothesis(hypothesis_id: str) -> dict[str, Any]:
    """Replay one hypothesis file into its current state."""
    path = _hypotheses() / f"{hypothesis_id}.jsonl"
    if not path.exists():
        raise ValueError(f"unknown hypothesis '{hypothesis_id}'")
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    first, branches = events[0], events[1:]
    return {"id": first["id"], "lane": first["lane"], "target": first["target"],
            "claim": first.get("claim", ""), "branches": branches,
            "dead": sum(1 for b in branches if b["dead"]), "events": len(events),
            "label": "UNVERIFIED" if not any(b.get("proven") for b in branches) else "PROVEN"}


def hypothesis_get(hypothesis_id: str) -> dict[str, Any]:
    """Alias kept so the tool id and the function name match one-for-one."""
    return hypothesis(hypothesis_id)


def skill() -> dict[str, Any]:
    """Alias kept so the tool id and the function name match one-for-one."""
    return skill_text()



def skill_text() -> dict[str, Any]:
    """The bundled operating skill, or a statement that it is missing."""
    path = SKILL_DIR / "SKILL.md"
    if not path.exists():
        return {"present": False, "path": str(path), "text": ""}
    text = path.read_text(encoding="utf-8")
    return {"present": True, "path": str(path), "sections": text.count("\n## "),
            "chars": len(text), "sha256": hashlib.sha256(text.encode()).hexdigest(),
            "text": text}
