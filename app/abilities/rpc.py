"""Minimal JSON-RPC client for the local fork endpoints.

Both chains speak JSON-RPC over HTTP, so one transport serves both. The client
never sends credentials: a fork endpoint is a loopback URL and the only headers
are content-type ones.
"""
from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

DEFAULT_SOLANA_PORT = 8899
DEFAULT_EVM_PORT = 8545


class RpcError(RuntimeError):
    """The endpoint answered, but with an error object."""


def normalize(endpoint: str) -> str:
    text = (endpoint or "").strip()
    if not text:
        raise ValueError("no endpoint supplied")
    if "://" not in text:
        text = "http://" + text
    parsed = urlparse(text)
    if not parsed.netloc:
        raise ValueError(f"cannot parse endpoint {endpoint!r}")
    return text.rstrip("/")


def is_loopback(endpoint: str) -> bool:
    host = urlparse(normalize(endpoint)).hostname or ""
    return host in {"127.0.0.1", "localhost", "::1", "0.0.0.0"}


def call(endpoint: str, method: str, params: list[Any] | dict[str, Any] | None = None,
         timeout: float = 20.0, ident: int = 1) -> Any:
    """POST one JSON-RPC request and return its ``result``."""
    url = normalize(endpoint)
    payload = {"jsonrpc": "2.0", "id": ident, "method": method, "params": params or []}
    try:
        import httpx  # type: ignore

        response = httpx.post(url, json=payload, timeout=timeout,
                              headers={"content-type": "application/json"})
        body = response.json()
    except ImportError:  # pragma: no cover - httpx is a pinned dependency
        from urllib.request import Request, urlopen

        request = Request(url, data=json.dumps(payload).encode("utf-8"),
                          headers={"content-type": "application/json"})
        with urlopen(request, timeout=timeout) as handle:  # noqa: S310 - loopback only
            body = json.loads(handle.read().decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - transport failures are reported, not raised
        raise RpcError(f"{method} to {url} failed: {type(exc).__name__}: {exc}"[:300]) from exc
    if isinstance(body, dict) and body.get("error"):
        raise RpcError(f"{method}: {json.dumps(body['error'])[:300]}")
    return body.get("result") if isinstance(body, dict) else None


def probe(endpoint: str, method: str, params: list[Any] | None = None,
          timeout: float = 3.0) -> dict[str, Any]:
    """One non-fatal call: ``{"ok": bool, "result": ..., "error": ...}``."""
    try:
        return {"ok": True, "result": call(endpoint, method, params, timeout=timeout),
                "error": ""}
    except (RpcError, ValueError) as exc:
        return {"ok": False, "result": None, "error": str(exc)[:300]}
