"""New-gen tool surface: byte-level key detection, front-end harvest, endpoint forge."""
from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from typing import Any

from .. import ngen
from ..registry import tool
from . import env

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
TOKENS = {"kamino", "keys", "wallet", "provider", "secret", "privkey", "private"}


def _fetch(url: str, timeout: int = 12) -> tuple[int, bytes, dict]:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(400000), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, b"", dict(e.headers or {})
    except Exception:
        return 0, b"", {}


@tool("ngen.keyscan", "Scan any blob for private-key bytes. Derives the address to prove the hit.",
      tags=("ngen", "keys", "forensics"))
def ngen_keyscan(source: str = "", b64: str = "", derive: bool = True) -> dict[str, Any]:
    if b64:
        blob = base64.b64decode(b64)
    elif source:
        blob = source.encode()
    else:
        return env("keyscan needs source= or b64=", {"ability": "ngen.keyscan"}, ok=False)
    r = ngen.scan(blob, derive=derive)
    return env(f"keyscan: {r['count']} candidates, {r['proved']} proved by derivation",
               {"ability": "ngen.keyscan", **r}, ok=r["count"] > 0)


@tool("ngen.frontscan", "Fetch a page and harvest its real assets: scripts, sourcemaps, api paths. "
      "Content-sniffs so SPA catch-alls cannot lie.", tags=("ngen", "web", "recon"))
def ngen_frontscan(url: str = "") -> dict[str, Any]:
    import re
    if not url:
        return env("frontscan needs url=", {"ability": "ngen.frontscan"}, ok=False)
    code, body, hdrs = _fetch(url)
    txt = body.decode("utf-8", "replace")
    shell = body[:400].lstrip().startswith(b"<") and len(body) > 5000
    scripts = re.findall(r'<script[^>]+src="([^"]+)"', txt)[:20]
    maps = re.findall(r"sourceMappingURL=([^\s*]+)", txt)[:10]
    apis = sorted(set(re.findall(r'["\'](/(?:api|v\d|graphql|rpc)[^"\']{0,60})["\']', txt)))[:20]
    sw = re.findall(r"serviceWorker\.register\(['\"]([^'\"]+)", txt)[:3]
    return env(f"frontscan {code}: {len(scripts)} scripts, {len(apis)} api paths, sw={len(sw)}",
               {"ability": "ngen.frontscan", "http": code, "html_shell": shell, "scripts": scripts,
                "sourcemaps": maps, "api_paths": apis, "service_worker": sw,
                "csp": hdrs.get("content-security-policy", "")[:120]},
               ok=code == 200)


@tool("ngen.endpointforge", "Probe unlinked endpoint paths and classify by content, not status. "
      "Beats the 200-everything catch-all trap.", tags=("ngen", "web", "enum"))
def ngen_endpointforge(host: str = "", paths: str = "") -> dict[str, Any]:
    if not host:
        return env("endpointforge needs host=", {"ability": "ngen.endpointforge"}, ok=False)
    cand = [p.strip() for p in (paths or "/api /api/v1 /graphql /rpc /swagger-ui.html /openapi.json").split() if p.strip()]
    # baseline: catch-all size fingerprint
    bc, bb, _ = _fetch(f"https://{host}/__nope_{0xdead:x}")
    base_len = len(bb)
    real = []
    for p in cand[:20]:
        c, b, _ = _fetch(f"https://{host}{p}")
        head = b.lstrip()[:1]
        kind = "json" if head in (b"{", b"[") else ("html" if head == b"<" else "text")
        catchall = abs(len(b) - base_len) < 64
        if c == 200 and not (catchall and kind == "html"):
            real.append({"path": p, "http": c, "bytes": len(b), "kind": kind})
    return env(f"endpointforge {host}: {len(real)}/{len(cand)} real beyond the catch-all",
               {"ability": "ngen.endpointforge", "baseline_len": base_len, "real": real},
               ok=bool(real))


@tool("ngen.magnet", "Pull keys out of a URL or blob and return only proved material, typed for import.",
      tags=("ngen", "keys", "extract"))
def ngen_magnet(url: str = "", source: str = "") -> dict[str, Any]:
    if url:
        code, body, _ = _fetch(url)
        if code != 200:
            return env(f"magnet: fetch {code}", {"ability": "ngen.magnet", "url": url}, ok=False)
        blob = body
    elif source:
        blob = source.encode()
    else:
        return env("magnet needs url= or source=", {"ability": "ngen.magnet"}, ok=False)
    r = ngen.scan(blob, derive=True)
    proved = [h for h in r["hits"] if h.get("address")]
    return env(f"magnet: {len(proved)} proved keys in {len(blob)} bytes",
               {"ability": "ngen.magnet", "proved": proved, "all": r["hits"][:20]},
               ok=bool(proved))
