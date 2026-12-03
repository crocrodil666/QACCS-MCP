"""MCP surface for artifact drops (www.qaclab.fun/files convention)."""
from __future__ import annotations

from typing import Any

from .. import drops
from ..registry import tool
from . import env


@tool("drop_put", "Persist one artifact under /drops/, return URL + sha256.",
      tags=("drops", "artifacts", "report"))
def drop_put(content: str = "", filename: str = "", subdir: str = "",
             b64_payload: str = "") -> dict[str, Any]:
    import base64
    if not content and not b64_payload:
        return env("drop_put needs content= or b64_payload=",
                   {"ability": "drop_put", "ran": False}, ok=False,
                   warnings=["nothing to write"])
    if b64_payload:
        try:
            content_bytes = base64.b64decode(b64_payload)
        except Exception as exc:  # noqa: BLE001
            return env(f"b64 decode failed: {exc}"[:180],
                       {"ability": "drop_put", "ran": False}, ok=False,
                       warnings=["bad b64"])
    else:
        content_bytes = content
    try:
        res = drops.drop(content_bytes, filename=filename or None,
                         subdir=subdir or None)
    except Exception as exc:  # noqa: BLE001
        return env(f"drop_put failed: {exc}"[:200],
                   {"ability": "drop_put", "ran": False}, ok=False,
                   warnings=[str(exc)])
    return env(f"dropped {res['file']} ({res['bytes']} B, sha {res['sha256'][:12]}..)",
               {"ability": "drop_put", "ran": True, "drop": res})


@tool("drop_manifest", "Bundle prior drops into one hash-pinned manifest.",
      tags=("drops", "artifacts", "report"))
def drop_manifest(file_refs: str = "", note: str = "") -> dict[str, Any]:
    refs = [r.strip() for r in file_refs.split(",") if r.strip()] if file_refs else []
    all_drops = drops.list_drops(limit=500)
    if refs:
        picked = [d for d in all_drops if any(ref in d["file"] for ref in refs)]
    else:
        picked = all_drops[:25]
    if not picked:
        return env("no drops to bundle",
                   {"ability": "drop_manifest", "ran": False}, ok=False,
                   warnings=["empty store"])
    res = drops.manifest(picked, note=note)
    return env(f"manifest {res['bundle_id']}: {res['file_count']} files, "
               f"digest {res['manifest_digest'][:16]}..",
               {"ability": "drop_manifest", "ran": True, "manifest": res})


@tool("drop_list", "List recent artifact drops.",
      tags=("drops", "artifacts"))
def drop_list(limit: int = 20) -> dict[str, Any]:
    rows = drops.list_drops(limit=max(1, min(int(limit), 200)))
    return env(f"{len(rows)} drop(s)",
               {"ability": "drop_list", "ran": True, "drops": rows})
