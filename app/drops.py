"""Artifact drops: files written by sweeps/missions land here and are
served statically from /drops/*, plus an HTTPS-pullable manifest.

Named after the qaCLab WWW host convention: WWW_QACLAB_DROPS_DIR is
overrideable, default is DATA_DIR/drops (bind-mounted to www.qaclab.fun/files
when the operator wires nginx). Every drop returns a URL fragment, a sha256,
and a byte length; manifests aggregate multiple drops into one fingerprinted
bundle that external parties can fetch via /drops/manifest/<bundle_id>.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from pathlib import Path
from typing import Any

from .config import SETTINGS


def drops_dir() -> Path:
    override = Path(str(getattr(SETTINGS, "www_drops_dir", "") or "").strip())
    d = override if str(override) not in ("", ".") else (
        Path(SETTINGS.data_dir) / "drops")
    d.mkdir(parents=True, exist_ok=True)
    return d


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def drop(content: str | bytes, filename: str | None = None,
         subdir: str = "") -> dict[str, Any]:
    """Persist one artifact; return its serving URL + integrity."""
    ts = time.strftime("%Y%m%d-%H%M%S")
    fname = filename or f"drop-{ts}-{secrets.token_hex(3)}"
    if "/" in fname:
        raise ValueError("filename must not contain '/'")
    sub = drops_dir() / subdir if subdir else drops_dir()
    sub.mkdir(parents=True, exist_ok=True)
    path = sub / fname
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return {
        "file": str(path.relative_to(drops_dir())),
        "url_fragment": f"/drops/{path.relative_to(drops_dir())}",
        "bytes": path.stat().st_size,
        "sha256": _sha256(path),
        "ts": int(time.time()),
    }


def manifest(entries: list[dict[str, Any]], note: str = "") -> dict[str, Any]:
    """Bundle many drops into one manifest with a global digest."""
    bid = f"man-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"
    body = {
        "bundle_id": bid,
        "note": note,
        "ts": int(time.time()),
        "files": [
            {"file": e["file"], "sha256": e["sha256"], "bytes": e["bytes"]}
            for e in entries
        ],
    }
    # manifest digest = sha256 of sorted "path:hash" newline-joined lines
    sorted_lines = sorted(f"{e['file']}:{e['sha256']}" for e in entries)
    digest = hashlib.sha256("\n".join(sorted_lines).encode()).hexdigest()
    body["manifest_digest"] = digest
    path = drops_dir() / f"{bid}.json"
    path.write_text(json.dumps(body, indent=1), encoding="utf-8")
    return {"bundle_id": bid, "url_fragment": f"/drops/{bid}.json",
            "manifest_digest": digest, "file_count": len(entries)}


def list_drops(limit: int = 100) -> list[dict[str, Any]]:
    rows = []
    for p in sorted(drops_dir().rglob("*"), key=lambda x: x.stat().st_mtime,
                    reverse=True)[:limit]:
        if p.is_file():
            try:
                rows.append({
                    "file": str(p.relative_to(drops_dir())),
                    "bytes": p.stat().st_size,
                    "sha256": _sha256(p),
                    "mtime": int(p.stat().st_mtime),
                })
            except OSError:
                continue
    return rows
