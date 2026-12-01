"""Local artifact inspection: format, metadata, byte patterns, signatures.

Read-only analysis of files the operator owns, bounded to allowed roots and a size
limit. Signatures are generated from byte n-grams and scored for false positives
against benign fixtures.
"""
from __future__ import annotations

import hashlib
import math
import re
import tempfile
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

from ..config import SETTINGS

MAGIC: list[tuple[bytes, str]] = [
    (b"\x7fELF", "elf"), (b"MZ", "pe"), (b"PK\x03\x04", "zip"),
    (b"\x1f\x8b", "gzip"), (b"\x89PNG\r\n\x1a\n", "png"), (b"%PDF", "pdf"),
    (b"\xfd7zXZ", "xz"), (b"Rar!", "rar"), (b"\xd0\xcf\x11\xe0", "ole2"),
]
PRINTABLE = re.compile(rb"[\x20-\x7e]{6,}")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 6)


def magic_kind(data: bytes) -> str:
    for sig, kind in MAGIC:
        if data.startswith(sig):
            return kind
    return "unknown"


def extract_strings(data: bytes, limit: int = 25) -> list[str]:
    return [m.group(0).decode("ascii", "replace") for m in PRINTABLE.finditer(data)][:limit]


def _guard(path: Path) -> Path:
    """Only inspect files inside the workspace, the data dir or the temp dir."""
    resolved = path.resolve()
    allowed = [Path.cwd().resolve(), SETTINGS.data_dir.resolve(), Path(tempfile.gettempdir()).resolve()]
    if not any(resolved == root or root in resolved.parents for root in allowed):
        raise ValueError(f"refusing to inspect {resolved}: outside the allowed roots")
    return resolved


def inspect_bytes(data: bytes, name: str = "artifact") -> dict[str, Any]:
    kind = magic_kind(data)
    info: dict[str, Any] = {
        "name": name, "size": len(data), "magic": kind,
        "sha256": sha256_bytes(data), "md5": hashlib.md5(data).hexdigest(),
        "entropy": entropy(data),
        "printable_ratio": round(sum(1 for b in data if 32 <= b < 127) / max(len(data), 1), 6),
        "strings": extract_strings(data),
        "byte_histogram_top": Counter(data).most_common(5),
    }
    if kind == "zip":
        try:
            with zipfile.ZipFile(_BytesReader(data)) as zf:
                info["zip_entries"] = [{"name": n.filename, "size": n.file_size}
                                       for n in zf.infolist()[:20]]
                info["zip_suspicious"] = [n for n in (i["name"] for i in info["zip_entries"])
                                          if n.endswith((".exe", ".dll", ".js", ".sh", ".ps1"))]
        except Exception as exc:
            info["zip_error"] = f"{type(exc).__name__}: {exc}"
    if kind == "elf" and len(data) > 20:
        info["elf_class"] = "64-bit" if data[4] == 2 else "32-bit"
        info["elf_little_endian"] = data[5] == 1
    if kind == "pe" and len(data) > 0x40:
        info["pe_offset"] = int.from_bytes(data[0x3C:0x40], "little")
    return info


class _BytesReader:
    """Minimal file-like wrapper so zipfile can read from memory."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def read(self, n: int = -1) -> bytes:
        if n < 0:
            chunk = self._data[self._pos:]
            self._pos = len(self._data)
            return chunk
        chunk = self._data[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk

    def seek(self, pos: int, whence: int = 0) -> int:
        self._pos = pos if whence == 0 else self._pos + pos
        return self._pos

    def tell(self) -> int:
        return self._pos

    def seekable(self) -> bool:
        return True


def inspect_file(path: str) -> dict[str, Any]:
    target = _guard(Path(path))
    if not target.is_file():
        raise ValueError(f"not a file: {target}")
    size = target.stat().st_size
    if size > SETTINGS.max_fixture_bytes:
        raise ValueError(f"file is {size} bytes; limit is {SETTINGS.max_fixture_bytes}")
    return inspect_bytes(target.read_bytes(), target.name)


def ngrams(data: bytes, n: int = 4) -> set[str]:
    return {data[i:i + n].hex() for i in range(max(len(data) - n + 1, 0))}


def make_signature(samples: list[bytes], n: int = 4, keep: int = 12) -> dict[str, Any]:
    """Signature = the n-grams shared by every malicious sample, rarest last."""
    if not samples:
        raise ValueError("need at least one sample")
    common = set.intersection(*(ngrams(s, n) for s in samples)) if len(samples) > 1 \
        else ngrams(samples[0], n)
    ordered = sorted(common)[:keep]
    return {"version": "sig-1", "n": n, "gram_count": len(common),
            "grams": ordered, "gram_count_kept": len(ordered),
            "fingerprint": sha256_bytes(("".join(ordered)).encode())}


def match_signature(signature: dict[str, Any], data: bytes) -> dict[str, Any]:
    grams = ngrams(data, int(signature["n"]))
    hits = [g for g in signature["grams"] if g in grams]
    ratio = len(hits) / max(len(signature["grams"]), 1)
    return {"matched": bool(hits), "hits": len(hits),
            "match_ratio": round(ratio, 4), "hits_detail": hits[:5]}


def false_positive_rate(signature: dict[str, Any], benign: list[bytes]) -> dict[str, Any]:
    """Share of benign fixtures the signature wrongly matches."""
    if not benign:
        raise ValueError("need benign fixtures")
    matches = [match_signature(signature, b)["matched"] for b in benign]
    rate = sum(matches) / len(matches)
    return {"samples": len(benign), "false_positives": sum(matches),
            "fp_rate": round(rate, 6), "matched_fingerprints":
                [sha256_bytes(b)[:12] for b, m in zip(benign, matches) if m][:5]}


def structural_similarity(a: bytes, b: bytes, n: int = 4) -> dict[str, Any]:
    ga, gb = ngrams(a, n), ngrams(b, n)
    union = ga | gb
    jaccard = len(ga & gb) / len(union) if union else 0.0
    return {"jaccard": round(jaccard, 6), "grams_a": len(ga), "grams_b": len(gb),
            "shared": len(ga & gb)}


def synthetic_corpus(seed: int = 5) -> dict[str, Any]:
    """Synthetic malicious and benign artifacts with a shared marker string."""
    import random

    rng = random.Random(seed)
    marker = b"QACCS-TEST-MARKER-9f3c"
    malicious, benign = [], []
    for i in range(8):
        head = bytes(rng.getrandbits(8) for _ in range(64))
        tail = bytes(rng.getrandbits(8) for _ in range(rng.randint(64, 256)))
        malicious.append(b"\x7fELF" + head + marker + tail)
    for i in range(12):
        head = bytes(rng.getrandbits(8) for _ in range(64))
        tail = bytes(rng.getrandbits(8) for _ in range(rng.randint(64, 256)))
        benign.append(b"PK\x03\x04" + head + b"REPORT-" + bytes([65 + (i % 26)]) + tail)
    return {"malicious": malicious, "benign": benign, "marker": marker.decode(),
            "note": "synthetic, generated locally; no real malware is used anywhere"}


def signature_benchmark(seed: int = 5) -> dict[str, Any]:
    corpus = synthetic_corpus(seed)
    signature = make_signature(corpus["malicious"][:4], n=4, keep=12)
    positives = [match_signature(signature, b)["matched"] for b in corpus["malicious"]]
    fp = false_positive_rate(signature, corpus["benign"])
    return {"signature": signature,
            "detection_rate": round(sum(positives) / len(positives), 6),
            "false_positive_rate": fp["fp_rate"],
            "benign_samples": fp["samples"], "malicious_samples": len(corpus["malicious"]),
            "note": ("signature built only from the first four malicious samples; the "
                     "remaining four are held out")}

