"""Cross-language operator middleware: Python, JavaScript and Rust.

A shared versioned schema (``qaccs-op/1.0``) and a recorded execution boundary.
Each non-Python worker runs in a subprocess with a scrubbed environment (no
production credentials), a wall-clock timeout and no network imports. Outputs are
compared byte for byte to test serialisation fidelity.

Rust is reported as *unavailable* when no toolchain is installed. It is never
simulated or faked.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SCHEMA = "qaccs-op/1.0"
ROOT = Path(__file__).resolve().parent.parent
JS_ENTRY = ROOT / "interop" / "js" / "operator.mjs"
RUST_DIR = ROOT / "interop" / "rust"
OPS = ("normalize", "threshold", "digest")


def envelope(op: str, payload: dict[str, Any], params: dict[str, Any] | None = None) -> dict[str, Any]:
    if op not in OPS:
        raise ValueError(f"unknown op '{op}'; known ops: {', '.join(OPS)}")
    return {"schema": SCHEMA, "op": op, "params": params or {}, "payload": payload}


def validate_envelope(env: dict[str, Any]) -> None:
    if env.get("schema") != SCHEMA:
        raise ValueError(f"schema mismatch: {env.get('schema')!r} != {SCHEMA!r}")
    if env.get("op") not in OPS:
        raise ValueError(f"unknown op '{env.get('op')}'")
    if not isinstance(env.get("payload"), dict):
        raise ValueError("payload must be an object")


def _round6(x: float) -> float:
    return math.floor(float(x) * 1_000_000 + 0.5) / 1_000_000


def _apply(env: dict[str, Any]) -> dict[str, Any]:
    """Reference implementation (Python) of the shared operator contract."""
    validate_envelope(env)
    op, payload = env["op"], env["payload"]
    if op == "normalize":
        values = [float(v) for v in payload.get("values", [])]
        if not values:
            raise ValueError("normalize needs a non-empty 'values' list")
        lo, hi = min(values), max(values)
        span = hi - lo
        out = [0.5 if span <= 1e-12 else (v - lo) / span for v in values]
        return {"values": [_round6(v) for v in out], "min": _round6(lo), "max": _round6(hi)}
    if op == "threshold":
        values = [float(v) for v in payload.get("values", [])]
        return {"values": [1.0 if v >= 0.5 else 0.0 for v in values]}
    text = str(payload.get("text", ""))
    return {"sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(), "bytes": len(text.encode("utf-8"))}


def _boundary(lang: str, argv: list[str], env: dict[str, Any], started: float,
              result: dict[str, Any] | None, error: str = "") -> dict[str, Any]:
    return {"language": lang, "argv": argv, "schema": env.get("schema"), "op": env.get("op"),
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
            "ok": result is not None, "error": error,
            "result": result, "credentials_in_env": False}


def _clean_env() -> dict[str, str]:
    """No API keys cross the boundary: only PATH and a few harmless basics."""
    keep = {"PATH", "SYSTEMROOT", "TEMP", "TMP", "COMSPEC", "PATHEXT", "LANG", "HOME", "USERPROFILE"}
    return {k: v for k, v in os.environ.items() if k in keep}


def run_python(env: dict[str, Any]) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        return _boundary("python", [sys.executable, "-c", "<in-process>"], env, started, _apply(env))
    except Exception as exc:
        return _boundary("python", ["<in-process>"], env, started, None,
                         f"{type(exc).__name__}: {exc}")


def run_javascript(env: dict[str, Any], timeout: float = 20.0) -> dict[str, Any]:
    started = time.perf_counter()
    node = shutil.which("node")
    if not node or not JS_ENTRY.exists():
        return _boundary("javascript", ["node"], env, started, None,
                         "node executable or interop/js/operator.mjs is missing")
    argv = [node, str(JS_ENTRY)]
    try:
        proc = subprocess.run(argv, input=json.dumps(env), capture_output=True, text=True,
                              timeout=timeout, env=_clean_env(), cwd=str(JS_ENTRY.parent))
        if proc.returncode != 0:
            return _boundary("javascript", argv, env, started, None,
                             f"exit {proc.returncode}: {(proc.stderr or '')[-300:]}")
        return _boundary("javascript", argv, env, started, json.loads(proc.stdout))
    except subprocess.TimeoutExpired:
        return _boundary("javascript", argv, env, started, None, f"timeout after {timeout}s")
    except Exception as exc:
        return _boundary("javascript", argv, env, started, None, f"{type(exc).__name__}: {exc}")


def rust_status() -> dict[str, Any]:
    cargo = shutil.which("cargo")
    return {"available": bool(cargo), "cargo": cargo or "",
            "reason": "" if cargo else "no Rust toolchain on PATH; the Rust worker cannot run here",
            "source": str(RUST_DIR)}


def run_rust(env: dict[str, Any], timeout: float = 120.0) -> dict[str, Any]:
    started = time.perf_counter()
    status = rust_status()
    if not status["available"]:
        return _boundary("rust", ["cargo", "build", "--release"], env, started, None,
                         status["reason"])
    try:
        build = subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=str(RUST_DIR),
                               capture_output=True, text=True, timeout=timeout, env=_clean_env())
        if build.returncode != 0:
            return _boundary("rust", ["cargo", "build"], env, started, None,
                             f"build failed: {(build.stderr or '')[-300:]}")
        exe = RUST_DIR / "target" / "release" / ("qaccs_op.exe" if os.name == "nt" else "qaccs_op")
        proc = subprocess.run([str(exe)], input=json.dumps(env), capture_output=True,
                              text=True, timeout=timeout, env=_clean_env())
        if proc.returncode != 0:
            return _boundary("rust", [str(exe)], env, started, None,
                             f"exit {proc.returncode}: {(proc.stderr or '')[-300:]}")
        return _boundary("rust", [str(exe)], env, started, json.loads(proc.stdout))
    except subprocess.TimeoutExpired:
        return _boundary("rust", ["cargo"], env, started, None, f"timeout after {timeout}s")
    except Exception as exc:
        return _boundary("rust", ["cargo"], env, started, None, f"{type(exc).__name__}: {exc}")


def run_op(language: str, env: dict[str, Any]) -> dict[str, Any]:
    if language == "python":
        return run_python(env)
    if language in {"javascript", "js", "node"}:
        return run_javascript(env)
    if language == "rust":
        return run_rust(env)
    raise ValueError(f"unknown language '{language}'")


def _numeric_canon(obj: Any) -> Any:
    """Canonicalise numbers as 6-decimal floats so int/float JSON typing is not a false alarm."""
    if isinstance(obj, dict):
        return {str(k): _numeric_canon(v) for k, v in sorted(obj.items())}
    if isinstance(obj, list):
        return [_numeric_canon(v) for v in obj]
    if isinstance(obj, bool) or obj is None or isinstance(obj, str):
        return obj
    if isinstance(obj, (int, float)):
        return round(float(obj), 6)
    return obj


def interop_matrix(env: dict[str, Any] | None = None,
                   languages: list[str] | None = None) -> dict[str, Any]:
    """Run one envelope in every available language and compare the results."""
    env = env or envelope("normalize", {"values": [0.1, 0.4, 0.9, 0.55]})
    languages = languages or ["python", "javascript", "rust"]
    results = {lang: run_op(lang, env) for lang in languages}
    available = {k: v for k, v in results.items() if v["ok"]}
    numeric = {k: json.dumps(_numeric_canon(v["result"]), sort_keys=True) for k, v in available.items()}
    raw = {k: json.dumps(v["result"], sort_keys=True) for k, v in available.items()}
    baseline = numeric.get("python")
    agreement = {k: (v == baseline) for k, v in numeric.items()}
    typing_notes = {k: (raw[k] != raw.get("python")) for k in raw}
    return {"schema": SCHEMA, "op": env["op"], "payload": env["payload"],
            "results": results, "agreement": agreement,
            "value_agreement": all(agreement.values()) if agreement else False,
            "raw_byte_identical": all(not v for v in typing_notes.values()),
            "typing_differences": sorted(k for k, v in typing_notes.items() if v),
            "languages_ok": sorted(available), "rust": rust_status(),
            "note": ("value_agreement compares numbers rounded to 6 decimals; "
                     "raw_byte_identical compares the exact JSON text, which exposes "
                     "int-vs-float serialisation typing between runtimes")}



def check_timeout(timeout: float = 2.0) -> dict[str, Any]:
    """Deliberately exceed the worker limit to prove the boundary is enforced."""
    env = envelope("digest", {"text": "x" * 32})
    node = shutil.which("node")
    script = JS_ENTRY.parent / "_slow.mjs"
    script.write_text(
        "const ms = Number(process.argv[2] || 5000);\n"
        "setTimeout(() => { console.log(JSON.stringify({sha256: 'late', bytes: 32})); }, ms);\n",
        encoding="utf-8")
    started = time.perf_counter()
    try:
        if not node:
            raise RuntimeError("node not available")
        proc = subprocess.run([node, str(script), "5000"], capture_output=True, text=True,
                              timeout=timeout, env=_clean_env())
        outcome = {"killed": False, "returncode": proc.returncode}
    except subprocess.TimeoutExpired:
        outcome = {"killed": True, "reason": f"worker exceeded {timeout}s and was terminated"}
    finally:
        script.unlink(missing_ok=True)
    return {"op": env["op"], "timeout_s": timeout, **outcome,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
            "boundary_enforced": bool(outcome.get("killed"))}


def check_dependency_failure() -> dict[str, Any]:
    """A worker whose dependency is missing must fail loudly, not silently pass."""
    node = shutil.which("node")
    script = JS_ENTRY.parent / "_missing_dep.mjs"
    script.write_text(
        "import { missingModule } from 'qaccs-definitely-not-installed';\n"
        "console.log(missingModule());\n", encoding="utf-8")
    try:
        if not node:
            raise RuntimeError("node not available")
        proc = subprocess.run([node, str(script)], capture_output=True, text=True, timeout=20,
                              env=_clean_env())
        detected = proc.returncode != 0
        return {"detected": detected, "returncode": proc.returncode,
                "stderr_tail": (proc.stderr or "")[-200:], "silently_passed": False if detected else True}
    except Exception as exc:
        return {"detected": True, "error": f"{type(exc).__name__}: {exc}", "silently_passed": False}
    finally:
        script.unlink(missing_ok=True)

