"""Compilers as tools: rustc and cargo-build-sbf, both pinned, both offline-capable.

Nothing here needs the network at task time. ``rustc`` compiles from source in a
scratch directory; ``cargo-build-sbf`` runs against the platform-tools that the
image pre-seeds into the SBF cache, so ``--network none`` is a supported mode
for the bundled example program.

Artifacts are written under ``DATA_DIR/work/abilities`` and the returned path is
always inside that allowlist - a build cannot drop a binary anywhere else.
"""
from __future__ import annotations

import json
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from .. import toolchain
from ..config import ROOT, SETTINGS
from . import ability

#: Bundled SBF programs a caller can build without supplying a project.
EXAMPLES = {"counter": ROOT / "sbf" / "counter"}


def scratch(prefix: str) -> Path:
    """A fresh directory inside the artifact allowlist."""
    base = SETTINGS.work_dir / "abilities"
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=str(base)))


def _inside_allowlist(path: Path) -> bool:
    try:
        path.resolve().relative_to(SETTINGS.work_dir.resolve())
        return True
    except ValueError:
        return False


def diagnostics(stderr: str, limit: int = 14) -> list[str]:
    """The compiler's own words, trimmed to the lines that carry a location."""
    rows: list[str] = []
    for line in stderr.splitlines():
        text = line.strip()
        if not text:
            continue
        if text.startswith(("error", "warning", "help", "note")) or " --> " in text:
            rows.append(text[:220])
    return rows[:limit]


@ability("ability.rust_compile", "Rust compile and execute", 42, requires=("rustc",))
def rust_compile(source: str, crate_name: str = "qaccs_op", optimize: bool = True,
                 run_args: str = "", timeout: int = 120) -> dict[str, Any]:
    """Compile one Rust file with rustc; return diagnostics, artifact and optional run."""
    rustc = toolchain.require("rustc")
    workdir = scratch("rust-")
    name = re.sub(r"[^A-Za-z0-9_]", "_", crate_name)[:40] or "qaccs_op"
    source_path = workdir / f"{name}.rs"
    source_path.write_text(source, encoding="utf-8")
    binary = workdir / name
    argv = [rustc, "--edition", "2021", "--crate-name", name, "-o", str(binary)]
    argv += ["-O"] if optimize else ["-C", "opt-level=0"]
    argv.append(str(source_path))
    started = time.perf_counter()
    build = toolchain.run(argv, timeout=timeout)
    elapsed = round(time.perf_counter() - started, 2)
    artifact = {"path": str(binary) if binary.exists() else "", "exists": binary.exists(),
                "bytes": binary.stat().st_size if binary.exists() else 0,
                "sha256": toolchain.sha256_file(binary) if binary.exists() else ""}
    result: dict[str, Any] = {
        "crate_name": name, "compiled": build["code"] == 0 and artifact["exists"],
        "artifact": artifact, "diagnostics": diagnostics(build["stderr"]),
        "exit_code": build["code"], "timed_out": build["timed_out"],
        "elapsed_s": elapsed, "optimized": bool(optimize),
        "workdir": str(workdir) if _inside_allowlist(workdir) else "",
    }
    if run_args and result["compiled"]:
        run = toolchain.run([str(binary), *run_args.split()], timeout=timeout, cwd=workdir)
        result["run"] = {"argv": run["argv"], "exit_code": run["code"],
                         "stdout": run["stdout"][-4000:], "stderr": run["stderr"][-2000:],
                         "elapsed_ms": run["elapsed_ms"]}
    result["passed"] = bool(result["compiled"])
    return result



def _lockfile_downgrade(root: Path) -> bool:
    """Old platform-tools cargo cannot read lockfile v4; rewrite it in place."""
    lock = root / "Cargo.lock"
    try:
        text = lock.read_text(encoding="utf-8")
    except OSError:
        return False
    if "version = 4" not in text:
        return False
    lock.write_text(text.replace("version = 4", "version = 3", 1), encoding="utf-8")
    return True


def _program_name(root: Path) -> str:
    try:
        import tomllib

        data = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
        return str(data.get("package", {}).get("name", root.name))
    except (OSError, ValueError):
        return root.name


@ability("ability.solana_build", "Solana program build", 43, requires=("cargo-build-sbf",))
def solana_build(project: str = "", example: str = "counter", offline: bool = True,
                 timeout: int = 600) -> dict[str, Any]:
    """Build a Solana program with cargo-build-sbf; return the .so and an IDL."""
    compiler = toolchain.require("cargo-build-sbf")
    workdir = scratch("sbf-")
    if project:
        root = Path(project).expanduser()
        if not root.is_absolute():
            root = SETTINGS.work_dir / project
        root = root.resolve()
        if not (root / "Cargo.toml").is_file():
            raise FileNotFoundError(f"no Cargo.toml under {root}")
    else:
        source = EXAMPLES.get(example)
        if source is None or not source.is_dir():
            raise FileNotFoundError(f"unknown example '{example}'; known: {', '.join(EXAMPLES)}")
        root = workdir / example
        shutil.copytree(source, root)
    downgraded = _lockfile_downgrade(root)
    outdir = workdir / "deploy"
    outdir.mkdir(parents=True, exist_ok=True)
    argv = [compiler, "--manifest-path", str(root / "Cargo.toml"),
            "--sbf-out-dir", str(outdir)]
    tools_version = toolchain.pin("platform_tools", "version", default="")
    if tools_version:
        argv += ["--tools-version", str(tools_version)]
    started = time.perf_counter()
    build = toolchain.run(argv, timeout=timeout, cwd=root,
                          extra_env={"CARGO_NET_OFFLINE": "true"} if offline else {})
    elapsed = round(time.perf_counter() - started, 2)
    produced = sorted(outdir.glob("*.so"))
    so_path = produced[0] if produced else None
    idl_files = sorted(outdir.glob("*.json")) + sorted((root / "target" / "idl").glob("*.json"))
    name = _program_name(root)
    if idl_files:
        idl = {"source": "program", "path": str(idl_files[0]),
               "content": json.loads(idl_files[0].read_text(encoding="utf-8"))}
    else:
        idl = {"source": "synthesized-from-cargo-package", "path": "",
               "content": {"version": "0.1.0", "name": name, "instructions": [],
                           "metadata": {"generated_by": "qaccs-mcp",
                                        "note": "a plain SBF crate carries no instruction "
                                                "metadata; this placeholder names the program"}}}
    result = {
        "program": name, "built": bool(so_path) and build["code"] == 0,
        "so": {"path": str(so_path) if so_path else "",
               "bytes": so_path.stat().st_size if so_path else 0,
               "sha256": toolchain.sha256_file(so_path) if so_path else ""},
        "idl": idl, "tools_version": str(tools_version), "offline": bool(offline),
        "lockfile_downgraded": downgraded,
        "diagnostics": diagnostics(build["stderr"] + "\n" + build["stdout"]),
        "exit_code": build["code"], "timed_out": build["timed_out"], "elapsed_s": elapsed,
        "artifact_in_allowlist": bool(so_path) and _inside_allowlist(so_path),
    }
    result["passed"] = result["built"] and result["artifact_in_allowlist"]
    return result
