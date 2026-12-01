"""Live HTTP check: start the server, speak MCP over /mcp, verify /healthz, shut down.

Writes evidence/live_http.json with the real request/response pairs.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
PORT = int(os.environ.get("QACCS_CHECK_PORT", "8027"))
BASE = f"http://127.0.0.1:{PORT}"


def main() -> int:
    env = {**os.environ, "PORT": str(PORT), "PYTHONIOENCODING": "utf-8",
           "PUBLIC_BASE_URL": BASE}
    log_path = ROOT / "evidence" / "server_stdout.log"
    log_path.parent.mkdir(exist_ok=True)
    handle = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen([sys.executable, "server.py", "--port", str(PORT)], cwd=str(ROOT),
                            env=env, stdout=handle, stderr=subprocess.STDOUT)
    report: dict[str, object] = {"base_url": BASE, "checks": {}, "failures": []}
    try:
        deadline = time.time() + 60
        health = None
        while time.time() < deadline:
            try:
                health = httpx.get(f"{BASE}/healthz", timeout=3).json()
                break
            except Exception:
                time.sleep(1)
        report["checks"]["healthz"] = health
        if not health:
            report["failures"].append("healthz never became ready")
            return _finish(report)

        def rpc(payload: dict) -> dict:
            r = httpx.post(f"{BASE}/mcp", json=payload, timeout=120,
                           headers={"Content-Type": "application/json"})
            return {"status": r.status_code, "body": r.json(),
                    "session": r.headers.get("Mcp-Session-Id", "")}

        init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18"}})
        report["checks"]["initialize"] = init
        if init["status"] != 200:
            report["failures"].append(f"initialize HTTP {init['status']}")

        tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in tools["body"].get("result", {}).get("tools", [])]
        report["checks"]["tools_list"] = {"status": tools["status"], "count": len(names),
                                          "sample": names[:10]}
        if len(names) < 75:
            report["failures"].append(f"tools/list returned {len(names)} tools")

        for name, args in (("ping", {}),
                           ("telemetry_seeded_pattern", {"seed": 42}),
                           ("rule_py_eval", {"source": "x = eval(y)"}),
                           ("benchmark_known_answer", {})):
            res = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                       "params": {"name": name, "arguments": args}})
            body = res["body"].get("result", {})
            report["checks"][f"call:{name}"] = {
                "status": res["status"], "isError": body.get("isError"),
                "summary": body.get("structuredContent", {}).get("summary", "")[:200],
                "keys_ok": sorted(body.get("structuredContent", {}).keys())[:6]}
            if body.get("isError"):
                report["failures"].append(f"{name} returned isError")

        bad = rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                   "params": {"name": "rule_py_eval", "arguments": {}}})
        report["checks"]["invalid_request"] = {
            "isError": bad["body"].get("result", {}).get("isError"),
            "summary": bad["body"].get("result", {}).get("structuredContent", {}).get("summary", "")}
        if not report["checks"]["invalid_request"]["isError"]:
            report["failures"].append("invalid request was not rejected")

        with httpx.stream("GET", f"{BASE}/mcp", timeout=5) as stream:
            first_line = next(stream.iter_lines(), "")
            report["checks"]["sse_get"] = {"status": stream.status_code,
                                           "content_type": stream.headers.get("content-type", ""),
                                           "first_line": first_line[:80]}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
        handle.close()
    return _finish(report)


def _finish(report: dict) -> int:
    out = ROOT / "evidence" / "live_http.json"
    out.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(json.dumps({k: (v if k != "checks" else list(v)) for k, v in report.items()},
                     indent=2, default=str)[:1500])
    print(f"failures: {report['failures']}")
    print(f"written to {out}")
    return 0 if not report["failures"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
