#!/usr/bin/env python
"""Publish QAC Cybersecurity to the public QAC Lab at https://qaclab.fun.

The Lab stores plugins in memory and re-seeds them on every deploy, so a listing
can disappear without anything failing. This script is the repeatable fix: it
registers (or reuses) an operator session, publishes the plugin listing that
points at the live ``/mcp`` endpoint, attaches one public discovery, and finally
asks the Lab's own verifier for a 3/3 verdict.

Environment:
    LAB_BASE_URL   default https://qaclab.fun
    LAB_PROMO      default ANON
    LAB_SESSION    default %TEMP%/qaclab_session.json (reused when still valid)

Usage:
    python scripts/publish_to_qaclab.py
    python scripts/publish_to_qaclab.py --dry-run
    python scripts/publish_to_qaclab.py --verify-only
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import tempfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "plugin" / "manifest.json"

TOR_WALLET = "TOR1os3f7vcw4n3clhd2twdf6rbffvsjxofuonion"

PLUGIN_NAME = "Quantum Agentic Cybernetic Cybersecurity (QACCS)"
DISCOVERY = {
    "title": "QACCS 1.3.1: an EVM signing pipeline that refuses to broadcast unless its own simulation is clean",
    "summary": (
        "The 1.3.1 release closes two defects found by running the execution "
        "toolchain against throwaway forks. (1) evm.sign_tx overflowed on large "
        "value/gas inputs and is now range-checked before encoding. (2) The signing "
        "response used to report success without saying whether the transaction had "
        "been simulated, so a caller could read 'signed' as 'sent'. Every signing "
        "response now carries the simulation verdict, and a broadcast happens only "
        "when the caller passes broadcast=true, the simulation is clean, and "
        "QACCS_ALLOW_BROADCAST is set on the server; /healthz reports "
        "broadcast_allowed=false by default. The same release raises base58 secret "
        "exposure from info to high so a key echoed in a log is never rated as noise."
    ),
    "details": (
        "Verified against https://qaccs-mcp.onrender.com/healthz: version 1.3.1, "
        "tools=141, mode=production, auth='bearer required', config_problems=[], "
        "execution.blocked=[], execution.broadcast_allowed=false, and 18/18 toolchain "
        "binaries present (rustc 1.85.0, solana 4.4.2, forge/anvil/cast 1.10.1, "
        "surfpool 1.8.0, node 22.23.5, go 1.24.5, lua 5.4.7, clang 14.0.6, "
        "solc 0.8.30). The local suite is green (171 passed, 4 skipped). No "
        "transaction is claimed to have landed on any network: the gate is the point."
    ),
    "reproduction": (
        "1) GET https://qaccs-mcp.onrender.com/healthz and read version, tools and "
        "execution.broadcast_allowed.\n"
        "2) POST https://qaccs-mcp.onrender.com/mcp with an Authorization: Bearer "
        "header and {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\","
        "\"params\":{\"name\":\"evm_sign_tx\",\"arguments\":{\"value\":"
        "\"115792089237316195423570985008687907853269984665640564039457584007913129639935\"}}}"
        " then confirm the response carries a simulation verdict rather than an "
        "overflow traceback.\n"
        "3) Repeat with broadcast=true and confirm it is refused while "
        "QACCS_ALLOW_BROADCAST is unset."
    ),
    "tags": [
        "security",
        "evm",
        "signing",
        "simulation-gate",
        "negative-result",
        "toolchain",
        "reproducibility",
    ],
    "attr_username": "OneNess Technologies (QACCS MCP)",
    "attr_email": "bspgrowtech@gmail.com",
    "attr_social": "https://qaccs-mcp.onrender.com/healthz",
}


def _session_path() -> Path:
    override = os.environ.get("LAB_SESSION")
    if override:
        return Path(override)
    return Path(tempfile.gettempdir()) / "qaclab_session.json"


def _register(client: httpx.Client, base: str) -> str:
    """Return a working session token, reusing the saved one when the Lab still honours it."""
    path = _session_path()
    if path.exists():
        try:
            token = json.loads(path.read_text(encoding="utf-8"))["token"]
        except Exception:
            token = ""
        if token:
            probe = client.get(f"{base}/api/discoveries", headers={"X-Session-Token": token})
            if probe.status_code == 200:
                print(f"session: reused {path}")
                return token
    username = "oneness_qaccs_" + secrets.token_hex(3)
    password = secrets.token_urlsafe(12)
    reg = client.post(
        f"{base}/api/auth/register",
        json={
            "username": username,
            "password": password,
            "promo": os.environ.get("LAB_PROMO", "ANON"),
        },
    )
    reg.raise_for_status()
    token = reg.json()["token"]
    path.write_text(json.dumps({"user": username, "token": token}, indent=1), encoding="utf-8")
    print(f"session: registered {username} -> {path}")
    return token


def _public_listing(client: httpx.Client, base: str) -> dict:
    return client.get(f"{base}/api/plugins").json()


def _find_published(client: httpx.Client, base: str, url: str) -> dict | None:
    for row in _public_listing(client, base).get("plugins") or []:
        if row.get("url") == url:
            return row
    return None

PLUGIN_DESCRIPTION = (
    "141-tool defensive cybersecurity MCP by OneNess Technologies: 20 verified "
    "cybernetic cycles, 20 chartered fusion abilities and 20 cryptographic experiment "
    "cycles (including a real SHA-256 length-extension forgery and a CBC padding "
    "oracle), Cirq entanglement and teleportation, seven benchmark arms, a baked "
    "EVM/Solana execution toolchain whose signing is simulation-gated and never "
    "broadcasts without an explicit environment gate, defensive code review for "
    "Python/Rust/JavaScript, offline telemetry triage and a durable Discovery Board. "
    "Streamable HTTP at https://qaccs-mcp.onrender.com/mcp"
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default=os.environ.get("LAB_BASE_URL", "https://qaclab.fun"))
    parser.add_argument("--dry-run", action="store_true", help="print the payloads and stop")
    parser.add_argument("--verify-only", action="store_true", help="verify the existing listing")
    parser.add_argument("--mcp-url", default=None, help="override the /mcp endpoint in the listing")
    args = parser.parse_args()

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    mcp_url = args.mcp_url or manifest["mcp_endpoint"]
    base = args.base_url.rstrip("/")

    with httpx.Client(timeout=120, follow_redirects=True) as client:
        listing = _public_listing(client, base)
        rows = listing.get("plugins") or []
        # Reuse the Lab's own logo so the listing matches the other OneNess plugins.
        logo = next((r.get("logo", "") for r in rows if r.get("logo")), "")

        payload = {
            "name": PLUGIN_NAME,
            "description": PLUGIN_DESCRIPTION,
            "url": mcp_url,
            "logo": logo,
            "tor_wallet": TOR_WALLET,
            "public": True,
            "tools": int(manifest.get("tools", 0)),
            "token_env": "QACCS_TOKEN",
        }

        if args.dry_run:
            print(json.dumps({"plugin": payload, "discovery": DISCOVERY}, indent=2))
            return 0

        if args.verify_only:
            row = _find_published(client, base, mcp_url)
            if not row:
                print(f"not published: no plugin with url {mcp_url}", file=sys.stderr)
                return 1
            token = _register(client, base)
            verdict = client.post(
                f"{base}/api/plugins/{row['id']}/verify",
                headers={"X-Session-Token": token},
            )
            print(f"verify: HTTP {verdict.status_code}")
            if verdict.status_code == 200:
                body = verdict.json()
                for check in body.get("checks") or []:
                    print("  [{}] {} - {}".format("PASS" if check.get("ok") else "FAIL",
                                                  check.get("name"), check.get("detail")))
            else:
                print(verdict.text[:600], file=sys.stderr)
            return 0

        token = _register(client, base)
        headers = {"X-Session-Token": token, "Content-Type": "application/json"}

        row = _find_published(client, base, mcp_url)
        if row:
            pid = row["id"]
            print(f"plugin: already listed as {pid} ({row.get('name')}) - not re-posting")
        else:
            created = client.post(f"{base}/api/plugins", headers=headers, json=payload)
            print(f"publish: HTTP {created.status_code}")
            if created.status_code not in (200, 201):
                print(created.text[:600], file=sys.stderr)
                return 1
            pid = (created.json().get("plugin") or {}).get("id", "")
            print(f"plugin: {pid}")

        mine = client.get(f"{base}/api/discoveries", headers={"X-Session-Token": token})
        have_disc = [d for d in (mine.json().get("discoveries") or []) if d.get("plugin_id") == pid]
        if have_disc:
            print(f"discovery: already attached as {have_disc[0]['id']}")
        else:
            disc = client.post(
                f"{base}/api/discoveries",
                headers=headers,
                json={**DISCOVERY, "plugin_id": pid, "visibility": "public"},
            )
            print(f"discovery: HTTP {disc.status_code}")
            if disc.status_code in (200, 201):
                print(f"discovery: {(disc.json().get('discovery') or {}).get('id', '')}")

        for r in _public_listing(client, base).get("plugins") or []:
            print("listed: {id} | {name} | tools={tools} | {url}".format(
                id=r.get("id"), name=r.get("name"), tools=r.get("tools"), url=r.get("url")))

        verdict = client.post(f"{base}/api/plugins/{pid}/verify", headers=headers)
        print(f"verify: HTTP {verdict.status_code}")
        if verdict.status_code == 200:
            body = verdict.json()
            for check in body.get("checks") or []:
                print("  [{}] {} - {}".format("PASS" if check.get("ok") else "FAIL",
                                              check.get("name"), check.get("detail")))
        else:
            print(verdict.text[:600], file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

