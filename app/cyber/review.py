"""Review generated code, propose remediation patches, verify defensive behaviour.

Detection is deterministic (regex over source with line numbers). A patch counts as
successful only when the rule stops matching *and* the rule's behavioural probe
passes. Rules without a runnable probe are reported as static-only.
"""
from __future__ import annotations

import ast
import re
import ssl
import subprocess
from typing import Any

from .rules import RULES_BY_ID, SEVERITY_WEIGHT, Rule, rules_for


def review(source: str, language: str) -> dict[str, Any]:
    """Scan source with every rule for the language. Deterministic, no model involved."""
    if not isinstance(source, str) or not source.strip():
        raise ValueError("source must be a non-empty string")
    rules = rules_for(language)
    if not rules:
        raise ValueError(f"no rules for language '{language}'")
    findings: list[dict[str, Any]] = []
    for rule in rules:
        for m in rule.regex().finditer(source):
            line = source.count("\n", 0, m.start()) + 1
            findings.append({"rule": rule.id, "severity": rule.severity,
                             "title": rule.title, "line": line,
                             "match": m.group(0)[:80].replace("\n", " "),
                             "why": rule.why, "remediation": rule.remediation,
                             "patchable": bool(rule.patch_pattern)})
    findings.sort(key=lambda f: (f["line"], f["rule"]))
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    risk = sum(SEVERITY_WEIGHT[f["severity"]] for f in findings)
    return {"language": language, "findings": findings, "counts": counts,
            "risk_raw": round(risk, 4), "risk_score": round(min(risk / 5.0, 1.0), 4),
            "rules_evaluated": len(rules), "clean": not findings}


def defensive_probe(rule_id: str) -> dict[str, Any]:
    """A behavioural check that the remediated pattern is actually safe."""
    if rule_id == "py_eval":
        try:
            ok_literal = ast.literal_eval("[1, 2, 3]") == [1, 2, 3]
        except Exception:
            ok_literal = False
        try:
            ast.literal_eval("__import__('os').getcwd()")
            rejected = False
        except (ValueError, SyntaxError):
            rejected = True
        return {"name": "ast.literal_eval parses literals and rejects code",
                "passed": bool(ok_literal and rejected),
                "detail": f"literal_ok={ok_literal} code_rejected={rejected}"}
    if rule_id == "py_shell_true":
        import sys

        out = subprocess.run([sys.executable, "-c", "print('a;b')"], capture_output=True,
                             text=True, shell=False, check=False)
        return {"name": "argument-list execution keeps metacharacters literal",
                "passed": out.stdout.strip() == "a;b",
                "detail": f"stdout={out.stdout.strip()!r}"}
    if rule_id == "py_random_token":
        import secrets

        a, b = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        return {"name": "secrets.token_urlsafe is long and unpredictable",
                "passed": a != b and len(a) >= 40,
                "detail": f"len={len(a)} distinct={a != b}"}
    if rule_id == "py_md5_password":
        import hashlib

        salt = b"probe-salt"
        dk = hashlib.scrypt(b"pw", salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
        again = hashlib.scrypt(b"pw", salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
        return {"name": "scrypt derives a reproducible 32-byte key",
                "passed": dk == again and len(dk) == 32, "detail": f"dklen={len(dk)}"}
    if rule_id == "py_tls_verify_false":
        ctx = ssl.create_default_context()
        return {"name": "default TLS context requires a valid certificate",
                "passed": ctx.verify_mode == ssl.CERT_REQUIRED and bool(ctx.check_hostname),
                "detail": f"verify_mode={ctx.verify_mode} check_hostname={ctx.check_hostname}"}
    if rule_id == "py_yaml_unsafe":
        try:
            import yaml  # type: ignore
        except ImportError:
            return {"name": "PyYAML not installed", "passed": False,
                    "detail": "static check only in this environment"}
        try:
            yaml.safe_load("!!python/object:os.system 'id'")
            rejected = False
        except Exception:
            rejected = True
        return {"name": "yaml.safe_load refuses python object tags",
                "passed": rejected, "detail": f"rejected={rejected}"}
    return {"name": "no behavioural probe for this rule", "passed": False,
            "detail": "static check only"}


def verify_patch(patched: str, rule_id: str) -> dict[str, Any]:
    """A patch passes only if the rule is gone and the behaviour probe passes."""
    rule = RULES_BY_ID.get(rule_id)
    if rule is None:
        raise ValueError(f"unknown rule '{rule_id}'")
    still_matches = [m.group(0) for m in rule.regex().finditer(patched)]
    probe = defensive_probe(rule_id)
    expect_ok = True if not rule.expect_present else rule.expect_present in patched
    checks = {"rule_absent": not still_matches, "expected_code_present": expect_ok,
              "behaviour_probe": probe["passed"], "patched_non_empty": bool(patched.strip())}
    return {"rule": rule_id, "checks": checks, "probe": probe,
            "residual_matches": still_matches[:5], "passed": all(checks.values())}


def remediate(source: str, rule_id: str) -> dict[str, Any]:
    """Apply the rule's patch and verify it. Unpatchable rules are reported, not faked."""
    rule: Rule | None = RULES_BY_ID.get(rule_id)
    if rule is None:
        raise ValueError(f"unknown rule '{rule_id}'")
    if not rule.patch_pattern:
        return {"rule": rule_id, "applied": False, "patched_source": source,
                "reason": "no automated patch for this rule; guidance only",
                "verification": {"passed": False, "checks": {"patch_available": False}},
                "passed": False, "guidance": rule.remediation}
    patched, n = re.subn(rule.patch_pattern, rule.patch_repl, source)
    verification = verify_patch(patched, rule_id)
    return {"rule": rule_id, "applied": n > 0, "replacements": n,
            "patched_source": patched, "verification": verification,
            "passed": bool(n > 0 and verification["passed"]),
            "guidance": rule.remediation}


def review_and_patch(source: str, language: str, max_rules: int = 6) -> dict[str, Any]:
    """Review, patch the first N patchable rules, then re-review the result."""
    report = review(source, language)
    current, seen, results = source, set(), []
    for finding in report["findings"]:
        if not finding["patchable"] or finding["rule"] in seen or len(results) >= max_rules:
            continue
        seen.add(finding["rule"])
        res = remediate(current, finding["rule"])
        results.append({"rule": finding["rule"], "passed": res["passed"],
                        "replacements": res.get("replacements", 0)})
        if res["passed"]:
            current = res["patched_source"]
    after = review(current, language)
    return {"language": language, "before": report, "patches": results, "after": after,
            "risk_before": report["risk_score"], "risk_after": after["risk_score"],
            "residual_findings": sorted({f["rule"] for f in after["findings"]}),
            "patched_source": current}

