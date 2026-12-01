"""Defensive cybersecurity tools: code review, artifacts, telemetry, matrix decoding."""
from __future__ import annotations

import json
from typing import Any

from ..cyber import artifacts, fixtures, matrix, review, telemetry
from ..cyber.rules import RULES, RULES_BY_ID
from ..registry import tool
from . import env


def _check_rule(rule_id: str, source: str) -> dict[str, Any]:
    rule = RULES_BY_ID[rule_id]
    hits = [{"line": source.count("\n", 0, m.start()) + 1, "match": m.group(0)[:60]}
            for m in rule.regex().finditer(source)]
    return env(f"{rule_id}: {len(hits)} hit(s)" if hits else f"{rule_id}: clean",
               {"rule": rule_id, "language": rule.language, "severity": rule.severity,
                "hits": hits, "clean": not hits, "remediation": rule.remediation})


def _register_rule_tools() -> None:
    for rule in RULES:
        def check(source: str, _rid: str = rule.id) -> dict[str, Any]:
            return _check_rule(_rid, source)

        check.__name__ = f"rule_{rule.id}"
        tool(f"rule_{rule.id}", f"{rule.severity.upper()}: {rule.title} ({rule.language}).",
             tags=("review", "rule", rule.language))(check)


_register_rule_tools()


@tool("review_code", "Run every rule for a language over a source string.", tags=("review",))
def review_code(source: str, language: str = "python") -> dict[str, Any]:
    report = review.review(source, language)
    return env(f"{len(report['findings'])} finding(s), risk {report['risk_score']}", report)


@tool("remediate_code", "Patch every patchable finding and re-review the result.",
      tags=("review", "mutating"))
def remediate_code(source: str, language: str = "python", max_rules: int = 6) -> dict[str, Any]:
    result = review.review_and_patch(source, language, max_rules)
    return env(f"risk {result['risk_before']} -> {result['risk_after']} after "
               f"{len(result['patches'])} patch(es)", result,
               ok=result["risk_after"] < result["risk_before"])


@tool("patch_one_rule", "Apply one rule's patch and verify the defensive behaviour.",
      tags=("review", "mutating"))
def patch_one_rule(source: str, rule_id: str) -> dict[str, Any]:
    result = review.remediate(source, rule_id)
    return env(f"{rule_id}: applied={result['applied']} passed={result['passed']}",
               result, ok=result["passed"])


@tool("verify_patch", "Check a patched source against a rule's behavioural probe.",
      tags=("review", "validation"))
def verify_patch(patched: str, rule_id: str) -> dict[str, Any]:
    result = review.verify_patch(patched, rule_id)
    return env(f"{rule_id}: passed={result['passed']}", result, ok=result["passed"])


@tool("list_review_rules", "Every review rule with severity, language and remediation.",
      tags=("review",))
def list_review_rules(language: str = "") -> dict[str, Any]:
    rules = [r for r in RULES if not language or r.language == language]
    return env(f"{len(rules)} rule(s)",
               {"rules": [{"id": r.id, "language": r.language, "severity": r.severity,
                           "title": r.title, "patchable": bool(r.patch_pattern),
                           "remediation": r.remediation} for r in rules]})


@tool("review_known_answer", "Score the rules on known-vulnerable and benign fixtures.",
      tags=("review", "validation"))
def review_known_answer() -> dict[str, Any]:
    result = fixtures.known_answer_check()
    ok = result["all_detected"] and result["no_false_positives"]
    return env(f"detected all: {result['all_detected']}; false positives: "
               f"{not result['no_false_positives']}", result, ok=ok)


@tool("inspect_bytes", "Inspect an artifact from hex bytes: format, entropy, strings, hashes.",
      tags=("artifact",))
def inspect_bytes(data_hex: str, name: str = "artifact") -> dict[str, Any]:
    data = bytes.fromhex(data_hex)
    info = artifacts.inspect_bytes(data, name)
    return env(f"{name}: {info['magic']}, {info['size']} bytes, entropy {info['entropy']}", info)


@tool("inspect_local_file", "Inspect a local file inside the allowed roots (read-only).",
      tags=("artifact", "filesystem"))
def inspect_local_file(path: str) -> dict[str, Any]:
    info = artifacts.inspect_file(path)
    return env(f"{info['name']}: {info['magic']}, {info['size']} bytes", info)


@tool("artifact_signature_benchmark", "Build a signature and measure detection and FP rate.",
      tags=("artifact", "bench"))
def artifact_signature_benchmark(seed: int = 5) -> dict[str, Any]:
    result = artifacts.signature_benchmark(seed)
    return env(f"detection {result['detection_rate']}, FP {result['false_positive_rate']}",
               result, ok=result["false_positive_rate"] == 0.0)


@tool("artifact_similarity", "Structural similarity (n-gram Jaccard) between two hex blobs.",
      tags=("artifact",))
def artifact_similarity(a_hex: str, b_hex: str) -> dict[str, Any]:
    result = artifacts.structural_similarity(bytes.fromhex(a_hex), bytes.fromhex(b_hex))
    return env(f"jaccard {result['jaccard']}", result)


@tool("synthetic_artifact_corpus", "Generate the synthetic malicious/benign corpus (no real malware).",
      tags=("artifact", "fixtures"))
def synthetic_artifact_corpus(seed: int = 5) -> dict[str, Any]:
    corpus = artifacts.synthetic_corpus(seed)
    return env(f"{len(corpus['malicious'])} malicious and {len(corpus['benign'])} benign samples",
               {"marker": corpus["marker"], "note": corpus["note"],
                "malicious_sha256": [artifacts.sha256_bytes(b)[:16] for b in corpus["malicious"]],
                "benign_sha256": [artifacts.sha256_bytes(b)[:16] for b in corpus["benign"]]})


@tool("telemetry_seeded_pattern", "Detect the seeded cloud-telemetry pattern end to end.",
      tags=("telemetry", "detection"))
def telemetry_seeded_pattern(seed: int = 42) -> dict[str, Any]:
    result = telemetry.detect_seeded_pattern(seed)
    return env(f"pattern found: {result['pattern_found']} (precision {result['precision']}, "
               f"recall {result['recall']})", result, ok=result["pattern_found"])


@tool("telemetry_analyze", "Generate, normalise, correlate, detect and score one capture.",
      tags=("telemetry", "detection"))
def telemetry_analyze(seed: int = 42, n_benign: int = 90) -> dict[str, Any]:
    result = telemetry.analyze(seed=seed, n_benign=n_benign)
    return env(f"{len(result['findings'])} finding(s) over {result['session_count']} session(s)",
               result)


@tool("telemetry_normalize", "Normalise raw multi-source events into the common schema.",
      tags=("telemetry",))
def telemetry_normalize(raw_events_json: str) -> dict[str, Any]:
    raw = json.loads(raw_events_json)
    events = telemetry.normalize(raw)
    return env(f"normalised {len(events)} event(s)",
               {"schema": telemetry.SCHEMA_VERSION, "events": events[:50],
                "fields": list(telemetry.COMMON_FIELDS)})


@tool("telemetry_evidence", "Evidence chain for the first finding of a seeded capture.",
      tags=("telemetry", "evidence"))
def telemetry_evidence(seed: int = 42) -> dict[str, Any]:
    report = telemetry.analyze(seed=seed)
    finding = report["evidence_example"]
    if not finding:
        return env("no findings to cite", {}, ok=False)
    events = telemetry.normalize(telemetry.generate_capture(seed=seed)["events"])
    cited = [e for e in events if e["event_id"] in finding["evidence"]]
    return env(f"{finding['id']} cites {len(cited)} event(s)",
               {"finding": finding, "events": cited, "sessions": finding["sessions"]})


@tool("matrix_compare", "Classical matrix recovery versus the Cirq encoding, per seed/noise.",
      tags=("matrix", "bench"))
def matrix_compare(seeds_json: str = "[3,17]", noises_json: str = "[0.0,0.35]") -> dict[str, Any]:
    result = matrix.compare(seeds=json.loads(seeds_json), noises=json.loads(noises_json))
    return env(f"classical {result['classical_accuracy_mean']} vs cirq "
               f"{result['cirq_accuracy_mean']}", result)


@tool("matrix_recover", "Recover one noisy fixture with both arms and show the errors.",
      tags=("matrix",))
def matrix_recover(seed: int = 3, noise: float = 0.35) -> dict[str, Any]:
    fixture = matrix.make_fixture(seed=seed, noise=noise)
    classical = matrix.classical_recover(fixture)
    cirq_arm = matrix.cirq_recover(fixture)
    return env(f"classical {classical['accuracy']} vs cirq {cirq_arm['accuracy']}",
               {"fixture": {"seed": seed, "noise": noise, "truth": fixture["truth"]},
                "classical": {k: classical[k] for k in ("accuracy", "confident_wrong")},
                "cirq": {k: cirq_arm[k] for k in ("accuracy", "confident_wrong")},
                "identical": classical["recovered"] == cirq_arm["recovered"]})
