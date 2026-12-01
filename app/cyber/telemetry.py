"""Offline cloud-telemetry triage: normalize, correlate, detect, cite evidence.

Everything here works on synthetic captures generated locally with a known ground
truth. Three sources with different schemas (auth log, CloudTrail-like API log,
VPC-flow-like network log) are normalised into one schema so the seeded pattern -
which is deliberately split across sources - can be correlated.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Any

SCHEMA_VERSION = "qaccs-telemetry/1.0"
COMMON_FIELDS = ("event_id", "ts", "source", "src_ip", "principal", "action",
                 "resource", "bytes", "outcome", "session_hint")
ATTACK_IP = "203.0.113.7"
ATTACK_PRINCIPAL = "svc-reporting"
SENSITIVE_BUCKET = "prod-billing"


def _iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def generate_capture(seed: int = 42, n_benign: int = 90, inject: bool = True) -> dict[str, Any]:
    """Build a synthetic multi-source capture with ground truth labels."""
    rng = random.Random(seed)
    base = datetime(2026, 12, 1, 2, 40, tzinfo=timezone.utc)
    events: list[dict[str, Any]] = []
    truth: dict[str, bool] = {}

    def add(event_id: str, source: str, dt: datetime, **kw: Any) -> None:
        events.append({"event_id": event_id, "source": source, "raw_ts": _iso(dt), **kw})

    users = ["alice", "bob", "carol", "dave", "erin"]
    known_ips = [f"198.51.100.{i}" for i in range(10, 15)]
    # ------------------------------------------------------------------ benign
    for i in range(n_benign):
        dt = base + timedelta(seconds=rng.randint(0, 7200))
        user, ip = rng.choice(users), rng.choice(known_ips)
        eid = f"b-benign-{i:04d}"
        kind = rng.random()
        if kind < 0.45:
            add(eid, "auth", dt, user=user, src_ip=ip, event="ConsoleLogin",
                result="success" if rng.random() > 0.06 else "failure")
        elif kind < 0.8:
            add(eid, "api", dt, principal=user, src_ip=ip,
                action=rng.choice(["s3:GetObject", "s3:ListBucket", "ec2:DescribeInstances"]),
                resource=rng.choice(["reports-daily", "app-config", "logs-archive"]),
                outcome="success")
        else:
            add(eid, "flow", dt, src_ip=ip, dst_port=rng.choice([443, 443, 22]),
                bytes=rng.randint(400, 60_000), verdict="ACCEPT")
        truth[eid] = False

    # ------------------------------------------------------------------ pattern
    pattern: dict[str, Any] = {"injected": bool(inject), "events": [], "stages": []}
    if inject:
        t0 = base + timedelta(seconds=3600)
        s_id = "atk-assume"
        add(s_id, "auth", t0, user=ATTACK_PRINCIPAL, src_ip=ATTACK_IP,
            event="AssumeRole", result="success")
        truth[s_id] = True
        pattern["events"].append(s_id)
        pattern["stages"].append({"stage": "credential", "event": s_id,
                                  "note": "AssumeRole from an address never seen before"})
        for k in range(6):
            eid = f"atk-read-{k}"
            add(eid, "api", t0 + timedelta(seconds=20 + 8 * k), principal=ATTACK_PRINCIPAL,
                src_ip=ATTACK_IP, action="s3:GetObject", resource=SENSITIVE_BUCKET,
                outcome="success")
            truth[eid] = True
            pattern["events"].append(eid)
        flow_id = "atk-exfil"
        add(flow_id, "flow", t0 + timedelta(seconds=90), src_ip=ATTACK_IP, dst_port=443,
            bytes=48_000_000, verdict="ACCEPT")
        truth[flow_id] = True
        pattern["events"].append(flow_id)
        pattern["stages"].append({"stage": "exfiltration", "event": flow_id,
                                  "note": "48 MB egress right after the reads"})
        acl_id = "atk-acl"
        add(acl_id, "api", t0 + timedelta(seconds=140), principal=ATTACK_PRINCIPAL,
            src_ip=ATTACK_IP, action="s3:PutBucketAcl", resource=SENSITIVE_BUCKET,
            outcome="success")
        truth[acl_id] = True
        pattern["events"].append(acl_id)
        pattern["stages"].append({"stage": "exposure", "event": acl_id,
                                  "note": "bucket ACL changed after the reads"})
        for k in range(5):
            eid = f"atk-guess-{k}"
            add(eid, "auth", t0 + timedelta(seconds=200 + 3 * k), user="root",
                src_ip="203.0.113.9", event="ConsoleLogin", result="failure")
            truth[eid] = True
            pattern["events"].append(eid)
    return {"capture_id": f"capture-{seed}", "seed": seed, "events": events,
            "ground_truth": truth, "pattern": pattern,
            "sources": sorted({e["source"] for e in events}),
            "generated_at": _iso(datetime.now(timezone.utc))}


def normalize(raw_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Map each source's shape onto one common schema, keeping the source id."""
    out = []
    for ev in raw_events:
        src = ev["source"]
        rec: dict[str, Any] = {
            "event_id": ev["event_id"], "ts": ev["raw_ts"], "source": src,
            "src_ip": ev.get("src_ip", ""), "bytes": int(ev.get("bytes", 0) or 0),
            "session_hint": ev.get("session_hint", ""),
        }
        if src == "auth":
            rec.update(principal=ev.get("user", ""), action=ev.get("event", ""),
                       resource="console", outcome=ev.get("result", ""))
        elif src == "api":
            rec.update(principal=ev.get("principal", ""), action=ev.get("action", ""),
                       resource=ev.get("resource", ""), outcome=ev.get("outcome", ""))
        else:
            rec.update(principal="", action=f"egress:{ev.get('dst_port', '')}",
                       resource="network", outcome=ev.get("verdict", ""))
        out.append(rec)
    out.sort(key=lambda r: (r["ts"], r["event_id"]))
    return out


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def correlate(events: list[dict[str, Any]], window_s: int = 300) -> list[dict[str, Any]]:
    """Group normalised events into sessions by source address and time window."""
    sessions: list[dict[str, Any]] = []
    open_by_ip: dict[str, dict[str, Any]] = {}
    for ev in events:
        key = ev["src_ip"] or ev["principal"] or "unknown"
        session = open_by_ip.get(key)
        start = _parse(ev["ts"])
        if session is None or (start - _parse(session["last_ts"])).total_seconds() > window_s:
            session = {"session_id": f"sess-{len(sessions) + 1:04d}", "key": key,
                       "first_ts": ev["ts"], "last_ts": ev["ts"], "events": []}
            sessions.append(session)
            open_by_ip[key] = session
        session["events"].append(ev["event_id"])
        session["last_ts"] = ev["ts"]
    for s in sessions:
        s["count"] = len(s["events"])
        s["duration_s"] = int((_parse(s["last_ts"]) - _parse(s["first_ts"])).total_seconds())
    return sessions


def detect(events: list[dict[str, Any]], sessions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Four deterministic detections, each citing the events it relies on."""
    by_id = {e["event_id"]: e for e in events}
    sess_of = {eid: s["session_id"] for s in sessions for eid in s["events"]}
    findings: list[dict[str, Any]] = []

    reads: dict[tuple[str, str], list[str]] = {}
    for ev in events:
        if ev["action"] == "s3:GetObject":
            reads.setdefault((ev["src_ip"], ev["resource"]), []).append(ev["event_id"])
    for (ip, resource), ids in sorted(reads.items()):
        if len(ids) >= 3:
            findings.append({
                "id": f"F-read-burst-{ip}-{resource}",
                "title": f"Read burst on {resource} from {ip}",
                "severity": "high", "technique": "collection",
                "evidence": ids[:10], "sessions": sorted({sess_of[i] for i in ids}),
                "detail": f"{len(ids)} GetObject calls on one bucket from one address",
                "detected_at": by_id[ids[0]]["ts"]})

    for ev in events:
        if ev["action"] == "s3:PutBucketAcl":
            findings.append({
                "id": f"F-acl-{ev['event_id']}", "title": "Bucket ACL changed",
                "severity": "critical", "technique": "impact",
                "evidence": [ev["event_id"]], "sessions": [sess_of[ev["event_id"]]],
                "detail": f"{ev['principal']} changed the ACL on {ev['resource']}",
                "detected_at": ev["ts"]})

    for ev in events:
        if ev["source"] == "flow" and ev["bytes"] >= 10_000_000:
            findings.append({
                "id": f"F-egress-{ev['event_id']}", "title": "Large egress transfer",
                "severity": "high", "technique": "exfiltration",
                "evidence": [ev["event_id"]], "sessions": [sess_of[ev["event_id"]]],
                "detail": f"{ev['bytes']} bytes out to port {ev['action'].split(':')[-1]}",
                "detected_at": ev["ts"]})

    failures: dict[str, list[str]] = {}
    for ev in events:
        if ev["source"] == "auth" and ev["outcome"] == "failure":
            failures.setdefault(ev["src_ip"], []).append(ev["event_id"])
    for ip, ids in sorted(failures.items()):
        if len(ids) >= 4:
            success = [e["event_id"] for e in events
                       if e["src_ip"] == ip and e["outcome"] == "success"]
            findings.append({
                "id": f"F-auth-spray-{ip}", "title": f"Authentication spray from {ip}",
                "severity": "high", "technique": "credential-access",
                "evidence": ids[:10], "sessions": sorted({sess_of[i] for i in ids}),
                "detail": f"{len(ids)} failed logins, {len(success)} later successes",
                "detected_at": by_id[ids[0]]["ts"]})
    for f in findings:
        f["evidence"] = sorted(set(f["evidence"]))
        f["sessions"] = sorted(set(f["sessions"]))
    findings.sort(key=lambda f: f["detected_at"])
    return findings


def score(findings: list[dict[str, Any]], sessions: list[dict[str, Any]],
          truth: dict[str, bool]) -> dict[str, Any]:
    """Session-level precision/recall against the injected ground truth."""
    attack_sessions = {s["session_id"] for s in sessions
                       if any(truth.get(e, False) for e in s["events"])}
    flagged = {sid for f in findings for sid in f["sessions"]}
    tp = flagged & attack_sessions
    fp = flagged - attack_sessions
    fn = attack_sessions - flagged
    precision = len(tp) / len(flagged) if flagged else 0.0
    recall = len(tp) / len(attack_sessions) if attack_sessions else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {"attack_sessions": sorted(attack_sessions), "flagged_sessions": sorted(flagged),
            "true_positive": sorted(tp), "false_positive": sorted(fp),
            "false_negative": sorted(fn), "precision": round(precision, 6),
            "recall": round(recall, 6), "f1": round(f1, 6)}


def analyze(seed: int = 42, n_benign: int = 90, inject: bool = True) -> dict[str, Any]:
    """Generate, normalise, correlate, detect and score in one pass."""
    capture = generate_capture(seed=seed, n_benign=n_benign, inject=inject)
    events = normalize(capture["events"])
    sessions = correlate(events)
    findings = detect(events, sessions)
    result = score(findings, sessions, capture["ground_truth"])
    return {"schema": SCHEMA_VERSION, "capture_id": capture["capture_id"], "seed": seed,
            "injected": inject, "event_count": len(events), "session_count": len(sessions),
            "findings": findings, "score": result, "pattern": capture["pattern"],
            "sources": capture["sources"],
            "evidence_example": findings[0] if findings else None}


def detect_seeded_pattern(seed: int = 42) -> dict[str, Any]:
    """End-to-end demonstration: the seeded cloud-telemetry pattern must be found."""
    report = analyze(seed=seed)
    found = [f for f in report["findings"] if f["technique"] in {"exfiltration", "impact"}]
    return {"capture_id": report["capture_id"], "seed": seed,
            "event_count": report["event_count"], "session_count": report["session_count"],
            "findings": len(report["findings"]),
            "critical_or_high": [f["id"] for f in report["findings"]
                                 if f["severity"] in {"critical", "high"}],
            "seeded_stages_found": [f["id"] for f in found],
            "precision": report["score"]["precision"], "recall": report["score"]["recall"],
            "f1": report["score"]["f1"],
            "pattern_found": bool(found) and report["score"]["recall"] >= 0.99,
            "evidence": report["evidence_example"],
            "false_positives": report["score"]["false_positive"]}


