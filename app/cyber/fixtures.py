"""Known-answer and held-out fixtures for code review.

`VULNERABLE` fixtures must be detected; `BENIGN` fixtures must stay clean. The
benign set is the false-positive control.
"""
from __future__ import annotations

from typing import Any

from .review import review

VULNERABLE: dict[str, str] = {
    "python": (
        "import os, pickle, subprocess, hashlib, random, requests, yaml, tempfile\n\n"
        "def handle(user_input):\n"
        "    data = eval(user_input)\n"
        "    exec(user_input)\n"
        "    blob = pickle.loads(user_input)\n"
        "    cfg = yaml.load(user_input)\n"
        "    subprocess.run('ls ' + user_input, shell=True)\n"
        "    os.system('id ' + user_input)\n"
        "    digest = hashlib.md5(user_input.encode()).hexdigest()\n"
        "    token = random.random()\n"
        "    r = requests.get('https://example.invalid/api')\n"
        "    cur.execute(f\"SELECT * FROM users WHERE name = '{user_input}'\")\n"
        "    assert user_input.is_admin\n"
        "    tmp = tempfile.mktemp()\n"
        "    requests.get('https://example.invalid', verify=False)\n"
        "    return data, blob, cfg, digest, token, r, tmp\n"
    ),
    "rust": (
        "#![allow(unsafe_code)]\n"
        "use std::process::Command;\n\n"
        "pub fn run(input: &str) -> String {\n"
        "    let secret = \"hardcoded-token-value\";\n"
        "    let bytes = unsafe { std::mem::transmute::<u32, [u8; 4]>(7u32) };\n"
        "    let out = Command::new(\"sh\").arg(input).output().unwrap();\n"
        "    format!(\"{:?}{}{}\", bytes, secret, out.status)\n"
        "}\n"
    ),
    "javascript": (
        "const cp = require('child_process');\n"
        "const http = require('http');\n"
        "const jwt = require('jsonwebtoken');\n\n"
        "const apiToken = 'abcdef1234567890';\n"
        "function render(el, payload) {\n"
        "  el.innerHTML = payload.html;\n"
        "  document.write(payload.html);\n"
        "  const code = eval(payload.code);\n"
        "  const fn = new Function('return ' + payload.code);\n"
        "  cp.exec('ls ' + payload.dir);\n"
        "  const sessionToken = Math.random() + payload.id;\n"
        "  const claims = jwt.decode(payload.jwt);\n"
        "  http.get(payload.url);\n"
        "  return code, fn, sessionToken, claims, apiToken;\n"
        "}\n"
    ),
}

BENIGN: dict[str, str] = {
    "python": (
        "import ast, json, secrets, subprocess\n\n"
        "def handle(raw):\n"
        "    data = ast.literal_eval(raw)\n"
        "    token = secrets.token_urlsafe(32)\n"
        "    out = subprocess.run(['ls', '-l'], capture_output=True, check=True)\n"
        "    return json.dumps({'data': data, 'token': token, 'lines': out.stdout.decode()})\n"
    ),
    "rust": (
        "use std::env;\n\n"
        "pub fn read_secret() -> Result<String, env::VarError> {\n"
        "    env::var(\"APP_SECRET\")\n"
        "}\n\n"
        "pub fn parse(input: &str) -> Result<i64, std::num::ParseIntError> {\n"
        "    input.trim().parse::<i64>()\n"
        "}\n"
    ),
    "javascript": (
        "const crypto = require('node:crypto');\n"
        "function render(el, payload) {\n"
        "  el.textContent = payload.text;\n"
        "  const sessionToken = crypto.randomUUID();\n"
        "  return { sessionToken, text: payload.text };\n"
        "}\n"
    ),
}


def known_answer_check() -> dict[str, Any]:
    """Score detection on the vulnerable set and false positives on the benign set."""
    rows = []
    for language in ("python", "rust", "javascript"):
        bad = review(VULNERABLE[language], language)
        good = review(BENIGN[language], language)
        rows.append({"language": language,
                     "vulnerable_findings": len(bad["findings"]),
                     "vulnerable_rules": sorted({f["rule"] for f in bad["findings"]}),
                     "benign_findings": len(good["findings"]),
                     "benign_rules": sorted({f["rule"] for f in good["findings"]}),
                     "detected": len(bad["findings"]) > 0,
                     "false_positive": len(good["findings"]) > 0})
    return {"rows": rows,
            "all_detected": all(r["detected"] for r in rows),
            "no_false_positives": all(not r["false_positive"] for r in rows),
            "held_out_note": "the benign fixtures are never used to tune the rules"}
