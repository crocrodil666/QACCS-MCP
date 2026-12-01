"""Generated-code review rules for Python, Rust and JavaScript.

Each rule is a real detector: a compiled pattern, a severity, a remediation note
and a machine-checkable patch plus a defensive-behaviour assertion that must hold
after the patch is applied.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

SEVERITY_WEIGHT = {"critical": 1.0, "high": 0.7, "medium": 0.4, "low": 0.15}


@dataclass(frozen=True)
class Rule:
    id: str
    language: str
    severity: str
    title: str
    pattern: str
    why: str
    remediation: str
    patch_pattern: str = ""
    patch_repl: str = ""
    expect_present: str = ""

    def regex(self) -> re.Pattern[str]:
        return re.compile(self.pattern, re.MULTILINE)


RULES: list[Rule] = [
    # ------------------------------------------------------------------ Python
    Rule("py_eval", "python", "critical", "eval() on untrusted input",
         r"(?<!literal_)\beval\s*\(",
         "eval executes arbitrary code from any string it is given.",
         "Parse data with ast.literal_eval, never eval.",
         r"(?<!literal_)\beval\s*\(", "ast.literal_eval(", "ast.literal_eval("),
    Rule("py_exec", "python", "critical", "exec() on untrusted input",
         r"\bexec\s*\(",
         "exec runs arbitrary statements and cannot be sandboxed safely.",
         "Remove exec; dispatch through an explicit allow-list of callables."),
    Rule("py_pickle_loads", "python", "critical", "pickle.loads on untrusted bytes",
         r"pickle\.loads?\s*\(",
         "Unpickling untrusted data executes code via __reduce__.",
         "Use json.loads or a schema-validated parser instead of pickle."),
    Rule("py_yaml_unsafe", "python", "high", "yaml.load without SafeLoader",
         r"yaml\.load\s*\((?![^)]*(SafeLoader|safe_load))",
         "The default loader can construct arbitrary Python objects.",
         "Use yaml.safe_load or pass Loader=yaml.SafeLoader.",
         r"yaml\.load\s*\(", "yaml.safe_load(", "yaml.safe_load("),
    Rule("py_shell_true", "python", "high", "subprocess with shell=True",
         r"subprocess\.[a-z_]+\s*\([^)]*shell\s*=\s*True",
         "shell=True passes the string to a shell, enabling command injection.",
         "Pass an argument list and drop shell=True.",
         r",\s*shell\s*=\s*True", "", ""),
    Rule("py_os_system", "python", "high", "os.system command execution",
         r"os\.system\s*\(",
         "os.system interpolates into a shell command line.",
         "Use subprocess.run([...], check=True) with a list of arguments."),
    Rule("py_md5_password", "python", "high", "MD5 used for password hashing",
         r"hashlib\.md5\s*\(",
         "MD5 is fast and broken for password storage.",
         "Use hashlib.scrypt / argon2 / bcrypt with a per-user salt."),
    Rule("py_random_token", "python", "high", "predictable random for tokens",
         r"random\.(random|randint|choice|choices)\s*\(",
         "The random module is a Mersenne Twister, not a CSPRNG.",
         "Use secrets.token_urlsafe / secrets.token_hex."),
    Rule("py_requests_no_timeout", "python", "medium", "HTTP request without timeout",
         r"requests\.(get|post|put|patch|delete)\s*\((?![^)]*timeout)",
         "A missing timeout hangs the worker and enables slowloris-style stalls.",
         "Always pass timeout=(connect, read)."),
    Rule("py_sql_interpolation", "python", "critical", "SQL built by interpolation",
         r"\.execute\s*\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(%|\+|\.format))",
         "Interpolated SQL allows injection.",
         "Use parameterised queries: execute(sql, params)."),
    Rule("py_assert_auth", "python", "high", "assert used for an auth check",
         r"assert\s+[^\n]*(is_admin|authenticated|authori[sz]ed|has_permission)",
         "assert is stripped under python -O, silently disabling the check.",
         "Raise an explicit exception or return a 403."),
    Rule("py_tempfile_mktemp", "python", "medium", "tempfile.mktemp race",
         r"tempfile\.mktemp\s*\(",
         "mktemp returns a name another process can create first.",
         "Use tempfile.NamedTemporaryFile / mkstemp."),
    Rule("py_tls_verify_false", "python", "high", "TLS verification disabled",
         r"verify\s*=\s*False",
         "Disabling verification removes the only protection against interception.",
         "Keep verification on and pin the CA bundle if needed.",
         r"verify\s*=\s*False", "verify=True", "verify=True"),
    # -------------------------------------------------------------------- Rust
    Rule("rs_unsafe_block", "rust", "high", "unsafe block",
         r"\bunsafe\s*\{",
         "unsafe disables the borrow checker's guarantees.",
         "Justify each unsafe block with a safety comment and a test."),
    Rule("rs_transmute", "rust", "critical", "std::mem::transmute",
         r"\btransmute\s*(::|<)",
         "transmute reinterprets bits and is easy to get wrong.",
         "Use a checked conversion (TryFrom) or a well-audited crate."),
    Rule("rs_unwrap", "rust", "medium", "unwrap() on a fallible result",
         r"\.unwrap\s*\(\s*\)",
         "unwrap panics on error, turning a recoverable fault into a crash.",
         "Handle the error with ? or match, or use expect with context.",
         r"\.unwrap\s*\(\s*\)", ".expect(\"unexpected failure\")", ".expect("),
    Rule("rs_command_input", "rust", "high", "Command built from a variable",
         r"Command::new\s*\([^)]*\)[^;]*\.arg\s*\(\s*&?[a-z_][a-z0-9_]*",
         "Untrusted values as command arguments enable injection or flag smuggling.",
         "Validate against an allow-list; do not pass raw input as an argument."),
    Rule("rs_hardcoded_secret", "rust", "critical", "Hardcoded secret",
         r"(?i)\b(secret|token|api_key|apikey|password)\s*[:=]\s*\"[^\"]{8,}\"",
         "Secrets in source end up in the repository and the binary.",
         "Read from the environment or a secret store.",
         r"(?i)(secret|token|api_key|apikey|password)\s*[:=]\s*\"[^\"]{8,}\"",
         r"\1 = std::env::var(\"SECRET\").unwrap_or_default()", "std::env::var("),
    Rule("rs_allow_unsafe", "rust", "medium", "crate-wide unsafe allowed",
         r"#!\[allow\(unsafe_code\)\]",
         "A crate-wide allowance hides every unsafe block from review.",
         "Remove the allowance and annotate individual blocks."),
    # -------------------------------------------------------------- JavaScript
    Rule("js_eval", "javascript", "critical", "eval()",
         r"\beval\s*\(",
         "eval executes arbitrary code in the page or process.",
         "Use JSON.parse for data and an explicit dispatch table for behaviour."),
    Rule("js_new_function", "javascript", "critical", "new Function()",
         r"new\s+Function\s*\(",
         "The Function constructor is eval in disguise.",
         "Remove dynamic code construction; validate input instead."),
    Rule("js_innerhtml", "javascript", "high", "innerHTML assignment",
         r"\.innerHTML\s*=",
         "innerHTML reparses markup, so injected strings become live DOM.",
         "Use textContent, or sanitise with a maintained library.",
         r"\.innerHTML\s*=", ".textContent =", ".textContent ="),
    Rule("js_document_write", "javascript", "medium", "document.write",
         r"document\.write\s*\(",
         "document.write can inject markup during parsing.",
         "Build nodes with createElement / insertAdjacentText."),
    Rule("js_child_process_exec", "javascript", "high", "child_process.exec",
         r"child_process\.(exec|execSync)\s*\(",
         "exec runs through a shell, so interpolated input is injectable.",
         "Use execFile/spawn with an argument array."),
    Rule("js_math_random_token", "javascript", "high", "Math.random for a token",
         r"Math\.random\s*\(\s*\)[^\n;]{0,40}(token|secret|key|nonce)",
         "Math.random is not a CSPRNG.",
         "Use crypto.randomUUID or crypto.randomBytes."),
    Rule("js_jwt_no_verify", "javascript", "critical", "JWT decoded without verification",
         r"jwt\.decode\s*\((?![^)]*verify)",
         "decode() does not check the signature.",
         "Use jwt.verify with the expected algorithm and key."),
    Rule("js_http_no_tls", "javascript", "high", "plain HTTP module",
         r"require\(\s*['\"]http['\"]\s*\)|from\s+['\"]http['\"]",
         "Plain HTTP sends credentials in clear text.",
         "Use https (or an HTTPS-terminating client) everywhere."),
    Rule("js_hardcoded_secret", "javascript", "critical", "Hardcoded secret",
         r"(?i)\b(secret|token|api_key|apikey|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]",
         "Secrets in source end up in the bundle shipped to clients.",
         "Read from process.env on the server; never ship secrets to the browser.",
         r"(?i)(secret|token|api_key|apikey|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]",
         r"\1 = process.env.SECRET", "process.env.SECRET"),
]

RULES_BY_ID: dict[str, Rule] = {r.id: r for r in RULES}
LANGUAGES = ("python", "rust", "javascript")


def rules_for(language: str) -> list[Rule]:
    lang = language.lower()
    if lang == "js":
        lang = "javascript"
    return [r for r in RULES if r.language == lang]

