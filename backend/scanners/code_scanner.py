from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass

from models import Severity, Vulnerability

MAX_FINDINGS = 25

LANGUAGE_ALIASES = {
    "ts": "typescript",
    "tsx": "typescript",
    "js": "javascript",
    "jsx": "javascript",
    "mjs": "javascript",
    "py": "python",
    "rb": "ruby",
    "rs": "rust",
    "cs": "csharp",
    "c#": "csharp",
    "golang": "go",
    "sh": "shell",
}

PLACEHOLDER_RE = re.compile(
    r"(?i)(your[-_ ]|example|placeholder|redacted|dummy|changeme|xxxx|<[a-z][a-z-]*>|\.\.\.)"
)


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    pattern: re.Pattern[str]
    severity: Severity
    title: str
    category: str
    explanation: str
    remediation: str


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="SEC-STRIPE-LIVE",
        pattern=re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{12,}"),
        severity="critical",
        title="Hardcoded Stripe live secret key",
        category="Exposed secret",
        explanation=(
            "A live Stripe key is written directly in the code. Anyone who can see this "
            "file, a screenshot, or your git history can charge cards, issue refunds, or "
            "read customer payment data."
        ),
        remediation=(
            "Rotate the key in the Stripe dashboard immediately, then load it from a "
            "server-only environment variable such as STRIPE_SECRET_KEY. Never expose it "
            "to the browser."
        ),
    ),
    SecretRule(
        rule_id="SEC-STRIPE-TEST",
        pattern=re.compile(r"\b(?:sk|rk)_test_[0-9A-Za-z]{12,}"),
        severity="medium",
        title="Hardcoded Stripe test key",
        category="Exposed secret",
        explanation=(
            "A Stripe test key is committed in the source. Test keys are less dangerous, "
            "but they still prove that credentials are being hardcoded, and the same habit "
            "will eventually leak a live key."
        ),
        remediation=(
            "Move the test key into a .env file that is gitignored and read it through an "
            "environment variable."
        ),
    ),
    SecretRule(
        rule_id="SEC-OPENAI",
        pattern=re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}"),
        severity="critical",
        title="Hardcoded OpenAI API key",
        category="Exposed secret",
        explanation=(
            "An OpenAI API key is embedded in the code. If it leaks, someone else can run "
            "up your bill, use your quota, or access fine-tuned models tied to your account."
        ),
        remediation=(
            "Revoke the key at platform.openai.com, create a new one, and store it in a "
            "server-only environment variable such as OPENAI_API_KEY. Proxy AI calls through "
            "your backend rather than calling OpenAI from the browser."
        ),
    ),
    SecretRule(
        rule_id="SEC-SUPABASE-PAT",
        pattern=re.compile(r"\bsbp_[a-f0-9]{40}\b"),
        severity="critical",
        title="Hardcoded Supabase access token",
        category="Exposed secret",
        explanation=(
            "A Supabase personal access token can manage projects, databases, and settings. "
            "Hardcoding it hands account-level control to anyone who finds it."
        ),
        remediation=(
            "Revoke the token in Supabase account settings and use a scoped, server-side "
            "environment variable for any automation."
        ),
    ),
    SecretRule(
        rule_id="SEC-SUPABASE-SERVICE",
        pattern=re.compile(
            r"\beyJ[A-Za-z0-9_\-]{12,}\.eyJ[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{10,}"
        ),
        severity="critical",
        title="Supabase service_role key exposed",
        category="Exposed secret",
        explanation=(
            "This JWT carries the Supabase service_role claim, which bypasses row-level "
            "security. In client-visible code it allows full read and write access to your "
            "database."
        ),
        remediation=(
            "Rotate the JWT secret in Supabase, keep the service_role key strictly on the "
            "server, and use the anon key plus row-level security in the browser."
        ),
    ),
    SecretRule(
        rule_id="SEC-AWS",
        pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        severity="critical",
        title="Hardcoded AWS access key",
        category="Exposed secret",
        explanation=(
            "An AWS access key ID is committed in the code. Paired with a secret key it can "
            "be used to create resources, read storage, and run up your bill."
        ),
        remediation=(
            "Deactivate the key in IAM, rotate it, and use short-lived credentials or a "
            "secrets manager instead of literals in source."
        ),
    ),
)

SQL_RE = re.compile(
    r"(?i)\b(?:SELECT\b.{0,140}?\bFROM\b|INSERT\s+INTO\b|UPDATE\s+[\w\"`\[\].]+\s+SET\b|"
    r"DELETE\s+FROM\b|DROP\s+TABLE\b|ALTER\s+TABLE\b)"
)

AUTH_TOKEN_RE = re.compile(
    r"("
    r"get_current_user|current_user|requireAuth|require_auth|requireLogin|isAuthenticated|"
    r"is_authenticated|passport\.authenticate|verifyToken|verify_token|verifyJwt|jwt\.verify|"
    r"getServerSession|getSession|withAuth|withApiAuth|ensureLoggedIn|login_required|"
    r"@PreAuthorize|Security\s*\(|checkAuth|requireUser|session\.user|req\.user|\bauth\s*\(\s*\)"
    r")",
    re.IGNORECASE,
)

PY_ROUTE_RE = re.compile(
    r"^\s*@(?:\w+\.)?(get|post|put|patch|delete|route)\(\s*[\"']([^\"']+)[\"']", re.IGNORECASE
)
JS_ROUTE_RE = re.compile(
    r"\b(?:app|router|server|api)\.(get|post|put|patch|delete|all)\(\s*[\"'`]([^\"'`]+)",
    re.IGNORECASE,
)
NEXT_HANDLER_RE = re.compile(r"\bexport\s+(?:async\s+function|const|function)\s+(GET|POST|PUT|PATCH|DELETE)\b")

SENSITIVE_PATH_RE = re.compile(
    r"(admin|internal|private|billing|payment|checkout|refund|account|users?|teams?|org|"
    r"keys?|secrets?|settings?|delete|export|invite|dashboard|profile|orders?)",
    re.IGNORECASE,
)
PUBLIC_PATH_RE = re.compile(
    r"(health|status|ping|login|signin|sign-in|signup|register|oauth|callback|webhook|"
    r"public|docs|openapi|favicon|robots|sitemap|assets|static|images)",
    re.IGNORECASE,
)

PUBLIC_ENV_RE = re.compile(
    r"\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|API_KEY|TOKEN|PASSWORD)\b"
)


def _snippet(line: str, limit: int = 190) -> str:
    text = line.strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def _mask_token(token: str) -> str:
    if len(token) <= 14:
        return "••••••"
    return f"{token[:6]}••••{token[-4:]}"


def _jwt_role(token: str) -> str:
    try:
        payload = token.split(".")[1]
        padding = "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload + padding))
        return str(data.get("role", ""))
    except Exception:
        return ""


def detect_language(code: str) -> str:
    lowered = code.lower()
    if "<?php" in code:
        return "php"
    if "using system" in lowered or re.search(r"\bnamespace\s+\w+\s*\{", code):
        return "csharp"
    if "package main" in lowered or re.search(r"\bfunc\s+\w+\s*\(", code):
        return "go"
    if "fn main" in lowered or "let mut " in lowered:
        return "rust"
    if re.search(r"\b(public|private)\s+(static\s+)?class\b", code):
        return "java"
    if "from fastapi" in lowered or "from flask" in lowered or re.search(r"^\s*def\s+\w+\s*\(", code, re.M):
        return "python"
    if re.search(r"\b(interface|type)\s+\w+\s*[={]", code) or "next/" in lowered or ": string" in code or ": number" in code:
        return "typescript"
    if re.search(r"\b(import|export)\s", code) or "=>" in code or "const " in code:
        return "javascript"
    if re.search(r"\bclass\s+\w+\s*<", code) or "<?php" in lowered:
        return "php"
    if re.search(r"\bSELECT\b.+\bFROM\b", code, re.IGNORECASE | re.DOTALL):
        return "sql"
    return "unknown"


def normalize_language(language: str, code: str) -> str:
    requested = (language or "auto").lower()
    if requested in {"auto", "unknown", ""}:
        return detect_language(code)
    return LANGUAGE_ALIASES.get(requested, requested)


def _add(
    findings: list[Vulnerability],
    seen: set[tuple[str, int | None]],
    rule_id: str,
    title: str,
    severity: Severity,
    category: str,
    cwe: str,
    owasp: str,
    line: int | None,
    evidence: str | None,
    explanation: str,
    remediation: str,
) -> None:
    key = (rule_id, line)
    if key in seen:
        return
    seen.add(key)
    findings.append(
        Vulnerability(
            rule_id=rule_id,
            title=title,
            severity=severity,
            category=category,
            cwe=cwe,
            owasp=owasp,
            line=line,
            evidence=evidence,
            explanation=explanation,
            remediation=remediation,
        )
    )


def _scan_secrets(lines: list[str], findings: list[Vulnerability], seen: set[tuple[str, int | None]]) -> None:
    per_rule = {rule.rule_id: 0 for rule in SECRET_RULES}
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        for rule in SECRET_RULES:
            if per_rule.get(rule.rule_id, 0) >= 3:
                continue
            match = rule.pattern.search(line)
            if not match:
                continue
            token = match.group(0)
            if PLACEHOLDER_RE.search(token):
                continue
            if rule.rule_id == "SEC-SUPABASE-SERVICE" and "service_role" not in _jwt_role(token):
                continue
            per_rule[rule.rule_id] = per_rule.get(rule.rule_id, 0) + 1
            masked = line.replace(token, _mask_token(token))
            _add(
                findings,
                seen,
                rule.rule_id,
                rule.title,
                rule.severity,
                rule.category,
                "CWE-798",
                "A07:2021",
                line_number,
                _snippet(masked),
                rule.explanation,
                rule.remediation,
            )
            break


def _has_sql_interpolation(line: str, language: str) -> bool:
    if re.search(r"\b(?:f|rf|fr)\s*[\"']", line):
        return True
    if "${" in line:
        return True
    if re.search(r"[\"'`]\s*\+|\+\s*[\"'`]", line):
        return True
    if ".format(" in line:
        return True
    if "#{" in line:
        return True
    if re.search(r'\$"[^"\n]*\{', line):
        return True
    if language == "php" and re.search(r'"[^"]*\$[A-Za-z_]\w*', line):
        return True
    if re.search(r"\bSprintf\s*\(", line):
        return True
    if re.search(r"[\"']\s*%\s*[\(\w]", line):
        return True
    return False


def _scan_sql_injection(
    lines: list[str], language: str, findings: list[Vulnerability], seen: set[tuple[str, int | None]]
) -> None:
    hits = 0
    for line_number, line in enumerate(lines, start=1):
        if hits >= 6:
            return
        if not SQL_RE.search(line) or not _has_sql_interpolation(line, language):
            continue
        hits += 1
        _add(
            findings,
            seen,
            "SQL-STRING-BUILD",
            "SQL query built by string concatenation",
            "high",
            "SQL injection",
            "CWE-89",
            "A03:2021",
            line_number,
            _snippet(line),
            (
                "The database query is assembled by gluing values or user input directly "
                "into the SQL text. An attacker can change the query itself instead of just "
                "providing a value, which can expose or destroy your whole database."
            ),
            (
                "Use parameterized queries, for example cursor.execute(\"SELECT ... WHERE id = %s\", (user_id,)) "
                "in Python or db.query(\"SELECT ... WHERE id = $1\", [userId]) in Node. Better still, "
                "use your ORM's query builder."
            ),
        )


def _scan_injection_and_config(
    lines: list[str], findings: list[Vulnerability], seen: set[tuple[str, int | None]]
) -> None:
    for line_number, line in enumerate(lines, start=1):
        if "dangerouslySetInnerHTML" in line:
            _add(
                findings,
                seen,
                "XSS-RAW-HTML",
                "Raw HTML injected with dangerouslySetInnerHTML",
                "high",
                "Cross-site scripting",
                "CWE-79",
                "A03:2021",
                line_number,
                _snippet(line),
                (
                    "React is told to insert a raw HTML string into the page. If any part of "
                    "that string comes from a user, an API, or an AI model, a malicious tag or "
                    "script runs in your visitors' browsers."
                ),
                (
                    "Render the value as text, or sanitize it with a maintained library such as "
                    "DOMPurify before passing it to dangerouslySetInnerHTML. Better to avoid raw "
                    "HTML injection entirely."
                ),
            )

        if re.search(r"\.innerHTML\s*=", line) and "dangerouslySetInnerHTML" not in line:
            _add(
                findings,
                seen,
                "XSS-INNERHTML",
                "Untrusted HTML written directly to innerHTML",
                "medium",
                "Cross-site scripting",
                "CWE-79",
                "A03:2021",
                line_number,
                _snippet(line),
                (
                    "Writing an HTML string into an element with innerHTML turns any markup "
                    "inside that string into live DOM, including event handlers and scripts."
                ),
                (
                    "Use textContent for plain text, or sanitize untrusted HTML with DOMPurify "
                    "before writing it to innerHTML."
                ),
            )

        if re.search(r"(?<![\w.])eval\s*\(|new\s+Function\s*\(", line):
            _add(
                findings,
                seen,
                "CODE-EVAL",
                "Dynamic code execution with eval/Function",
                "high",
                "Code injection",
                "CWE-95",
                "A03:2021",
                line_number,
                _snippet(line),
                (
                    "eval and new Function execute strings as code. If the string can be shaped "
                    "by a user or by model output, an attacker can run their own JavaScript with "
                    "your app's permissions."
                ),
                (
                    "Replace dynamic evaluation with a fixed allow-list of operations, a parser, "
                    "or a lookup map from names to functions."
                ),
            )

        if re.search(r"\bos\.system\s*\(|\bshell\s*=\s*True\b", line):
            _add(
                findings,
                seen,
                "CMD-SHELL",
                "Shell command built from dynamic input",
                "high",
                "Command injection",
                "CWE-78",
                "A03:2021",
                line_number,
                _snippet(line),
                (
                    "A shell is being invoked, and shell strings interpret metacharacters. If "
                    "any part of the command includes user input, an attacker can append their "
                    "own command."
                ),
                (
                    "Call the program directly with an argument list (for example "
                    "subprocess.run([\"git\", \"status\"], shell=False)) and validate every value "
                    "that comes from a user."
                ),
            )

        if re.search(r"\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b", line):
            _add(
                findings,
                seen,
                "TLS-VERIFY-OFF",
                "TLS certificate verification disabled",
                "medium",
                "Transport security",
                "CWE-295",
                "A02:2021",
                line_number,
                _snippet(line),
                (
                    "Certificate verification is switched off, so encrypted traffic can be "
                    "intercepted without detection. An attacker on the network can impersonate "
                    "the service."
                ),
                (
                    "Remove the bypass and fix the underlying certificate or trust store. If a "
                    "corporate proxy is the cause, install its CA certificate instead of disabling "
                    "verification."
                ),
            )

        if re.search(r"allow_origins\s*=\s*\[\s*[\"']\*[\"']|origin\s*:\s*[\"']\*[\"']", line):
            _add(
                findings,
                seen,
                "CORS-WILDCARD",
                "CORS policy allows any origin",
                "medium",
                "Access control",
                "CWE-942",
                "A05:2021",
                line_number,
                _snippet(line),
                (
                    "Any website is allowed to call this API. Combined with cookies or weak "
                    "tokens, a malicious page can make requests on behalf of a signed-in user."
                ),
                (
                    "List your real frontend origins explicitly and only allow credentials from "
                    "those origins."
                ),
            )

        public_env = PUBLIC_ENV_RE.search(line)
        if public_env and not re.search(r"(ANON|PUBLISHABLE|SITE)_?KEY", public_env.group(0)):
            _add(
                findings,
                seen,
                "PUBLIC-ENV-SECRET",
                "Secret-looking value exposed through a public env var",
                "high",
                "Exposed secret",
                "CWE-200",
                "A01:2021",
                line_number,
                _snippet(line),
                (
                    "Variables prefixed NEXT_PUBLIC_, VITE_, or REACT_APP_ are bundled into the "
                    "JavaScript sent to every visitor. A secret stored there is not a secret."
                ),
                (
                    "Move the secret to a server-only variable (no public prefix) and call it from "
                    "a backend route or server action."
                ),
            )


def _has_auth_token(text: str) -> bool:
    return bool(AUTH_TOKEN_RE.search(text))


def _auth_window(lines: list[str], index: int, size: int = 12) -> bool:
    return _has_auth_token("\n".join(lines[index : index + size + 1]))


def _has_global_auth(lines: list[str], index: int) -> bool:
    prefix = "\n".join(lines[:index])
    if re.search(r"(app|router)\.use\([^;\n]*auth", prefix, re.IGNORECASE):
        return True
    if re.search(r"dependencies\s*=\s*\[[^\]]*(auth|user|token|verify)", prefix, re.IGNORECASE):
        return True
    return False


def _is_sensitive(path: str, method: str) -> bool:
    if PUBLIC_PATH_RE.search(path):
        return False
    return bool(SENSITIVE_PATH_RE.search(path)) or method.lower() in {"post", "put", "patch", "delete"}


def _scan_auth(
    lines: list[str], findings: list[Vulnerability], seen: set[tuple[str, int | None]]
) -> None:
    added = 0
    for index, line in enumerate(lines):
        if added >= 5:
            return

        py_match = PY_ROUTE_RE.search(line)
        if py_match:
            decorator_method, path = py_match.group(1), py_match.group(2)
            method = "get"
            if decorator_method.lower() == "route":
                methods = re.findall(r"methods\s*=\s*\[([^\]]+)\]", line, re.IGNORECASE)
                if methods and re.search(r"(post|put|patch|delete)", methods[0], re.IGNORECASE):
                    method = "post"
            else:
                method = decorator_method.lower()
            if _is_sensitive(path, method) and not _auth_window(lines, index) and not _has_global_auth(lines, index):
                added += 1
                _add(
                    findings,
                    seen,
                    "AUTH-MISSING",
                    "Sensitive route has no authentication check",
                    "high",
                    "Missing authorization",
                    "CWE-306",
                    "A01:2021",
                    index + 1,
                    _snippet(line),
                    (
                        f"The route {path} can change or expose sensitive data, but the handler "
                        "does not check who is calling it. Anyone who knows the URL can use it."
                    ),
                    (
                        "Require a verified session or token in the route itself, for example a "
                        "FastAPI dependency such as Depends(get_current_user) or an Express auth "
                        "middleware. Check permissions, not just login state."
                    ),
                )
            continue

        js_match = JS_ROUTE_RE.search(line)
        if js_match:
            method, path = js_match.group(1).lower(), js_match.group(2)
            if _is_sensitive(path, method) and not _auth_window(lines, index, 7) and not _has_global_auth(lines, index):
                added += 1
                _add(
                    findings,
                    seen,
                    "AUTH-MISSING",
                    "Sensitive route has no authentication check",
                    "high",
                    "Missing authorization",
                    "CWE-306",
                    "A01:2021",
                    index + 1,
                    _snippet(line),
                    (
                        f"The {method.upper()} route {path} can change or expose sensitive data, "
                        "but no auth middleware or session check guards it. Anyone who finds the "
                        "URL can call it."
                    ),
                    (
                        "Add authentication middleware to the route and verify that the caller may "
                        "perform this action. Prefer server-side checks over hiding UI."
                    ),
                )
            continue

        next_match = NEXT_HANDLER_RE.search(line)
        if next_match and next_match.group(1) != "GET":
            if not _auth_window(lines, index, 14) and not _has_global_auth(lines, index):
                added += 1
                _add(
                    findings,
                    seen,
                    "AUTH-NEXT-ROUTE",
                    "Next.js API handler does not verify the caller",
                    "high",
                    "Missing authorization",
                    "CWE-306",
                    "A01:2021",
                    index + 1,
                    _snippet(line),
                    (
                        "This route handler accepts a state-changing request without checking for "
                        "a session or token. Deployed as-is, the endpoint is open to anyone on the "
                        "internet."
                    ),
                    (
                        "Call your auth helper (for example auth() or getServerSession()) at the top "
                        "of the handler, reject requests without a valid session, and check "
                        "permissions before touching data."
                    ),
                )


def scan_code(code: str, language: str) -> tuple[list[Vulnerability], dict]:
    lines = code.splitlines() or [code]
    resolved_language = normalize_language(language, code)
    findings: list[Vulnerability] = []
    seen: set[tuple[str, int | None]] = set()

    _scan_secrets(lines, findings, seen)
    _scan_sql_injection(lines, resolved_language, findings, seen)
    _scan_injection_and_config(lines, findings, seen)
    _scan_auth(lines, findings, seen)

    severity_rank = {"critical": 0, "high": 1, "medium": 2}
    findings.sort(key=lambda item: (severity_rank[item.severity], item.line or 0))
    truncated = len(findings) > MAX_FINDINGS
    findings = findings[:MAX_FINDINGS]

    meta = {
        "language": resolved_language,
        "lines_scanned": len(lines),
        "checks": [
            "hardcoded-secrets",
            "sql-injection",
            "xss-raw-html",
            "missing-auth",
            "dangerous-apis",
            "public-env-vars",
        ],
        "truncated": truncated,
    }
    return findings, meta
