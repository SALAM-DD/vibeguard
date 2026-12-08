from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from importlib.util import find_spec
from pathlib import Path
from typing import Any

from models import Severity, Vulnerability
from scanners.code_scanner import normalize_language, scan_code as regex_scan

RULES_PATH = Path(__file__).parent / "rules" / "vibeguard.yml"
MAX_FINDINGS = 40

EXTENSIONS = {
    "typescript": "ts",
    "javascript": "js",
    "python": "py",
    "php": "php",
    "java": "java",
    "go": "go",
    "ruby": "rb",
}

BANDIT_RULES: dict[str, dict[str, str]] = {
    "B608": {
        "rule_id": "BD-SQLI",
        "title": "SQL built with string formatting",
        "severity": "high",
        "category": "SQL injection",
        "cwe": "CWE-89",
        "owasp": "A03:2021",
        "explanation": (
            "Bandit found SQL assembled from strings. User-controlled values can change the "
            "query itself."
        ),
        "remediation": (
            "Build the query with driver placeholders and pass values as bind parameters."
        ),
    },
    "B105": {
        "rule_id": "BD-HARDCODED-PASSWORD",
        "title": "Hardcoded password string",
        "severity": "medium",
        "category": "Exposed secret",
        "cwe": "CWE-798",
        "owasp": "A07:2021",
        "explanation": (
            "A password-like literal is embedded in the code and will ship wherever the source "
            "goes."
        ),
        "remediation": "Load credentials from a server-only environment variable or secret manager.",
    },
    "B106": {
        "rule_id": "BD-HARDCODED-PASSWORD-ARG",
        "title": "Hardcoded password in function argument",
        "severity": "medium",
        "category": "Exposed secret",
        "cwe": "CWE-798",
        "owasp": "A07:2021",
        "explanation": "A password is passed as a literal argument and is visible in source history.",
        "remediation": "Read the credential from configuration at runtime instead of hardcoding it.",
    },
    "B107": {
        "rule_id": "BD-HARDCODED-PASSWORD-DEFAULT",
        "title": "Hardcoded password default value",
        "severity": "medium",
        "category": "Exposed secret",
        "cwe": "CWE-798",
        "owasp": "A07:2021",
        "explanation": "A password default value is committed with the code.",
        "remediation": "Require the secret at startup and fail closed when it is missing.",
    },
    "B307": {
        "rule_id": "BD-EVAL",
        "title": "Use of eval",
        "severity": "high",
        "category": "Code injection",
        "cwe": "CWE-95",
        "owasp": "A03:2021",
        "explanation": "eval executes a string as Python code with the application's privileges.",
        "remediation": "Parse the data explicitly or dispatch through a fixed table of operations.",
    },
    "B602": {
        "rule_id": "BD-SHELL",
        "title": "subprocess called with shell=True",
        "severity": "high",
        "category": "Command injection",
        "cwe": "CWE-78",
        "owasp": "A03:2021",
        "explanation": "shell=True lets shell metacharacters in the command string run extra commands.",
        "remediation": "Pass an argument list with shell=False and validate every value.",
    },
    "B603": {
        "rule_id": "BD-SUBPROCESS",
        "title": "subprocess without shell validation",
        "severity": "medium",
        "category": "Command injection",
        "cwe": "CWE-78",
        "owasp": "A03:2021",
        "explanation": (
            "A subprocess is launched with arguments that may include untrusted values."
        ),
        "remediation": "Use a fixed executable, an argument list, and an allow-list for input.",
    },
    "B501": {
        "rule_id": "BD-TLS-VERIFY",
        "title": "request with certificate verification disabled",
        "severity": "medium",
        "category": "Transport security",
        "cwe": "CWE-295",
        "owasp": "A02:2021",
        "explanation": "verify=False accepts any certificate, enabling interception.",
        "remediation": "Enable verification and fix the trust store or certificate chain.",
    },
}

_SEMGREP_AVAILABLE: bool | None = None
_BANDIT_AVAILABLE: bool | None = None
_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]{16,}")


def _source_line(code: str, line_no: Any) -> str | None:
    if not isinstance(line_no, int) or line_no < 1:
        return None
    lines = code.splitlines()
    if line_no > len(lines):
        return None
    masked = _TOKEN_RE.sub(lambda match: f"{match.group(0)[:6]}…", lines[line_no - 1].strip())
    return masked[:190] or None


def semgrep_available() -> bool:
    global _SEMGREP_AVAILABLE
    if _SEMGREP_AVAILABLE is None:
        _SEMGREP_AVAILABLE = find_spec("semgrep") is not None or shutil.which("semgrep") is not None
    return _SEMGREP_AVAILABLE


def bandit_available() -> bool:
    global _BANDIT_AVAILABLE
    if _BANDIT_AVAILABLE is None:
        _BANDIT_AVAILABLE = find_spec("bandit") is not None or shutil.which("bandit") is not None
    return _BANDIT_AVAILABLE


def _semgrep_command() -> list[str]:
    executable = shutil.which("semgrep")
    if executable:
        return [executable]
    scripts_dir = Path(sys.executable).parent
    for name in ("semgrep.exe", "semgrep"):
        candidate = scripts_dir / name
        if candidate.exists():
            return [str(candidate)]
    return [sys.executable, "-m", "semgrep"]


def _bandit_command() -> list[str]:
    if find_spec("bandit") is not None:
        return [sys.executable, "-m", "bandit"]
    return ["bandit"]


def _run(command: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def _as_severity(value: Any) -> Severity:
    return value if value in {"critical", "high", "medium"} else "medium"


def _semgrep_scan(code: str, language: str) -> tuple[list[Vulnerability], dict[str, Any]]:
    note: dict[str, Any] = {"engine": "semgrep", "ok": False, "findings": 0}
    extension = EXTENSIONS.get(language)
    if extension is None:
        note["note"] = f"semgrep does not cover language '{language}'"
        return [], note

    with tempfile.TemporaryDirectory(prefix="vibeguard-sg-") as tmp:
        target = Path(tmp) / f"snippet.{extension}"
        target.write_text(code, encoding="utf-8")
        try:
            process = _run(
                [
                    *_semgrep_command(),
                    "--config",
                    str(RULES_PATH),
                    "--json",
                    "--quiet",
                    "--metrics=off",
                    "--timeout",
                    "30",
                    "--max-target-bytes",
                    "2000000",
                    str(target),
                ],
                timeout=90,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            note["note"] = f"semgrep failed: {type(exc).__name__}"
            return [], note

    if process.returncode not in {0, 1}:
        note["note"] = (process.stderr or "semgrep exited with an error").strip()[:300]
        return [], note

    try:
        payload = json.loads(process.stdout or "{}")
    except json.JSONDecodeError:
        note["note"] = "semgrep returned unparsable JSON"
        return [], note

    findings: list[Vulnerability] = []
    for result in payload.get("results", []):
        extra = result.get("extra", {}) or {}
        meta = (extra.get("metadata", {}) or {}).get("vibeguard", {}) or {}
        start = result.get("start", {}) or {}
        evidence = (extra.get("lines") or "").strip().splitlines()
        evidence_line = evidence[0][:190] if evidence else None
        if not evidence_line or evidence_line.lower() == "requires login":
            evidence_line = _source_line(code, start.get("line"))
        findings.append(
            Vulnerability(
                rule_id=str(meta.get("rule_id") or f"SG-{str(result.get('check_id', 'rule')).rsplit('.', 1)[-1].upper()}"),
                title=str(meta.get("title") or "Semgrep security finding"),
                severity=_as_severity(meta.get("severity")),
                category=str(meta.get("category") or "Security issue"),
                cwe=str(meta.get("cwe") or "CWE-0"),
                owasp=str(meta.get("owasp") or "A00:0000"),
                line=start.get("line"),
                evidence=evidence_line,
                explanation=str(meta.get("explanation") or result.get("message") or ""),
                remediation=str(meta.get("remediation") or "Review and fix the flagged pattern."),
                source="semgrep",
            )
        )

    note["ok"] = True
    note["findings"] = len(findings)
    return findings, note


def _bandit_scan(code: str) -> tuple[list[Vulnerability], dict[str, Any]]:
    note: dict[str, Any] = {"engine": "bandit", "ok": False, "findings": 0}
    with tempfile.TemporaryDirectory(prefix="vibeguard-bd-") as tmp:
        target = Path(tmp) / "snippet.py"
        target.write_text(code, encoding="utf-8")
        try:
            process = _run([*_bandit_command(), "-f", "json", "-q", str(target)], timeout=60)
        except (OSError, subprocess.SubprocessError) as exc:
            note["note"] = f"bandit failed: {type(exc).__name__}"
            return [], note

    try:
        payload = json.loads(process.stdout or "{}")
    except json.JSONDecodeError:
        note["note"] = (process.stderr or "bandit returned unparsable JSON").strip()[:300]
        return [], note

    findings: list[Vulnerability] = []
    for issue in payload.get("results", []):
        catalog = BANDIT_RULES.get(str(issue.get("test_id")))
        if not catalog:
            continue
        observed = str(issue.get("issue_severity", "")).upper()
        severity = "high" if observed == "HIGH" else "medium"
        findings.append(
            Vulnerability(
                rule_id=catalog["rule_id"],
                title=catalog["title"],
                severity=severity,
                category=catalog["category"],
                cwe=catalog["cwe"],
                owasp=catalog["owasp"],
                line=issue.get("line_number"),
                evidence=(str(issue.get("code") or "").strip().splitlines() or [None])[0],
                explanation=catalog["explanation"],
                remediation=catalog["remediation"],
                source="bandit",
            )
        )

    note["ok"] = True
    note["findings"] = len(findings)
    return findings, note


def _merge(primary: list[Vulnerability], secondary: list[Vulnerability]) -> list[Vulnerability]:
    merged = list(primary)
    seen = {(finding.line, finding.category) for finding in merged}
    for finding in secondary:
        key = (finding.line, finding.category)
        if key in seen:
            continue
        seen.add(key)
        merged.append(finding)
    return merged


def run_deterministic(code: str, language: str) -> tuple[list[Vulnerability], dict[str, Any]]:
    findings, meta = regex_scan(code, language)
    resolved_language = meta.get("language", normalize_language(language, code))
    findings = [finding.model_copy(update={"source": finding.source or "regex"}) for finding in findings]
    used_engines = ["vibeguard-regex"]
    notes: list[str] = []
    source_counts = {"regex": len(findings), "semgrep": 0, "bandit": 0}

    if semgrep_available():
        semgrep_findings, semgrep_meta = _semgrep_scan(code, resolved_language)
        if semgrep_meta.get("ok"):
            used_engines.append("semgrep")
            source_counts["semgrep"] = len(semgrep_findings)
            findings = _merge(findings, semgrep_findings)
        elif semgrep_meta.get("note"):
            notes.append(str(semgrep_meta["note"]))
    else:
        notes.append("semgrep not installed; regex rules only")

    if resolved_language == "python":
        if bandit_available():
            bandit_findings, bandit_meta = _bandit_scan(code)
            if bandit_meta.get("ok"):
                used_engines.append("bandit")
                source_counts["bandit"] = len(bandit_findings)
                findings = _merge(findings, bandit_findings)
            elif bandit_meta.get("note"):
                notes.append(str(bandit_meta["note"]))
        else:
            notes.append("bandit not installed; python checks use regex rules only")

    severity_rank = {"critical": 0, "high": 1, "medium": 2}
    findings.sort(key=lambda item: (severity_rank[item.severity], item.line or 0))
    truncated = len(findings) > MAX_FINDINGS
    findings = findings[:MAX_FINDINGS]

    meta.update(
        {
            "language": resolved_language,
            "truncated": bool(meta.get("truncated")) or truncated,
            "sast": {
                "engines": used_engines,
                "available": {"semgrep": semgrep_available(), "bandit": bandit_available()},
                "findings": source_counts,
                "notes": notes,
            },
        }
    )
    return findings, meta
