from __future__ import annotations

import re
from typing import Any

from models import ScannedFileResult, Vulnerability

PERSONA_LABELS = {
    "vibe": "vibe coder who ships with an AI editor and wants plain-English guidance",
    "frontend": "frontend developer working in React / Next.js",
    "backend": "full-stack developer responsible for the server and database",
    "agent": "autonomous coding agent such as Claude Code, Cursor, or Codex",
}

PERSONA_RULES = {
    "vibe": (
        "Explain every change in one plain sentence and avoid security jargon. I am not a "
        "security expert. Tell me which file to replace, which keys to rotate, and exactly "
        "where each environment variable goes. Do not just say 'sanitize input' or 'add auth' "
        "- show me the finished code."
    ),
    "frontend": (
        "Treat everything that reaches the browser as public. Never place a secret in "
        "NEXT_PUBLIC_, VITE_, or REACT_APP_ variables. Sanitize untrusted HTML, render text "
        "safely, and do not rely on client-side checks for authorization."
    ),
    "backend": (
        "Secure the server boundary: parameterized queries or ORM bindings, explicit auth "
        "dependencies on sensitive routes, server-only secret management, and error responses "
        "that do not leak internals."
    ),
    "agent": (
        "You are operating as an autonomous coding agent. Apply the changes directly, preserve "
        "existing behavior, and do not touch unrelated files. After editing, call the scanner "
        "again with POST http://localhost:8000/api/v1/scan/code and repeat until the grade is B "
        "or better. Return a unified diff, the exact env vars to set, and a short risk note. "
        "Never print real secret values in logs or chat."
    ),
}

SECRET_MASK_RE = re.compile(
    r"(?:sk_live_|rk_live_|sk_test_|rk_test_|sk-proj-|sk-svcacct-|sk-|sbp_|AKIA)"
    r"[A-Za-z0-9_\-\.]{8,}"
)
JWT_MASK_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")


def _mask_code_secrets(code: str) -> str:
    masked = SECRET_MASK_RE.sub("<REDACTED_SECRET>", code)
    return JWT_MASK_RE.sub("<REDACTED_JWT>", masked)


def _issues_block(findings: list[Vulnerability]) -> str:
    if not findings:
        return (
            "No deterministic issues were detected. Do a defensive review anyway: confirm auth "
            "on every sensitive route, keep secrets server-side, and validate user input."
        )
    blocks: list[str] = []
    for index, finding in enumerate(findings, start=1):
        location = f"line {finding.line}" if finding.line else "remote response"
        lines = [
            f"{index}. [{finding.severity.upper()}] {finding.title} - {location}",
            f"   Category: {finding.category} ({finding.cwe}, OWASP {finding.owasp})",
        ]
        if finding.evidence:
            lines.append(f"   Evidence: {finding.evidence}")
        lines.append(f"   Why it matters: {finding.explanation}")
        lines.append(f"   Required fix: {finding.remediation}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def build_code_fix_prompt(
    code: str,
    language: str,
    developer_type: str,
    findings: list[Vulnerability],
) -> str:
    persona = PERSONA_LABELS.get(developer_type, PERSONA_LABELS["vibe"])
    code_block = _mask_code_secrets(code)
    truncated = len(code_block) > 8000
    if truncated:
        code_block = code_block[:8000] + "\n// ... code truncated for the prompt ..."

    return f"""You are VibeGuard, a senior application security engineer. Fix the security issues in the {language} code below.

## Context
- Reader: {persona}
- Scan type: pasted source code
- Engine: deterministic pattern rules plus a simulated architectural review
- Sensitive values in the code have been masked with <REDACTED_*>

## Issues to fix
{_issues_block(findings)}

## Code under review
```{language}
{code_block}
```

## Non-negotiable requirements
1. Fix every issue listed above. Do not only explain it.
2. Keep the app's behavior and public API unchanged unless a change is required for safety.
3. Move secrets to server-only environment variables. List the exact variable names and show a safe .env.example. Never print a real key.
4. Use parameterized SQL queries, contextual output encoding, and server-side authorization.
5. If an exposed key cannot be rotated by code, tell me to rotate it in the provider dashboard.
6. Do not introduce a new dependency unless it is actively maintained and necessary.
7. Add a short comment only where the security intent is not obvious.

## Persona instructions
{PERSONA_RULES.get(developer_type, PERSONA_RULES["vibe"])}

## Output format
1. A 3-5 sentence summary of the risks and the changes.
2. The complete corrected file, ready to paste, in one code block.
3. The exact environment variables to add, with placeholder values.
4. Rotate / revoke checklist for any leaked credentials.
5. A one-line note on what still needs manual review.
"""


def _next_config(missing: set[str]) -> str:
    entries: list[str] = []
    if "URL-CSP" in missing or "URL-CSP-WEAK" in missing:
        entries.append(
            '  {\n    key: "Content-Security-Policy",\n'
            '    value:\n      "default-src \'self\'; script-src \'self\'; style-src \'self\' \'unsafe-inline\'; '
            "img-src 'self' data: https:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
            'base-uri \'self\'; form-action \'self\'",\n  },'
        )
    if "URL-HSTS" in missing:
        entries.append(
            '  {\n    key: "Strict-Transport-Security",\n'
            '    value: "max-age=63072000; includeSubDomains; preload",\n  },'
        )
    if "URL-XFO" in missing:
        entries.append(
            '  { key: "X-Frame-Options", value: "DENY" },'
        )
    if not entries:
        entries.append(
            '  { key: "X-Content-Type-Options", value: "nosniff" },'
        )
    joined = "\n".join(entries)
    return f"""```js
// next.config.mjs
const securityHeaders = [
{joined}
];

const nextConfig = {{
  async headers() {{
    return [{{ source: "/(.*)", headers: securityHeaders }}];
  }},
}};

export default nextConfig;
```"""


def _vercel_config(missing: set[str]) -> str:
    headers: list[str] = []
    if "URL-CSP" in missing or "URL-CSP-WEAK" in missing:
        headers.append(
            '        {\n          "key": "Content-Security-Policy",\n'
            '          "value": "default-src \'self\'; script-src \'self\'; style-src \'self\' \'unsafe-inline\'; '
            "img-src 'self' data: https:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
            'base-uri \'self\'; form-action \'self\'"\n        }'
        )
    if "URL-HSTS" in missing:
        headers.append(
            '        {\n          "key": "Strict-Transport-Security",\n'
            '          "value": "max-age=63072000; includeSubDomains; preload"\n        }'
        )
    if "URL-XFO" in missing:
        headers.append(
            '        {\n          "key": "X-Frame-Options",\n          "value": "DENY"\n        }'
        )
    if not headers:
        headers.append(
            '        {\n          "key": "X-Content-Type-Options",\n          "value": "nosniff"\n        }'
        )
    joined = ",\n".join(headers)
    return f"""```json
{{
  "headers": [
    {{
      "source": "/(.*)",
      "headers": [
{joined}
      ]
    }}
  ]
}}
```"""


def _nginx_config(missing: set[str]) -> str:
    lines: list[str] = []
    if "URL-CSP" in missing or "URL-CSP-WEAK" in missing:
        lines.append(
            '  add_header Content-Security-Policy "default-src \'self\'; script-src \'self\'; '
            "style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; frame-ancestors 'none'; "
            'base-uri \'self\'; form-action \'self\'" always;'
        )
    if "URL-HSTS" in missing:
        lines.append(
            '  add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;'
        )
    if "URL-XFO" in missing:
        lines.append('  add_header X-Frame-Options "DENY" always;')
    lines.append('  add_header X-Content-Type-Options "nosniff" always;')
    joined = "\n".join(lines)
    return f"""```nginx
server {{
  listen 443 ssl;
  server_name example.com;

{joined}

  # Never serve dotfiles such as .env or .git
  location ~ /\\.(?!well-known).* {{
    deny all;
    return 404;
  }}
}}
```"""


def build_url_fix_prompt(
    target: str,
    developer_type: str,
    findings: list[Vulnerability],
    url_meta: dict,
) -> str:
    persona = PERSONA_LABELS.get(developer_type, PERSONA_LABELS["vibe"])
    rule_ids = {finding.rule_id for finding in findings}
    env_exposed = "URL-ENV-EXPOSED" in rule_ids

    env_section = ""
    if env_exposed:
        env_section = """
## .env exposure remediation
- Rotate every secret that was in the exposed file: database URLs, API keys, JWT/session secrets.
- Remove the file from the deployed artifact and add `.env*` to .gitignore.
- Block dotfiles at the hosting layer (Nginx snippet below). On Vercel, confirm the file is not inside `public/` or served by a custom static handler.
- Search the git history for the file and purge it if it was ever committed.
"""

    return f"""You are VibeGuard, a senior application security engineer. Help me secure a deployed web app.

## Context
- Target: {target}
- Reader: {persona}
- Final response status: {url_meta.get("status_code", "unknown")}
- Missing headers: {", ".join(url_meta.get("missing_headers", [])) or "none detected"}
- Engine: deterministic header and dotfile exposure checks plus a simulated architectural review

## Findings
{_issues_block(findings)}

## What I need
1. Give me copy-paste configuration for Next.js (next.config.mjs headers), Vercel (vercel.json), and Nginx. Include only the headers that are missing or weak.
2. Explain which header blocks which attack in one plain sentence each.
3. If a header can break my app (for example CSP blocking scripts or images), tell me how to test safely and how to start in report-only mode.
4. Give me a `curl -I {target}` command to verify the result after deployment.
5. Do not change application logic or invent new dependencies.

## Reference configuration

### Next.js
{_next_config(rule_ids)}

### Vercel
{_vercel_config(rule_ids)}

### Nginx
{_nginx_config(rule_ids)}
{env_section}
## Persona instructions
{PERSONA_RULES.get(developer_type, PERSONA_RULES["vibe"])}

## Output format
1. The exact files I need to change, with full contents.
2. Deployment steps in order.
3. A verification checklist with the curl command and the headers I should see.
"""


def _grouped_issue_block(findings: list[Vulnerability]) -> str:
    if not findings:
        return (
            "No deterministic issues were detected. Do a defensive review anyway: confirm auth "
            "on every sensitive route, keep secrets server-side, and validate user input."
        )
    grouped: dict[str, list[Vulnerability]] = {}
    for finding in findings:
        grouped.setdefault(finding.file or "project root", []).append(finding)

    blocks: list[str] = []
    for path, items in list(grouped.items())[:10]:
        lines = [f"### {path}"]
        for index, finding in enumerate(items[:6], start=1):
            location = f" (line {finding.line})" if finding.line else ""
            lines.append(
                f"{index}. [{finding.severity.upper()}] {finding.title}{location} - {finding.category}"
            )
            if finding.evidence:
                lines.append(f"   Evidence: {finding.evidence}")
            lines.append(f"   Fix: {finding.remediation}")
        if len(items) > 6:
            lines.append(f"...and {len(items) - 6} more findings in this file.")
        blocks.append("\n".join(lines))
    if len(grouped) > 10:
        blocks.append(f"...and {len(grouped) - 10} more files with findings.")
    return "\n\n".join(blocks)


def _dependency_block(report: dict[str, Any] | None) -> str:
    if not report:
        return "No package.json or requirements.txt was part of this scan."
    parts: list[str] = []
    checked = report.get("packages_checked", 0)
    if report.get("offline"):
        parts.append("Dependency registry checks were skipped (VIBEGUARD_OFFLINE is set).")
    for item in (report.get("vulnerable") or [])[:12]:
        advisory_ids = ", ".join(advisory.get("id", "OSV") for advisory in item.get("advisories") or [])
        fixed = sorted(
            {
                version
                for advisory in item.get("advisories") or []
                for version in advisory.get("fixed") or []
            }
        )
        target = f" Upgrade to {', '.join(fixed[:3])} or later." if fixed else " Upgrade to the latest patched release."
        parts.append(
            f"- VULNERABLE {item.get('name')} {item.get('version') or ''} ({item.get('ecosystem')}): "
            f"{advisory_ids}.{target}"
        )
    for item in (report.get("hallucinated") or [])[:10]:
        parts.append(
            f"- MISSING {item.get('name')} ({item.get('ecosystem')}): not present in the registry. "
            "Remove it or replace it with a verified package."
        )
    for item in (report.get("possible_typosquats") or [])[:10]:
        parts.append(
            f"- SUSPICIOUS {item.get('name')} ({item.get('ecosystem')}): resembles "
            f"{item.get('similar_to')}. Confirm the name before installing."
        )
    for error in (report.get("errors") or [])[:5]:
        parts.append(f"- UNVERIFIED {error}: the registry could not be reached.")
    if not parts:
        parts.append(f"No vulnerable, missing, or suspicious packages among {checked} checked.")
    return "\n".join(parts)


def _file_grade_block(files: list[ScannedFileResult]) -> str:
    if not files:
        return "No supported source files were scanned."
    lines = [
        f"- {file.path} ({file.language}): grade {file.security_grade}, score {file.score}, "
        f"{file.summary.total} findings"
        for file in files[:10]
    ]
    if len(files) > 10:
        lines.append(f"- ...and {len(files) - 10} more files.")
    return "\n".join(lines)


def build_project_fix_prompt(
    project_name: str,
    files: list[ScannedFileResult],
    findings: list[Vulnerability],
    dependencies: dict[str, Any] | None,
    developer_type: str,
) -> str:
    persona = PERSONA_LABELS.get(developer_type, PERSONA_LABELS["vibe"])
    return f"""You are VibeGuard, a senior application security engineer. Fix the security issues in the "{project_name}" project.

## Context
- Reader: {persona}
- Scan type: multi-file project audit
- Engine: deterministic pattern rules, Semgrep/Bandit SAST, dependency registry checks, plus an architectural review
- Sensitive values in code are masked with <REDACTED_*>

## File grades
{_file_grade_block(files)}

## Issues by file
{_grouped_issue_block(findings)}

## Dependency audit
{_dependency_block(dependencies)}

## Non-negotiable requirements
1. Fix every issue listed above. Do not only explain it.
2. Change as few files as possible and keep existing behavior and public APIs intact.
3. Move secrets to server-only environment variables and show a safe .env.example.
4. Use parameterized SQL, contextual output encoding, and server-side authorization checks.
5. Replace or upgrade vulnerable dependencies to a patched version; remove hallucinated packages.
6. If a leaked key cannot be rotated by code, tell me to rotate it in the provider dashboard.
7. Do not add a new dependency unless it is maintained and necessary.

## Persona instructions
{PERSONA_RULES.get(developer_type, PERSONA_RULES["vibe"])}

## Output format
1. A fix order: which file and issue to handle first, and why.
2. Per file, the complete corrected content or a minimal unified diff in a code block.
3. Exact dependency version changes.
4. Environment variables to add, with placeholder values, and a rotation checklist for leaked keys.
5. A verification command using the bundled CLI: `python cli/vibescan.py . --fail-on critical`.
"""


def build_dependency_fix_prompt(
    findings: list[Vulnerability],
    report: dict[str, Any],
    developer_type: str,
) -> str:
    persona = PERSONA_LABELS.get(developer_type, PERSONA_LABELS["vibe"])
    return f"""You are VibeGuard, a senior application security engineer. Clean up the dependencies in this project.

## Context
- Reader: {persona}
- Scan type: dependency and supply-chain audit
- Manifests: {", ".join(report.get("manifests") or []) or "none provided"}
- Packages checked: {report.get("packages_checked", 0)}

## Findings
{_issues_block(findings)}

## Dependency audit detail
{_dependency_block(report)}

## Non-negotiable requirements
1. Recommend exact version numbers, not vague ranges.
2. Prefer upgrading the existing package over adding a replacement dependency.
3. For a missing or typosquatted package, say whether to remove it or which verified package to use.
4. Warn about major-version breaking changes and link the upgrade path.
5. Never print a real secret value.

## Persona instructions
{PERSONA_RULES.get(developer_type, PERSONA_RULES["vibe"])}

## Output format
1. A summary table: package, current, target, reason.
2. The exact install/update commands (npm, pnpm, yarn, or pip) with version pins.
3. Any code changes required by the upgrade.
4. A verification step: `npm audit` / `pip-audit` or `python cli/vibescan.py . --deps`.
"""
