from __future__ import annotations

from models import AIReview, ScanSummary, Severity, Vulnerability

SEVERITY_WEIGHT: dict[Severity, int] = {"critical": 35, "high": 18, "medium": 9}
SEVERITY_ORDER: dict[Severity, int] = {"critical": 0, "high": 1, "medium": 2}


def score_and_grade(findings: list[Vulnerability]) -> tuple[int, str]:
    score = max(0, 100 - sum(SEVERITY_WEIGHT[f.severity] for f in findings))

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"

    # An exposed secret or exploitable injection should never read as a decent grade.
    if any(f.severity == "critical" for f in findings) and grade in {"A", "B", "C"}:
        grade = "D"

    return score, grade


def summarize(findings: list[Vulnerability], score: int) -> ScanSummary:
    critical = sum(1 for f in findings if f.severity == "critical")
    high = sum(1 for f in findings if f.severity == "high")
    medium = sum(1 for f in findings if f.severity == "medium")
    total = len(findings)

    if total == 0:
        headline = "Clean sweep. No common security traps found in this scan."
    elif critical:
        headline = (
            f"{critical} critical {'issue needs' if critical == 1 else 'issues need'} "
            "attention before you ship."
        )
    elif high:
        headline = f"No criticals found, but {high} high-risk {'issue is' if high == 1 else 'issues are'} worth fixing now."
    else:
        headline = f"{medium} medium-risk {'issue' if medium == 1 else 'issues'} found. Tighten these when you can."

    return ScanSummary(
        total=total,
        critical=critical,
        high=high,
        medium=medium,
        score=score,
        headline=headline,
    )


def build_ai_review(findings: list[Vulnerability], scan_type: str) -> AIReview:
    critical = [f for f in findings if f.severity == "critical"]
    high = [f for f in findings if f.severity == "high"]

    if critical:
        verdict = (
            "Do not ship yet. At least one finding gives an attacker a direct path "
            "into your app or your accounts."
        )
    elif high:
        verdict = (
            "No critical findings, but the high-risk issues below are the kind that "
            "turn into incident reports after launch."
        )
    elif findings:
        verdict = (
            "No ship-blockers detected. Tighten the medium-risk items so they do not "
            "become load-bearing bad habits."
        )
    else:
        verdict = (
            "The deterministic engine did not find the usual low-hanging issues. "
            "That is a good baseline, not a full penetration test."
        )

    notes: list[str] = []
    rule_ids = {f.rule_id for f in findings}

    if rule_ids & {"SEC-STRIPE-LIVE", "SEC-OPENAI", "SEC-SUPABASE-SERVICE", "SEC-AWS", "SEC-STRIPE-TEST"}:
        notes.append(
            "Rotate the exposed key before anything else. Treat it as compromised even "
            "after you delete the line, and purge it from git history if it was committed."
        )
    if "SQL-STRING-BUILD" in rule_ids:
        notes.append(
            "Route every database call through parameterized queries or your ORM. "
            "String-built SQL is the most common way AI-generated backends leak whole tables."
        )
    if "XSS-RAW-HTML" in rule_ids or "XSS-INNERHTML" in rule_ids:
        notes.append(
            "Treat every piece of HTML that users, APIs, or AI models produce as untrusted. "
            "Sanitize it or render it as text, never inject it raw."
        )
    if "AUTH-MISSING" in rule_ids or "AUTH-NEXT-ROUTE" in rule_ids:
        notes.append(
            "Authentication has to be enforced on the server for every sensitive route. "
            "Hiding UI or guarding a page in the client is not an access control."
        )
    if "URL-CSP" in rule_ids or "URL-CSP-WEAK" in rule_ids:
        notes.append(
            "Set security headers at the edge (Next.js headers, Vercel config, or Nginx) "
            "so every route and static asset inherits them automatically."
        )
    if "URL-ENV-EXPOSED" in rule_ids:
        notes.append(
            "A reachable .env file means every secret in it should be rotated. Also add "
            "dotfile blocks at the hosting layer, not just to .gitignore."
        )
    if "PUBLIC-ENV-SECRET" in rule_ids:
        notes.append(
            "Anything prefixed NEXT_PUBLIC_ / VITE_ / REACT_APP_ ships to the browser. "
            "Secrets belong in server-only environment variables or a backend proxy."
        )
    if "CODE-EVAL" in rule_ids or "CMD-SHELL" in rule_ids:
        notes.append(
            "Dynamic execution turns untrusted input into code running with your app's "
            "permissions. Replace it with an allow-list of operations."
        )
    if "CORS-WILDCARD" in rule_ids:
        notes.append(
            "An open CORS policy lets any website call your API with a visitor's cookies. "
            "List your real frontend origins explicitly."
        )
    if "TLS-VERIFY-OFF" in rule_ids:
        notes.append(
            "Disabling certificate verification removes the only thing that proves you are "
            "talking to the real service. Fix the certificate or trust store instead."
        )

    if not notes:
        notes = [
            "Keep secrets in environment variables, use parameterized queries, and enforce "
            "authorization on the server as the app grows.",
            "Add dependency scanning and a rate limit on auth and write endpoints; those "
            "checks are outside this MVP's deterministic rules.",
        ]

    if scan_type == "url":
        notes.append(
            "Headers are only the front door. Verify that API routes, preview deployments, "
            "and admin panels use the same protection."
        )

    priority = [
        f"[{f.severity.upper()}] {f.title}" + (f" (line {f.line})" if f.line else "")
        for f in sorted(findings, key=lambda v: (SEVERITY_ORDER[v.severity], v.line or 0))
    ][:6]

    return AIReview(
        verdict=verdict,
        architecture_notes=notes[:5],
        priority_order=priority,
    )
