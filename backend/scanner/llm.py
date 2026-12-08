from __future__ import annotations

import json
import os
import re
from typing import Any

from analysis import build_ai_review
from models import AIReview, Vulnerability

PROVIDER_ENV = "VIBEGUARD_LLM_PROVIDER"
MODEL_ENV = "VIBEGUARD_LLM_MODEL"
MAX_CODE_CHARS = 6000
MAX_FINDINGS = 8
MAX_LLM_FINDINGS = 3
DEFAULT_MODELS = {
    "openai": "gpt-4o-mini",
    "anthropic": "claude-sonnet-4-5",
}
VALID_SEVERITIES = {"critical", "high", "medium"}

_HTTP_HINT = (
    "The LLM evaluator is optional. Set OPENAI_API_KEY or ANTHROPIC_API_KEY to enable "
    "the architectural review; the deterministic engine keeps working without it."
)


def provider_status() -> dict[str, Any]:
    provider, model = _select_provider()
    return {
        "configured": provider is not None,
        "provider": provider,
        "model": model,
    }


def _select_provider() -> tuple[str | None, str | None]:
    requested = os.getenv(PROVIDER_ENV, "auto").strip().lower()
    openai_key = os.getenv("OPENAI_API_KEY", "").strip()
    anthropic_key = os.getenv("ANTHROPIC_API_KEY", "").strip()

    if requested in {"none", "off", "simulated", "disabled"}:
        return None, None
    if requested == "openai":
        return ("openai", os.getenv(MODEL_ENV, DEFAULT_MODELS["openai"])) if openai_key else (None, None)
    if requested == "anthropic":
        return ("anthropic", os.getenv(MODEL_ENV, DEFAULT_MODELS["anthropic"])) if anthropic_key else (None, None)
    if openai_key:
        return "openai", os.getenv(MODEL_ENV, DEFAULT_MODELS["openai"])
    if anthropic_key:
        return "anthropic", os.getenv(MODEL_ENV, DEFAULT_MODELS["anthropic"])
    return None, None


def _issues_summary(findings: list[Vulnerability]) -> str:
    if not findings:
        return "No deterministic findings. Review for business-logic and authorization gaps anyway."
    lines: list[str] = []
    for finding in findings[:MAX_FINDINGS]:
        location = f"line {finding.line}" if finding.line else "file"
        prefix = f"{finding.file}: " if finding.file else ""
        lines.append(
            f"- [{finding.severity.upper()}] {prefix}{finding.title} ({location}) "
            f"category={finding.category} cwe={finding.cwe} owasp={finding.owasp}"
        )
    return "\n".join(lines)


def _system_prompt() -> str:
    return (
        "You are VibeGuard, a senior application security architect. You review code for the "
        "business-logic and authorization flaws that pattern scanners miss: IDOR, missing "
        "server-side authorization, tenant isolation gaps, Supabase row-level-security holes, "
        "mass assignment, and unsafe state transitions. Be concrete and conservative. Do not "
        "repeat deterministic findings that were already detected."
    )


def _user_prompt(
    *,
    code: str,
    language: str,
    scan_type: str,
    findings: list[Vulnerability],
    project_summary: str | None,
) -> str:
    snippet = code[:MAX_CODE_CHARS]
    truncated = len(code) > MAX_CODE_CHARS
    context = f"\nProject context:\n{project_summary}\n" if project_summary else ""
    return f"""Review this {scan_type} scan.

Language: {language}
{context}
Deterministic findings already reported:
{_issues_summary(findings)}

Code under review:
```{language}
{snippet}
{'// ... truncated ...' if truncated else ''}
```

Return ONLY a JSON object with this exact shape:
{{
  "verdict": "one or two sentences addressed to the developer",
  "architecture_notes": ["3 to 5 short, specific notes"],
  "priority_order": ["[SEVERITY] short title", "..."],
  "findings": [
    {{
      "title": "short name",
      "severity": "critical | high | medium",
      "category": "Business logic | Access control | Data exposure",
      "cwe": "CWE-000",
      "owasp": "A01:2021",
      "line": 12,
      "evidence": "the exact risky line, keep it short",
      "explanation": "why it is exploitable, in plain English",
      "remediation": "the concrete code-level fix"
    }}
  ]
}}
Only include up to {MAX_LLM_FINDINGS} findings that are real logic flaws not already in the deterministic list. Use an empty array when nothing new is found. Never invent secrets or line numbers."""


def _extract_json(text: str) -> dict[str, Any] | None:
    cleaned = text.strip()
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        payload = json.loads(cleaned[start : end + 1])
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _clean_string(value: Any, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    text = " ".join(value.split())
    return text[:limit] if text else None


def _clean_list(value: Any, limit: int, item_limit: int = 220) -> list[str]:
    if not isinstance(value, list):
        return []
    cleaned = [text for item in value if (text := _clean_string(item, item_limit))]
    return cleaned[:limit]


def _slug(title: str, index: int) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "-", title).strip("-").upper()[:28]
    return f"LLM-{slug or f'FINDING-{index}'}"


def _llm_findings(payload: dict[str, Any]) -> list[Vulnerability]:
    raw_findings = payload.get("findings")
    if not isinstance(raw_findings, list):
        return []
    findings: list[Vulnerability] = []
    for index, item in enumerate(raw_findings[:MAX_LLM_FINDINGS], start=1):
        if not isinstance(item, dict):
            continue
        title = _clean_string(item.get("title"), 120)
        explanation = _clean_string(item.get("explanation"), 420)
        remediation = _clean_string(item.get("remediation"), 420)
        if not (title and explanation and remediation):
            continue
        severity = str(item.get("severity", "medium")).strip().lower()
        if severity not in VALID_SEVERITIES:
            severity = "medium"
        category = _clean_string(item.get("category"), 60) or "Business logic"
        line = item.get("line")
        line_number = line if isinstance(line, int) and 0 < line < 1_000_000 else None
        findings.append(
            Vulnerability(
                rule_id=_slug(title, index),
                title=title,
                severity=severity,  # type: ignore[arg-type]
                category=category,
                cwe=_clean_string(item.get("cwe"), 24) or "CWE-284",
                owasp=_clean_string(item.get("owasp"), 32) or "A01:2021",
                line=line_number,
                evidence=_clean_string(item.get("evidence"), 200),
                explanation=explanation,
                remediation=remediation,
                source="llm-review",
            )
        )
    return findings


def _review_from_payload(payload: dict[str, Any], model: str, fallback: AIReview) -> AIReview:
    verdict = _clean_string(payload.get("verdict"), 320) or fallback.verdict
    notes = _clean_list(payload.get("architecture_notes"), 5) or fallback.architecture_notes
    priority = _clean_list(payload.get("priority_order"), 6) or fallback.priority_order
    return AIReview(
        verdict=verdict,
        architecture_notes=notes,
        priority_order=priority,
        simulated=False,
        model=model,
    )


async def _call_openai(prompt: str, model: str) -> str:
    from openai import AsyncOpenAI

    client = AsyncOpenAI(timeout=30.0, max_retries=1)
    try:
        response = await client.chat.completions.create(
            model=model,
            temperature=0.2,
            max_tokens=1600,
            response_format={"type": "json_object"},
            messages=[
                {"role": "system", "content": _system_prompt()},
                {"role": "user", "content": prompt},
            ],
        )
        return response.choices[0].message.content or ""
    finally:
        await client.close()


async def _call_anthropic(prompt: str, model: str) -> str:
    from anthropic import AsyncAnthropic

    client = AsyncAnthropic(timeout=30.0, max_retries=1)
    try:
        response = await client.messages.create(
            model=model,
            max_tokens=1600,
            temperature=0.2,
            system=_system_prompt(),
            messages=[{"role": "user", "content": prompt}],
        )
        parts = [block.text for block in response.content if getattr(block, "type", "") == "text"]
        return "".join(parts)
    finally:
        await client.close()


async def evaluate(
    *,
    findings: list[Vulnerability],
    scan_type: str,
    code: str,
    language: str,
    project_summary: str | None = None,
) -> tuple[AIReview, list[Vulnerability], dict[str, Any]]:
    provider, model = _select_provider()
    fallback = build_ai_review(findings, scan_type)

    if provider is None or model is None:
        return fallback, [], {
            "simulated": True,
            "provider": None,
            "model": fallback.model,
            "reason": "No LLM API key configured.",
            "hint": _HTTP_HINT,
        }

    prompt = _user_prompt(
        code=code,
        language=language,
        scan_type=scan_type,
        findings=findings,
        project_summary=project_summary,
    )
    meta: dict[str, Any] = {
        "simulated": False,
        "provider": provider,
        "model": model,
        "reason": None,
    }

    try:
        raw = await (_call_openai(prompt, model) if provider == "openai" else _call_anthropic(prompt, model))
    except Exception as exc:  # noqa: BLE001 - any SDK or network failure degrades gracefully
        meta.update(
            {
                "simulated": True,
                "reason": f"{type(exc).__name__}: {str(exc)[:180]}",
                "hint": "Falling back to the deterministic review. Check the API key, quota, and model name.",
            }
        )
        return fallback, [], meta

    payload = _extract_json(raw)
    if payload is None:
        meta.update(
            {
                "simulated": True,
                "reason": "The model returned a response that was not valid JSON.",
            }
        )
        return fallback, [], meta

    review = _review_from_payload(payload, model, fallback)
    extra = _llm_findings(payload)
    meta["additional_findings"] = len(extra)
    return review, extra, meta
