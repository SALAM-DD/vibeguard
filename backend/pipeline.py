from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from analysis import build_ai_review, score_and_grade, summarize
from fix_prompts import (
    build_code_fix_prompt,
    build_dependency_fix_prompt,
    build_project_fix_prompt,
    build_url_fix_prompt,
)
from models import (
    AIReview,
    DeveloperType,
    ScanResponse,
    ScannedFileResult,
    Vulnerability,
)

ENGINE_BASE = "vibeguard-hybrid-v0.2 (regex + semgrep/bandit + dependency audit)"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2}


def _engine_for(review: AIReview) -> str:
    suffix = "simulated-llm-review" if review.simulated else f"llm-review:{review.model}"
    return f"{ENGINE_BASE} + {suffix}"


def _prepare(findings: list[Vulnerability]) -> list[Vulnerability]:
    ordered = sorted(
        findings,
        key=lambda item: (
            SEVERITY_ORDER[item.severity],
            item.file or "",
            item.line or 0,
        ),
    )
    return [
        finding.model_copy(update={"id": f"VULN-{index:03d}"})
        for index, finding in enumerate(ordered, start=1)
    ]


def _scan_id() -> str:
    return f"scan_{uuid.uuid4().hex[:16]}"


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _with_llm_meta(meta: dict[str, Any], llm_meta: dict[str, Any] | None) -> dict[str, Any]:
    if llm_meta is not None:
        meta = {**meta, "llm": llm_meta}
    return meta


def finalize_code_scan(
    *,
    code: str,
    language: str,
    developer_type: DeveloperType,
    findings: list[Vulnerability],
    meta: dict[str, Any],
    review: AIReview | None = None,
    llm_meta: dict[str, Any] | None = None,
) -> ScanResponse:
    prepared = _prepare(findings)
    score, grade = score_and_grade(prepared)
    summary = summarize(prepared, score)
    review = review or build_ai_review(prepared, "code")
    fix_prompt = build_code_fix_prompt(code, language, developer_type, prepared)

    return ScanResponse(
        scan_id=_scan_id(),
        scan_type="code",
        target=f"pasted {language} snippet",
        language=language,
        developer_type=developer_type,
        security_grade=grade,  # type: ignore[arg-type]
        score=score,
        summary=summary,
        vulnerabilities=prepared,
        ai_fix_prompt=fix_prompt,
        ai_review=review,
        generated_at=_timestamp(),
        engine=_engine_for(review),
        meta=_with_llm_meta(meta, llm_meta),
    )


def finalize_url_scan(
    *,
    target: str,
    developer_type: DeveloperType,
    findings: list[Vulnerability],
    meta: dict[str, Any],
    review: AIReview | None = None,
    llm_meta: dict[str, Any] | None = None,
) -> ScanResponse:
    prepared = _prepare(findings)
    score, grade = score_and_grade(prepared)
    summary = summarize(prepared, score)
    review = review or build_ai_review(prepared, "url")
    fix_prompt = build_url_fix_prompt(target, developer_type, prepared, meta)

    return ScanResponse(
        scan_id=_scan_id(),
        scan_type="url",
        target=target,
        language=None,
        developer_type=developer_type,
        security_grade=grade,  # type: ignore[arg-type]
        score=score,
        summary=summary,
        vulnerabilities=prepared,
        ai_fix_prompt=fix_prompt,
        ai_review=review,
        generated_at=_timestamp(),
        engine=_engine_for(review),
        meta=_with_llm_meta(meta, llm_meta),
    )


def finalize_project_scan(
    *,
    project_name: str,
    developer_type: DeveloperType,
    findings: list[Vulnerability],
    files: list[ScannedFileResult],
    dependencies: dict[str, Any] | None,
    meta: dict[str, Any],
    review: AIReview | None = None,
    llm_meta: dict[str, Any] | None = None,
) -> ScanResponse:
    prepared = _prepare(findings)
    score, grade = score_and_grade(prepared)
    summary = summarize(prepared, score)
    review = review or build_ai_review(prepared, "project")
    language = str(meta.get("languages", ["auto"])[0]) if meta.get("languages") else "auto"
    fix_prompt = build_project_fix_prompt(
        project_name, files, prepared, dependencies, developer_type
    )

    return ScanResponse(
        scan_id=_scan_id(),
        scan_type="project",
        target=f"{project_name} ({len(files)} files)",
        language=language,
        developer_type=developer_type,
        security_grade=grade,  # type: ignore[arg-type]
        score=score,
        summary=summary,
        vulnerabilities=prepared,
        ai_fix_prompt=fix_prompt,
        ai_review=review,
        generated_at=_timestamp(),
        engine=_engine_for(review),
        meta=_with_llm_meta(meta, llm_meta),
        files=files,
        dependencies=dependencies,
    )


def finalize_dependency_scan(
    *,
    developer_type: DeveloperType,
    findings: list[Vulnerability],
    report: dict[str, Any],
    meta: dict[str, Any] | None = None,
    review: AIReview | None = None,
    llm_meta: dict[str, Any] | None = None,
) -> ScanResponse:
    prepared = _prepare(findings)
    score, grade = score_and_grade(prepared)
    summary = summarize(prepared, score)
    review = review or build_ai_review(prepared, "dependencies")
    fix_prompt = build_dependency_fix_prompt(prepared, report, developer_type)
    manifests = report.get("manifests") or []
    payload_meta = {
        **(meta or {}),
        "dependencies": {
            key: report.get(key)
            for key in (
                "packages_checked",
                "offline",
                "errors",
                "hallucinated",
                "possible_typosquats",
            )
        },
    }

    return ScanResponse(
        scan_id=_scan_id(),
        scan_type="dependencies",
        target=", ".join(manifests) or "dependency manifests",
        language=None,
        developer_type=developer_type,
        security_grade=grade,  # type: ignore[arg-type]
        score=score,
        summary=summary,
        vulnerabilities=prepared,
        ai_fix_prompt=fix_prompt,
        ai_review=review,
        generated_at=_timestamp(),
        engine=_engine_for(review),
        meta=_with_llm_meta(payload_meta, llm_meta),
        dependencies=report,
    )
