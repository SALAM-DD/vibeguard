from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

from analysis import score_and_grade, summarize
from models import (
    ProjectFileInput,
    ScannedFileResult,
    Severity,
    Vulnerability,
)
from scanner.dependencies import audit_dependencies
from scanner.sast import run_deterministic

SKIP_PARTS = {
    "node_modules",
    ".git",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "coverage",
    "__pycache__",
    ".idea",
    ".vscode",
    ".turbo",
    "vendor",
    "bower_components",
}

LANGUAGE_BY_EXTENSION: dict[str, str] = {
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".py": "python",
    ".php": "php",
    ".java": "java",
    ".go": "go",
    ".rb": "ruby",
}

MANIFEST_NAMES = {"package.json", "requirements.txt"}

MAX_TOTAL_CHARS = 1_500_000
MAX_COMBINED_PROMPT_CHARS = 12_000
SEVERITY_ORDER: dict[Severity, int] = {"critical": 0, "high": 1, "medium": 2}


@dataclass
class ProjectScanOutcome:
    findings: list[Vulnerability] = field(default_factory=list)
    files: list[ScannedFileResult] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    dependencies: dict[str, Any] | None = None
    combined_code: str = ""
    primary_language: str = "auto"
    lines_scanned: int = 0


def _is_skipped_path(path: str) -> bool:
    return any(part in SKIP_PARTS for part in path.split("/"))


def _detect_language(path: str, hint: str) -> str | None:
    if hint and hint != "auto":
        return hint
    lowered = path.lower()
    for extension, language in LANGUAGE_BY_EXTENSION.items():
        if lowered.endswith(extension):
            return language
    return None


def _manifest_map(files: list[ProjectFileInput]) -> dict[str, str]:
    manifests: dict[str, str] = {}
    for item in files:
        if _is_skipped_path(item.path):
            continue
        name = item.path.rsplit("/", 1)[-1].lower()
        if name in MANIFEST_NAMES or (name.startswith("requirements") and name.endswith(".txt")):
            manifests[item.path] = item.content
    return manifests


def _build_file_result(
    item: ProjectFileInput,
    language: str,
    findings: list[Vulnerability],
    meta: dict[str, Any],
) -> ScannedFileResult:
    score, grade = score_and_grade(findings)
    summary = summarize(findings, score)
    sast = meta.get("sast") or {}
    return ScannedFileResult(
        path=item.path,
        language=language,
        security_grade=grade,  # type: ignore[arg-type]
        score=score,
        summary=summary,
        vulnerabilities=findings,
        lines_scanned=int(meta.get("lines_scanned") or item.content.count("\n") + 1),
        engines=list(sast.get("engines") or []),
    )


async def scan_project(
    files: list[ProjectFileInput],
    project_name: str,
    audit_deps: bool = True,
) -> ProjectScanOutcome:
    outcome = ProjectScanOutcome(meta={"project_name": project_name})
    selected: list[tuple[ProjectFileInput, str]] = []
    skipped: list[dict[str, str]] = []
    total_chars = 0

    for item in files:
        if _is_skipped_path(item.path):
            skipped.append({"path": item.path, "reason": "ignored directory"})
            continue
        if not item.content.strip():
            skipped.append({"path": item.path, "reason": "empty file"})
            continue
        language = _detect_language(item.path, item.language)
        if language is None:
            skipped.append({"path": item.path, "reason": "not a supported source file"})
            continue
        if total_chars + len(item.content) > MAX_TOTAL_CHARS:
            skipped.append({"path": item.path, "reason": "project size limit reached"})
            continue
        total_chars += len(item.content)
        selected.append((item, language))

    semaphore = asyncio.Semaphore(3)

    async def process(item: ProjectFileInput, language: str) -> tuple[ProjectFileInput, str, list[Vulnerability], dict[str, Any]]:
        async with semaphore:
            findings, meta = await asyncio.to_thread(run_deterministic, item.content, language)
        tagged = [finding.model_copy(update={"file": item.path}) for finding in findings]
        return item, language, tagged, meta

    results = await asyncio.gather(*(process(item, language) for item, language in selected))

    engines: set[str] = set()
    sast_notes: list[str] = []
    sast_available: dict[str, Any] = {}
    all_findings: list[Vulnerability] = []
    combined_parts: list[str] = []
    combined_size = 0
    language_counts: dict[str, int] = {}

    for item, language, findings, meta in results:
        outcome.files.append(_build_file_result(item, language, findings, meta))
        all_findings.extend(findings)
        outcome.lines_scanned += int(meta.get("lines_scanned") or 0)
        language_counts[language] = language_counts.get(language, 0) + 1
        sast = meta.get("sast") or {}
        engines.update(sast.get("engines") or [])
        sast_available.update(sast.get("available") or {})
        for note in sast.get("notes") or []:
            if note not in sast_notes:
                sast_notes.append(note)
        if combined_size < MAX_COMBINED_PROMPT_CHARS:
            chunk = f"// {item.path}\n{item.content[:4000]}"
            combined_parts.append(chunk)
            combined_size += len(chunk)

    manifest_files = _manifest_map(files)
    dependency_findings: list[Vulnerability] = []
    if manifest_files and audit_deps:
        dependency_findings, dependency_report = await audit_dependencies(manifest_files)
        outcome.dependencies = dependency_report
        manifest_hint = (dependency_report.get("manifests") or [None])[0]
        all_findings.extend(
            finding.model_copy(update={"file": manifest_hint}) for finding in dependency_findings
        )
        outcome.meta["dependency_summary"] = {
            "packages_checked": dependency_report.get("packages_checked", 0),
            "vulnerable": len(dependency_report.get("vulnerable") or []),
            "hallucinated": len(dependency_report.get("hallucinated") or []),
            "possible_typosquats": len(dependency_report.get("possible_typosquats") or []),
            "offline": dependency_report.get("offline", False),
        }

    all_findings.sort(key=lambda finding: (SEVERITY_ORDER[finding.severity], finding.file or "", finding.line or 0))
    outcome.findings = all_findings
    outcome.files.sort(key=lambda file: ({"F": 0, "D": 1, "C": 2, "B": 3, "A": 4}[file.security_grade], file.path))
    outcome.meta.update(
        {
            "files_scanned": len(outcome.files),
            "files_skipped": skipped[:20],
            "files_skipped_count": len(skipped),
            "lines_scanned": outcome.lines_scanned,
            "languages": sorted(language_counts, key=lambda name: language_counts[name], reverse=True),
            "engines": sorted(engines),
            "sast": {
                "available": sast_available,
                "notes": sast_notes[:6],
            },
        }
    )
    outcome.primary_language = max(language_counts, key=language_counts.get) if language_counts else "auto"
    outcome.combined_code = "\n\n".join(combined_parts)
    if not selected:
        outcome.meta["note"] = "No supported source files were found in the uploaded project."
    return outcome


async def scan_dependency_files(files: list[ProjectFileInput]) -> tuple[list[Vulnerability], dict[str, Any]]:
    manifests = _manifest_map(files)
    if not manifests:
        return [], {
            "manifests": [],
            "packages_checked": 0,
            "offline": False,
            "vulnerable": [],
            "hallucinated": [],
            "possible_typosquats": [],
            "packages": [],
            "errors": [],
            "note": "No package.json or requirements.txt was found in the upload.",
        }
    return await audit_dependencies(manifests)
