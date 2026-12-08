from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

DeveloperType = Literal["vibe", "frontend", "backend", "agent"]
Severity = Literal["critical", "high", "medium"]
Grade = Literal["A", "B", "C", "D", "F"]
ScanType = Literal["code", "url", "project", "dependencies"]


class CodeScanRequest(BaseModel):
    code: str = Field(
        ...,
        min_length=1,
        max_length=200_000,
        description="Source code to audit.",
    )
    language: str = Field(default="auto", max_length=32)
    developer_type: DeveloperType = "vibe"

    @field_validator("code")
    @classmethod
    def check_code_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Code must not be empty.")
        return value

    @field_validator("language")
    @classmethod
    def normalize_language(cls, value: str) -> str:
        return (value or "auto").strip().lower() or "auto"


class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    developer_type: DeveloperType = "vibe"

    @field_validator("url")
    @classmethod
    def normalize_url(cls, value: str) -> str:
        return value.strip()


class ProjectFileInput(BaseModel):
    path: str = Field(..., min_length=1, max_length=300)
    content: str = Field(..., max_length=200_000)
    language: str = Field(default="auto", max_length=32)

    @field_validator("path")
    @classmethod
    def normalize_path(cls, value: str) -> str:
        cleaned = value.strip().replace("\\", "/").lstrip("./")
        if not cleaned:
            raise ValueError("File path must not be empty.")
        if cleaned.startswith("/") or ".." in cleaned.split("/"):
            raise ValueError("File path must be relative and must not contain '..'.")
        return cleaned

    @field_validator("language")
    @classmethod
    def normalize_language(cls, value: str) -> str:
        return (value or "auto").strip().lower() or "auto"


class ProjectScanRequest(BaseModel):
    files: list[ProjectFileInput] = Field(..., min_length=1, max_length=50)
    project_name: str = Field(default="local project", max_length=120)
    developer_type: DeveloperType = "vibe"

    @field_validator("project_name")
    @classmethod
    def normalize_project_name(cls, value: str) -> str:
        return value.strip() or "local project"


class DependencyScanRequest(BaseModel):
    files: list[ProjectFileInput] = Field(..., min_length=1, max_length=20)
    developer_type: DeveloperType = "vibe"


class Vulnerability(BaseModel):
    id: str = ""
    rule_id: str
    title: str
    severity: Severity
    category: str
    cwe: str
    owasp: str
    line: int | None = None
    evidence: str | None = None
    explanation: str
    remediation: str
    file: str | None = None
    source: str | None = None


class ScanSummary(BaseModel):
    total: int
    critical: int
    high: int
    medium: int
    score: int
    headline: str


class AIReview(BaseModel):
    verdict: str
    architecture_notes: list[str]
    priority_order: list[str]
    simulated: bool = True
    model: str = "vibeguard-architect-sim-v1"


class ScannedFileResult(BaseModel):
    path: str
    language: str
    security_grade: Grade
    score: int
    summary: ScanSummary
    vulnerabilities: list[Vulnerability]
    lines_scanned: int
    engines: list[str] = Field(default_factory=list)


class ScanResponse(BaseModel):
    scan_id: str
    scan_type: ScanType
    target: str
    language: str | None = None
    developer_type: DeveloperType
    security_grade: Grade
    score: int
    summary: ScanSummary
    vulnerabilities: list[Vulnerability]
    ai_fix_prompt: str
    ai_review: AIReview
    generated_at: str
    engine: str
    meta: dict[str, Any] = Field(default_factory=dict)
    files: list[ScannedFileResult] = Field(default_factory=list)
    dependencies: dict[str, Any] | None = None


class ErrorResponse(BaseModel):
    detail: str
    hint: str | None = None
