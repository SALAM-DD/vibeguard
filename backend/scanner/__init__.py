"""VibeGuard analysis engine (deterministic SAST + dependency audit + LLM review)."""

from __future__ import annotations

from scanner.dependencies import audit_dependencies
from scanner.llm import evaluate, provider_status
from scanner.project import scan_dependency_files, scan_project
from scanner.sast import bandit_available, run_deterministic, semgrep_available

__all__ = [
    "audit_dependencies",
    "bandit_available",
    "evaluate",
    "provider_status",
    "run_deterministic",
    "scan_dependency_files",
    "scan_project",
    "semgrep_available",
]


def engine_status() -> dict:
    return {
        "semgrep": semgrep_available(),
        "bandit": bandit_available(),
        "llm": provider_status(),
    }
