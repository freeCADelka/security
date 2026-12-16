from dataclasses import dataclass
from typing import Protocol

@dataclass(frozen=True)
class ReviewInput:
    base_sha: str
    head_sha: str
    changed_text: tuple[tuple[str, str], ...]
    policy_version: str

@dataclass(frozen=True)
class Finding:
    rule: str
    path: str
    line: int
    severity: str

@dataclass(frozen=True)
class ReviewReport:
    engine: str
    llm_used: bool
    findings: tuple[Finding, ...]
    decision: str
    engineering_verdict: str = "not_assessed"

class Provider(Protocol):
    def analyze(self, request: ReviewInput) -> ReviewReport: ...
