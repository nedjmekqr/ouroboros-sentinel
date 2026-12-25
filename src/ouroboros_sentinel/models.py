"""Domain data models for Ouroboros Sentinel."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List


@dataclass
class AuditFinding:
    """Single static-analysis or style finding emitted by OuroborosAuditor."""

    cwe_id: str
    severity: str
    lineno: int
    symbol: str
    message: str


@dataclass
class AuditReport:
    """Aggregated AST, PEP 8, and CWE security audit result."""

    passed: bool
    ast_valid: bool
    pep8_compliant: bool
    max_line_length_observed: int
    findings: List[AuditFinding] = field(default_factory=list)
    patch_sha256: str = ""

    @property
    def cwe_violation_count(self) -> int:
        return sum(1 for f in self.findings if f.cwe_id.startswith("CWE"))
