"""Versioned report schema (ScanReport) + shared scan context."""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, computed_field

SCHEMA_VERSION = "1.1.0"  # bump MAJOR on breaking changes; diff_from_previous() enforces same MAJOR


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEV_PENALTY = {Severity.CRITICAL: 40, Severity.HIGH: 20, Severity.MEDIUM: 8, Severity.LOW: 3, Severity.INFO: 0}


class Category(str, Enum):
    EDGE = "edge_headers"
    BUNDLE = "client_bundle"
    API = "api_database"


class Remediation(BaseModel):
    summary: str
    file: str
    language: str = "text"
    before: str = ""
    after: str


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    category: Category
    # Logical resource (path / table / "bundle:<kind>"), NOT a hashed chunk URL.
    # Used for the fingerprint so findings stay stable across deploys.
    location: str = ""
    evidence: str = ""  # never contains secret values or row data (redacted)
    description: str = ""
    remediation: Optional[Remediation] = None

    @computed_field  # type: ignore[misc]
    @property
    def fingerprint(self) -> str:
        return hashlib.sha1(f"{self.rule_id}|{self.location}".encode()).hexdigest()[:16]


class FindingChange(BaseModel):
    fingerprint: str
    rule_id: str
    title: str
    from_severity: Severity
    to_severity: Severity


class ReportDiff(BaseModel):
    from_scan_id: str
    to_scan_id: str
    target: str
    comparable: bool  # False when profiles differ -> "resolved" is not computed
    new: list[Finding] = []
    resolved: list[Finding] = []
    unchanged: list[Finding] = []
    severity_changed: list[FindingChange] = []
    score_delta: dict[str, int] = {}
    summary: str = ""


class ScanReport(BaseModel):
    schema_version: str = SCHEMA_VERSION
    scan_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    profile: Literal["quick_headers", "full_audit"]
    target: str
    target_mode: Literal["verified", "local", "demo"]
    verification_method: str = ""
    ownership_acknowledged: bool = False
    started_at: datetime = Field(default_factory=_now)
    finished_at: Optional[datetime] = None
    categories_covered: list[Category] = []
    modules_run: list[str] = []
    notes: list[str] = []
    findings: list[Finding] = []
    scores: dict[str, int] = {}

    def finalize(self) -> "ScanReport":
        self.finished_at = _now()
        pen = {c: 0 for c in self.categories_covered}
        for f in self.findings:
            if f.category in pen:
                pen[f.category] += SEV_PENALTY[f.severity]
        scores = {c.value: max(0, 100 - p) for c, p in pen.items()}
        scores["overall"] = round(sum(scores.values()) / len(scores)) if scores else 100
        self.scores = scores
        return self

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    def diff_from_previous(self, previous: "ScanReport") -> ReportDiff:
        if previous.schema_version.split(".")[0] != self.schema_version.split(".")[0]:
            raise ValueError("Incompatible schema major versions")
        if previous.target != self.target:
            raise ValueError("Reports are for different targets")
        prev = {f.fingerprint: f for f in previous.findings}
        cur = {f.fingerprint: f for f in self.findings}
        comparable = previous.profile == self.profile
        new = [f for k, f in cur.items() if k not in prev]
        unchanged = [f for k, f in cur.items() if k in prev and prev[k].severity == f.severity]
        changed = [
            FindingChange(fingerprint=k, rule_id=f.rule_id, title=f.title,
                          from_severity=prev[k].severity, to_severity=f.severity)
            for k, f in cur.items() if k in prev and prev[k].severity != f.severity
        ]
        resolved = (
            [f for k, f in prev.items() if k not in cur and f.category in self.categories_covered]
            if comparable else []
        )
        delta = {k: v - previous.scores[k] for k, v in self.scores.items() if k in previous.scores}
        summary = (f"{len(new)} new, {len(resolved)} resolved, {len(changed)} severity change(s); "
                   f"overall score {delta.get('overall', 0):+d}"
                   + ("" if comparable else " (profiles differ: resolved not computed)"))
        return ReportDiff(from_scan_id=previous.scan_id, to_scan_id=self.scan_id, target=self.target,
                          comparable=comparable, new=new, resolved=resolved, unchanged=unchanged,
                          severity_changed=changed, score_delta=delta, summary=summary)


@dataclass
class ScanContext:
    """Mutable state shared between scan modules."""
    origin: str
    demo: bool = False
    home: Any = None  # Resp of GET /
    supabase_url: Optional[str] = None
    anon_key: Optional[str] = None
    api_routes: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
