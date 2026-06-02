from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class ProjectInfo:
    root: str
    build_systems: list[str] = field(default_factory=list)
    java_files: int = 0
    scanned_files: list[str] = field(default_factory=list)


@dataclass
class Route:
    file: str
    line: int
    controller: str
    handler: str
    http_methods: list[str]
    path: str
    security_annotations: list[str] = field(default_factory=list)


@dataclass
class SecurityAnnotation:
    file: str
    line: int
    symbol: str
    annotation: str


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    confidence: str
    file: str
    line: int
    column: int
    message: str
    evidence: str
    recommendation: str
    cwe: str | None = None
    tags: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    project: ProjectInfo
    routes: list[Route]
    security_annotations: list[SecurityAnnotation]
    findings: list[Finding]
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    tool: str = "JavaSecAtlas"
    version: str = "0.1.0"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

