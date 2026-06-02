from __future__ import annotations

import re
from typing import Iterable

from javasecatlas.models import Finding


class Rule:
    rule_id = "java.generic"
    title = "Generic Java security rule"
    severity = "medium"
    confidence = "medium"
    cwe: str | None = None
    tags: list[str] = []
    references: list[str] = []

    def scan(self, context) -> list[Finding]:
        raise NotImplementedError

    def finding(
        self,
        java_file,
        line_number: int,
        column: int,
        message: str,
        evidence: str,
        recommendation: str,
        severity: str | None = None,
        confidence: str | None = None,
    ) -> Finding:
        return Finding(
            rule_id=self.rule_id,
            title=self.title,
            severity=severity or self.severity,
            confidence=confidence or self.confidence,
            file=java_file.relative_path,
            line=line_number,
            column=column,
            message=message,
            evidence=evidence.strip(),
            recommendation=recommendation,
            cwe=self.cwe,
            tags=list(self.tags),
            references=list(self.references),
        )


def iter_line_matches(java_file, patterns: Iterable[str]):
    compiled = [re.compile(pattern) for pattern in patterns]
    for line_number, line in enumerate(java_file.lines, start=1):
        for pattern in compiled:
            match = pattern.search(line)
            if match:
                yield line_number, match.start() + 1, line, pattern.pattern


def window(java_file, line_number: int, radius: int = 6) -> str:
    start = max(1, line_number - radius)
    end = min(len(java_file.lines), line_number + radius)
    return "\n".join(java_file.lines[start - 1 : end])


def contains_any(text: str, needles: Iterable[str]) -> bool:
    lower = text.lower()
    return any(needle.lower() in lower for needle in needles)

