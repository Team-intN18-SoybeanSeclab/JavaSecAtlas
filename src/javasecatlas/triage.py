from __future__ import annotations

from .models import Finding


def triage_note(finding: Finding) -> str:
    """Return a deterministic triage note suitable for an audit report."""
    source_hint = "request parameters, body fields, path variables, headers, or uploaded file metadata"
    sink_hint = {
        "java.ssrf.network-sink": "network client / URL connection sink",
        "java.xxe.insecure-parser": "XML parser construction and parse flow",
        "java.spel.expression-injection": "Spring expression parser sink",
        "java.path-traversal.filesystem-sink": "filesystem read/write sink",
        "java.file-upload.unsafe-write": "uploaded file write sink",
    }.get(finding.rule_id, "security-sensitive sink")

    return (
        f"Review whether {source_hint} can reach the {sink_hint}. "
        "Confirm authentication and authorization requirements, validate exploit preconditions, "
        "then check whether existing normalization, allowlist, or hardening logic eliminates the risk."
    )

