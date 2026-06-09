from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from .models import Finding


SEVERITY_BY_LEVEL = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "low",
}


def load_sarif_findings(path: Path) -> list[Finding]:
    """Load external SARIF 2.1.0 results as JavaSecAtlas findings."""
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError(f"SARIF document must be a JSON object: {path}")

    findings: list[Finding] = []
    for run in _as_list(document.get("runs")):
        if not isinstance(run, dict):
            continue

        tool = _tool_name(run)
        rules_by_id, rules_by_index = _rules_for_run(run)

        for result in _as_list(run.get("results")):
            if not isinstance(result, dict):
                continue

            raw_rule_id = _result_rule_id(result, rules_by_index)
            rule = _rule_for_result(result, raw_rule_id, rules_by_id, rules_by_index)
            file, line, column, evidence = _primary_location(result)
            message = _message_text(result.get("message")) or _title(rule, raw_rule_id)
            tags = _tags(rule, result, tool)

            findings.append(
                Finding(
                    rule_id=_external_rule_id(tool, raw_rule_id),
                    title=_title(rule, raw_rule_id),
                    severity=_severity(result, rule),
                    confidence=_confidence(rule, result),
                    file=file,
                    line=line,
                    column=column,
                    message=message,
                    evidence=evidence or message,
                    recommendation=_recommendation(rule, tool),
                    cwe=_cwe_from_tags(tags),
                    tags=tags,
                    references=_references(rule),
                )
            )

    return findings


def _rules_for_run(run: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    tool = _as_dict(run.get("tool"))
    driver = _as_dict(tool.get("driver"))
    rules = [rule for rule in _as_list(driver.get("rules")) if isinstance(rule, dict)]

    for extension in _as_list(tool.get("extensions")):
        extension_rules = _as_list(_as_dict(extension).get("rules"))
        rules.extend(rule for rule in extension_rules if isinstance(rule, dict))

    rules_by_id: dict[str, dict[str, Any]] = {}
    for rule in rules:
        rule_id = _string(rule.get("id"))
        if rule_id and rule_id not in rules_by_id:
            rules_by_id[rule_id] = rule
    return rules_by_id, rules


def _rule_for_result(
    result: dict[str, Any],
    rule_id: str,
    rules_by_id: dict[str, dict[str, Any]],
    rules_by_index: list[dict[str, Any]],
) -> dict[str, Any]:
    if rule_id in rules_by_id:
        return rules_by_id[rule_id]

    rule_reference = _as_dict(result.get("rule"))
    referenced_id = _string(rule_reference.get("id"))
    if referenced_id in rules_by_id:
        return rules_by_id[referenced_id]

    referenced_index = _int(rule_reference.get("index"), -1)
    if 0 <= referenced_index < len(rules_by_index):
        return rules_by_index[referenced_index]

    rule_index = _int(result.get("ruleIndex"), -1)
    if 0 <= rule_index < len(rules_by_index):
        return rules_by_index[rule_index]

    return {}


def _result_rule_id(result: dict[str, Any], rules_by_index: list[dict[str, Any]]) -> str:
    rule_id = _string(result.get("ruleId"))
    if rule_id:
        return rule_id

    rule_reference = _as_dict(result.get("rule"))
    rule_id = _string(rule_reference.get("id"))
    if rule_id:
        return rule_id

    rule_index = _int(result.get("ruleIndex"), -1)
    if 0 <= rule_index < len(rules_by_index):
        return _string(rules_by_index[rule_index].get("id")) or "unknown-rule"

    return "unknown-rule"


def _tool_name(run: dict[str, Any]) -> str:
    driver = _as_dict(_as_dict(run.get("tool")).get("driver"))
    identity = " ".join(
        part
        for part in [
            _string(driver.get("name")),
            _string(driver.get("fullName")),
            _string(driver.get("organization")),
            _string(driver.get("informationUri")),
        ]
        if part
    ).lower()

    if "semgrep" in identity:
        return "semgrep"
    if "codeql" in identity or "code ql" in identity:
        return "codeql"

    name = _string(driver.get("name")) or "sarif"
    slug = re.sub(r"[^a-z0-9._-]+", "-", name.lower()).strip("-._")
    return slug or "sarif"


def _external_rule_id(tool: str, rule_id: str) -> str:
    rule_id = rule_id.strip() or "unknown-rule"
    if rule_id.startswith("external."):
        return rule_id
    return f"external.{tool}.{rule_id}"


def _severity(result: dict[str, Any], rule: dict[str, Any]) -> str:
    level = _string(result.get("level")).lower()
    if not level:
        level = _string(_as_dict(rule.get("defaultConfiguration")).get("level")).lower()
    return SEVERITY_BY_LEVEL.get(level, "low")


def _title(rule: dict[str, Any], rule_id: str) -> str:
    return (
        _message_text(rule.get("shortDescription"))
        or _message_text(rule.get("fullDescription"))
        or _string(rule.get("name"))
        or rule_id
        or "External SARIF finding"
    )


def _recommendation(rule: dict[str, Any], tool: str) -> str:
    help_text = _message_text(rule.get("help"))
    if help_text:
        return help_text

    help_uri = _string(rule.get("helpUri"))
    if help_uri:
        return f"Review external rule guidance: {help_uri}"

    return f"Review this finding in the source SARIF tool ({tool}) and validate it in context."


def _references(rule: dict[str, Any]) -> list[str]:
    references: list[str] = []
    _append_unique(references, _string(rule.get("helpUri")))

    properties = _as_dict(rule.get("properties"))
    for item in _as_list(properties.get("references")):
        if isinstance(item, str):
            _append_unique(references, item)
        elif isinstance(item, dict):
            _append_unique(references, _string(item.get("url")))
            _append_unique(references, _string(item.get("uri")))

    return references


def _tags(rule: dict[str, Any], result: dict[str, Any], tool: str) -> list[str]:
    tags = ["external-sarif", f"tool:{tool}"]
    for properties in [_as_dict(rule.get("properties")), _as_dict(result.get("properties"))]:
        for tag in _as_list(properties.get("tags")):
            if isinstance(tag, str):
                _append_unique(tags, tag)
    return tags


def _confidence(rule: dict[str, Any], result: dict[str, Any]) -> str:
    for properties in [_as_dict(rule.get("properties")), _as_dict(result.get("properties"))]:
        precision = _string(properties.get("precision"))
        if precision:
            return precision.lower()
        confidence = _string(properties.get("confidence"))
        if confidence:
            return confidence.lower()
    return "medium"


def _cwe_from_tags(tags: list[str]) -> str | None:
    for tag in tags:
        match = re.search(r"\bcwe[-_/ ]?0*(\d+)\b", tag, flags=re.IGNORECASE)
        if match:
            return f"CWE-{match.group(1)}"
    return None


def _primary_location(result: dict[str, Any]) -> tuple[str, int, int, str]:
    for location in _as_list(result.get("locations")):
        physical = _as_dict(_as_dict(location).get("physicalLocation"))
        artifact = _as_dict(physical.get("artifactLocation"))
        region = _as_dict(physical.get("region"))
        context_region = _as_dict(physical.get("contextRegion"))

        uri = _string(artifact.get("uri"))
        if not uri and not region:
            continue

        evidence = (
            _snippet_text(region)
            or _snippet_text(context_region)
            or _string(region.get("message"))
        )
        return (
            unquote(uri),
            _int(region.get("startLine"), 0),
            _int(region.get("startColumn"), 0),
            evidence,
        )

    return "", 0, 0, ""


def _snippet_text(region: dict[str, Any]) -> str:
    return _string(_as_dict(region.get("snippet")).get("text"))


def _message_text(value: Any) -> str:
    value = _as_dict(value)
    return _string(value.get("text")) or _string(value.get("markdown"))


def _string(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _append_unique(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)
