from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path

from .models import Finding, ScanResult
from .triage import triage_note


def write_reports(result: ScanResult, output_dir: Path, formats: list[str]) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    if "all" in formats:
        formats = ["json", "markdown", "html", "sarif"]

    written: list[Path] = []
    for report_format in formats:
        if report_format == "json":
            written.append(write_json(result, output_dir / "javasecatlas-report.json"))
        elif report_format in {"md", "markdown"}:
            written.append(write_markdown(result, output_dir / "javasecatlas-report.md"))
        elif report_format == "html":
            written.append(write_html(result, output_dir / "javasecatlas-report.html"))
        elif report_format == "sarif":
            written.append(write_sarif(result, output_dir / "javasecatlas-report.sarif"))
        else:
            raise ValueError(f"Unsupported report format: {report_format}")
    return written


def write_json(result: ScanResult, path: Path) -> Path:
    path.write_text(
        json.dumps(result.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return path


def write_markdown(result: ScanResult, path: Path) -> Path:
    counts = Counter(item.severity for item in result.findings)
    lines = [
        "# JavaSecAtlas Audit Report",
        "",
        f"- Project root: `{result.project.root}`",
        f"- Build systems: `{', '.join(result.project.build_systems)}`",
        f"- Java files scanned: `{result.project.java_files}`",
        f"- Routes extracted: `{len(result.routes)}`",
        f"- Findings: `{len(result.findings)}`",
        f"- Severity: high `{counts.get('high', 0)}`, medium `{counts.get('medium', 0)}`, low `{counts.get('low', 0)}`",
        f"- Generated at: `{result.generated_at}`",
        "",
        "## Attack Surface",
        "",
    ]

    if result.routes:
        lines.extend(["| Method | Path | Handler | File | Security |", "|---|---|---|---|---|"])
        for route in result.routes:
            lines.append(
                "| "
                + " | ".join(
                    [
                        ", ".join(route.http_methods),
                        f"`{route.path}`",
                        f"`{route.controller}.{route.handler}`",
                        f"`{route.file}:{route.line}`",
                        html.escape(", ".join(route.security_annotations) or "-"),
                    ]
                )
                + " |"
            )
    else:
        lines.append("No Spring MVC/WebFlux route annotations were found.")

    lines.extend(["", "## Security Annotations", ""])
    if result.security_annotations:
        lines.extend(["| Symbol | Annotation | File |", "|---|---|---|"])
        for annotation in result.security_annotations:
            lines.append(
                f"| `{annotation.symbol}` | `{annotation.annotation}` | `{annotation.file}:{annotation.line}` |"
            )
    else:
        lines.append("No Shiro/Spring Security annotations were found.")

    lines.extend(["", "## Findings", ""])
    if result.findings:
        for index, finding in enumerate(result.findings, start=1):
            lines.extend(_finding_markdown(index, finding))
    else:
        lines.append("No findings were produced by the enabled heuristic rules.")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _finding_markdown(index: int, finding: Finding) -> list[str]:
    return [
        f"### {index}. {finding.title}",
        "",
        f"- Rule: `{finding.rule_id}`",
        f"- Severity: `{finding.severity}`",
        f"- Confidence: `{finding.confidence}`",
        f"- Location: `{finding.file}:{finding.line}:{finding.column}`",
        f"- CWE: `{finding.cwe or '-'}`",
        f"- Message: {finding.message}",
        f"- Evidence: `{finding.evidence}`",
        f"- Triage: {triage_note(finding)}",
        f"- Recommendation: {finding.recommendation}",
        "",
    ]


def write_html(result: ScanResult, path: Path) -> Path:
    counts = Counter(item.severity for item in result.findings)
    finding_cards = "\n".join(_finding_html(item) for item in result.findings)
    route_rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(', '.join(route.http_methods))}</td>"
        f"<td><code>{html.escape(route.path)}</code></td>"
        f"<td><code>{html.escape(route.controller)}.{html.escape(route.handler)}</code></td>"
        f"<td><code>{html.escape(route.file)}:{route.line}</code></td>"
        f"<td>{html.escape(', '.join(route.security_annotations) or '-')}</td>"
        "</tr>"
        for route in result.routes
    )
    annotation_rows = "\n".join(
        "<tr>"
        f"<td><code>{html.escape(item.symbol)}</code></td>"
        f"<td><code>{html.escape(item.annotation)}</code></td>"
        f"<td><code>{html.escape(item.file)}:{item.line}</code></td>"
        "</tr>"
        for item in result.security_annotations
    )

    document = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>JavaSecAtlas Audit Report</title>
  <style>
    body {{ margin: 0; font: 14px/1.55 system-ui, -apple-system, Segoe UI, sans-serif; color: #17202a; background: #f6f8fa; }}
    header {{ background: #111827; color: #f9fafb; padding: 28px 36px; }}
    main {{ max-width: 1180px; margin: 0 auto; padding: 28px; }}
    h1, h2, h3 {{ margin: 0 0 12px; }}
    section {{ margin: 0 0 28px; }}
    .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }}
    .metric, .finding {{ background: #fff; border: 1px solid #d8dee4; border-radius: 8px; padding: 14px 16px; }}
    .metric strong {{ display: block; font-size: 24px; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #d8dee4; }}
    th, td {{ text-align: left; border-bottom: 1px solid #d8dee4; padding: 9px 10px; vertical-align: top; }}
    th {{ background: #eef2f7; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; }}
    .severity-high {{ border-left: 5px solid #dc2626; }}
    .severity-medium {{ border-left: 5px solid #f59e0b; }}
    .severity-low {{ border-left: 5px solid #2563eb; }}
    .meta {{ color: #57606a; }}
  </style>
</head>
<body>
  <header>
    <h1>JavaSecAtlas Audit Report</h1>
    <div class="meta">Generated at {html.escape(result.generated_at)}</div>
  </header>
  <main>
    <section class="summary">
      <div class="metric"><span>Java files</span><strong>{result.project.java_files}</strong></div>
      <div class="metric"><span>Routes</span><strong>{len(result.routes)}</strong></div>
      <div class="metric"><span>Findings</span><strong>{len(result.findings)}</strong></div>
      <div class="metric"><span>High / Medium / Low</span><strong>{counts.get('high', 0)} / {counts.get('medium', 0)} / {counts.get('low', 0)}</strong></div>
    </section>
    <section>
      <h2>Attack Surface</h2>
      <table>
        <thead><tr><th>Method</th><th>Path</th><th>Handler</th><th>File</th><th>Security</th></tr></thead>
        <tbody>{route_rows or '<tr><td colspan="5">No route annotations found.</td></tr>'}</tbody>
      </table>
    </section>
    <section>
      <h2>Security Annotations</h2>
      <table>
        <thead><tr><th>Symbol</th><th>Annotation</th><th>File</th></tr></thead>
        <tbody>{annotation_rows or '<tr><td colspan="3">No security annotations found.</td></tr>'}</tbody>
      </table>
    </section>
    <section>
      <h2>Findings</h2>
      {finding_cards or '<p>No findings were produced by the enabled heuristic rules.</p>'}
    </section>
  </main>
</body>
</html>
"""
    path.write_text(document, encoding="utf-8")
    return path


def _finding_html(finding: Finding) -> str:
    return f"""
<article class="finding severity-{html.escape(finding.severity)}">
  <h3>{html.escape(finding.title)}</h3>
  <p class="meta"><code>{html.escape(finding.rule_id)}</code> · {html.escape(finding.severity)} · {html.escape(finding.confidence)} · <code>{html.escape(finding.file)}:{finding.line}:{finding.column}</code></p>
  <p>{html.escape(finding.message)}</p>
  <p><strong>Evidence:</strong> <code>{html.escape(finding.evidence)}</code></p>
  <p><strong>Triage:</strong> {html.escape(triage_note(finding))}</p>
  <p><strong>Recommendation:</strong> {html.escape(finding.recommendation)}</p>
</article>
"""


def write_sarif(result: ScanResult, path: Path) -> Path:
    rules = {}
    for finding in result.findings:
        rules[finding.rule_id] = {
            "id": finding.rule_id,
            "name": finding.title,
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.recommendation},
            "helpUri": finding.references[0] if finding.references else "",
            "properties": {
                "tags": finding.tags,
                "precision": finding.confidence,
                "problem.severity": finding.severity,
            },
        }

    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": result.tool,
                        "version": result.version,
                        "informationUri": "https://github.com/Team-intN18-SoybeanSeclab/JavaSecAtlas",
                        "rules": list(rules.values()),
                    }
                },
                "results": [
                    {
                        "ruleId": finding.rule_id,
                        "level": _sarif_level(finding.severity),
                        "message": {"text": finding.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": finding.file},
                                    "region": {
                                        "startLine": finding.line,
                                        "startColumn": finding.column,
                                    },
                                }
                            }
                        ],
                        "properties": {
                            "evidence": finding.evidence,
                            "confidence": finding.confidence,
                            "triage": triage_note(finding),
                            "recommendation": finding.recommendation,
                        },
                    }
                    for finding in result.findings
                ],
            }
        ],
    }
    path.write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def _sarif_level(severity: str) -> str:
    return {"high": "error", "medium": "warning", "low": "note"}.get(severity, "warning")

