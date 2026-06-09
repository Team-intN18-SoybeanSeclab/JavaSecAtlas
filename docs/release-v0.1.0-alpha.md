# JavaSecAtlas v0.1.0-alpha

JavaSecAtlas v0.1.0-alpha is the first public alpha release of a lightweight Java security audit workspace for attack-surface extraction, heuristic SAST rules, local review, AI-assisted triage, and report generation.

## Highlights

- Java project metadata detection for Maven and Gradle projects.
- Spring route extraction for common mapping annotations.
- Shiro and Spring Security authorization annotation extraction.
- Built-in heuristic Java security rules:
  - SSRF network sinks.
  - XXE-prone XML parser configuration.
  - SpEL expression injection.
  - Path traversal filesystem sinks.
  - Unsafe file upload writes.
- JSON, Markdown, HTML, and SARIF report generation.
- Deterministic triage notes with source/sink context, exploitability questions, and remediation guidance.
- Local browser GUI workbench with target selection, severity summary, finding details, source context, keyboard navigation, and streaming review output.
- OpenAI-compatible AI Agent review with model configuration, single-finding review, batch review, source-file read requests, multi-round analysis, and session persistence.
- Windows launchers for quick GUI and CLI usage.
- Vulnerable Spring demo project for smoke testing.
- Unit tests and GitHub Actions CI workflow.
- Screenshot gallery for GUI overview, finding detail, Agent review, HTML report, and SARIF report.
- Project brief, demo result page, and 5-minute walkthrough for portfolio and interview preparation.

## Fixes

- Fixed GUI scan completion status rendering by computing severity counters before formatting the completion message.
- Streaming Agent review now falls back to an offline review record when no API configuration is present.

## Quick Start

```powershell
.\launch.ps1
.\launch.ps1 scan
```

Manual usage:

```powershell
python -m pip install -e .
python -m javasecatlas gui --target examples/spring-vuln-demo
python -m javasecatlas scan --target examples/spring-vuln-demo --out reports --format all
```

## Verified Demo Result

- Target: `examples/spring-vuln-demo`
- Java files: 2
- Spring routes: 5
- Findings: 14
- Output formats: JSON, Markdown, HTML, SARIF
- Tests: `python -m unittest discover -s tests`, 4 tests passed

## Security and Scope

JavaSecAtlas is intended for authorized code audit, internal AppSec workflows, open-source security research, and defensive rule development.

This release uses practical heuristic scanning and AI-assisted review. It does not claim full interprocedural taint analysis, automatic exploit confirmation, or replacement of CodeQL, Semgrep, or commercial SAST tools.

Findings should be treated as audit leads that require human validation.

## Known Limitations

- CodeQL and Semgrep SARIF import/merge is planned but not implemented in this release.
- Dubbo and Shiro-specific deep attack-surface extractors are planned but not implemented in this release.
- Java parsing is intentionally lightweight in this alpha and may miss complex framework patterns.
- Rule configuration and source/sink customization are planned for a future release.
- GUI/report screenshots are included, but should be refreshed after major UI changes.

## Next

- Add an English README.
- Validate the scanner against Apache Shiro and Apache Dubbo in a read-only, responsible research workflow.
- Build a v0.2 roadmap around SARIF import, configurable rules, better Java parsing, finding status workflow, and regression samples.

