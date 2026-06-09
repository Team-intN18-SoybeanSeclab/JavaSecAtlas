# Changelog

All notable changes to JavaSecAtlas will be documented in this file.

## [v0.1.0-alpha] - 2026-06-02

### Added

- Initial public alpha release of JavaSecAtlas, a lightweight Java security audit workspace.
- Java project metadata detection for Maven and Gradle projects.
- Spring route extraction for common mapping annotations, including `@RequestMapping`, `@GetMapping`, `@PostMapping`, `@PutMapping`, `@DeleteMapping`, and `@PatchMapping`.
- Shiro and Spring Security authorization annotation extraction for common patterns such as `@RequiresPermissions`, `@RequiresRoles`, `@PreAuthorize`, `@Secured`, and `@RolesAllowed`.
- Built-in heuristic Java security rules for:
  - SSRF network sinks.
  - XXE-prone XML parser configuration.
  - SpEL expression injection.
  - Path traversal filesystem sinks.
  - Unsafe file upload writes.
- JSON, Markdown, HTML, and SARIF report generation.
- Deterministic triage notes with source/sink context, exploitability questions, and remediation guidance.
- Local browser GUI workbench with target selection, severity summary, finding details, source context, keyboard navigation, and streaming review output.
- OpenAI-compatible AI Agent review support with model configuration, single-finding review, batch review, source-file read requests, multi-round analysis, and session persistence.
- Windows launchers for quick GUI and CLI usage via `launch.bat` and `launch.ps1`.
- Vulnerable Spring demo project for smoke testing.
- Unit tests and GitHub Actions CI workflow.
- Architecture and rule-authoring documentation.
- Demo result documentation for the built-in Spring vulnerable project.
- Project brief, 5-minute walkthrough, release notes, and screenshot asset placeholders for portfolio/release preparation.
- README sections for verifiable status, demo output, showcase materials, and capability boundaries.
- README screenshot gallery covering GUI overview, finding detail, Agent review, HTML report, and SARIF report.

### Fixed

- Fixed GUI scan completion status rendering by computing severity counters before formatting the completion message.
- Streaming Agent review now falls back to an offline review record when no API configuration is present, matching the non-streaming review behavior.

### Security and Scope

- JavaSecAtlas is intended for authorized code audit, internal AppSec workflows, open-source security research, and defensive rule development.
- This release uses practical heuristic scanning and AI-assisted review. It does not claim full interprocedural taint analysis, automatic exploit confirmation, or replacement of CodeQL, Semgrep, or commercial SAST tools.
- Findings should be treated as audit leads that require human validation.

### Known Limitations

- CodeQL and Semgrep SARIF import/merge is planned but not implemented in this release.
- Dubbo and Shiro-specific deep attack-surface extractors are planned but not implemented in this release.
- Java parsing is intentionally lightweight in this alpha and may miss complex framework patterns.
- Rule configuration and source/sink customization are planned for a future release.

### Next

- Add an English README.
- Validate the scanner against Apache Shiro and Apache Dubbo in a read-only, responsible research workflow.
- Build a v0.2 roadmap around SARIF import, configurable rules, better Java parsing, and regression samples.
