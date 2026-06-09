# JavaSecAtlas v1.2.0 Release Notes

JavaSecAtlas v1.2.0 repositions the project as a Java/Spring audit workbench with external SARIF import support.

## Highlights

- Import SARIF 2.1.0 results from Semgrep and CodeQL.
- Normalize external SARIF results into JavaSecAtlas `Finding` objects.
- Prefix imported rule IDs with `external.<tool>.`.
- Preserve external tool tags such as `external-sarif`, `tool:semgrep`, and `tool:codeql`.
- Merge imported findings with native JavaSecAtlas findings in JSON, Markdown, HTML, and SARIF reports.

This release is an orchestration and audit workflow update. JavaSecAtlas does not replace Semgrep, CodeQL, Fortify, or other dedicated SAST tools.
