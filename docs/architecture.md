# Architecture

JavaSecAtlas v0.1.0 is intentionally small:

1. `scanner.py` discovers Java files, identifies build metadata, and extracts Spring/Shiro/Spring Security attack-surface data.
2. `rules/` contains built-in heuristic rules. Each rule receives a `ScanContext` and emits `Finding` objects.
3. `reporters.py` serializes one `ScanResult` into JSON, Markdown, HTML, and SARIF.
4. `triage.py` creates deterministic triage notes that can be placed in reports without calling an external AI provider.
5. `gui.py` exposes the scan result through a local browser workbench.
6. `agent.py` provides OpenAI-compatible review, source-file read requests, and multi-round AI-assisted triage.
7. `cli.py` wires the scan workflow into a stable command-line interface.

The project currently favors transparent, auditable heuristics over complex hidden behavior. This makes rule results easy to explain in interviews, reports, and pull requests.

## Data Flow

```text
target Java project
  -> discover *.java files
  -> extract routes/security annotations
  -> run built-in rules
  -> create ScanResult
  -> write JSON / Markdown / HTML / SARIF
  -> review findings in GUI
  -> optionally send findings to Agent for assisted triage
```

## Agent Review Flow

```text
finding + triage note + source context
  -> OpenAI-compatible chat completions API
  -> optional [FILE:relative/path.java] source read request
  -> bounded multi-round review
  -> rendered Markdown review in GUI
```

## Known Limits

- Java parsing is annotation- and line-oriented, not a full AST.
- Rules do not perform interprocedural taint tracking.
- Findings require human confirmation before vulnerability reporting.
- Exploitability depends on authentication, deployment, configuration, and reachable input paths.
- Agent output can be wrong and must be treated as review assistance, not vulnerability confirmation.
