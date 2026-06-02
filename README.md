# JavaSecAtlas

JavaSecAtlas is a lightweight Java security audit workspace for attack-surface extraction, heuristic SAST rules, browser-based triage, AI-powered Agent review, and report generation.

It is designed for Java/Spring code review workflows where an auditor wants a quick local map of exposed routes, security annotations, suspicious sinks, source context, and AI-assisted triage notes before deeper manual analysis.

> Status: `v0.1.0-alpha`. This project uses practical heuristic rules with optional AI review. It does not claim full taint analysis or exploitability confirmation.

## What It Does

- Detects Java project metadata such as Maven and Gradle files.
- Extracts Spring route mappings from `@RequestMapping`, `@GetMapping`, `@PostMapping`, `@PutMapping`, `@DeleteMapping`, and `@PatchMapping`.
- Extracts common authorization annotations such as Shiro `@RequiresPermissions`, Shiro `@RequiresRoles`, Spring Security `@PreAuthorize`, `@Secured`, and `@RolesAllowed`.
- Runs built-in Java security rules for SSRF, XXE, SpEL injection, path traversal, and unsafe file upload.
- Generates JSON, Markdown, HTML, and SARIF reports.
- Provides a local browser GUI with one-click launch, folder picker, severity-colored metrics, keyboard navigation, and real-time streaming.
- Built-in AI Agent review via any OpenAI-compatible API — configure directly in the GUI.
- Agent can read any project source file on demand during review (multi-turn tool-use).
- Batch review all findings at once.
- Session persistence — auto-saves API config, model, and last target between restarts.
- Includes a vulnerable Spring demo project for smoke testing.

## Quick Start

### One-Click Launch (Windows)

Double-click `launch.bat` in the project root, or run from terminal:

```powershell
.\launch.ps1           # GUI workbench (demo target)
.\launch.ps1 scan      # CLI scanner (demo target)
```

With a custom target:

```powershell
.\launch.ps1 gui --target C:\path\to\spring-app
.\launch.ps1 scan --target C:\path\to\spring-app --out audit-output --format all
```

### Manual Launch

Launch the local audit workbench:

```powershell
python -m pip install -e .
python -m javasecatlas gui --target examples/spring-vuln-demo
```

Without installing the package:

```powershell
$env:PYTHONPATH="src"
python -m javasecatlas gui --target examples/spring-vuln-demo
```

The GUI starts on `http://127.0.0.1:8765/` by default and auto-scans the target on load.

Run the CLI scanner:

```powershell
python -m javasecatlas scan --target examples/spring-vuln-demo --out reports --format all
```

Without installing the package:

```powershell
$env:PYTHONPATH="src"
python -m javasecatlas scan --target examples/spring-vuln-demo --out reports --format all
```

Generated reports:

```text
reports/
  javasecatlas-report.json
  javasecatlas-report.md
  javasecatlas-report.html
  javasecatlas-report.sarif
```

## GUI Workbench

### Keyboard Shortcuts

| Key | Action |
|-----|--------|
| `j` / `↓` | Next finding |
| `k` / `↑` | Previous finding |
| `r` / `Enter` | Trigger Agent review on selected finding |

### Target Selection

Click the **浏览...** button next to the target input to open a native folder picker — no need to type absolute paths manually.

### Metrics Dashboard

Severity breakdown with color-coded counts: **High** (red), **Medium** (orange), **Low** (blue).

### Session Persistence

API config, model, timeout, and last target directory are automatically saved to `.javasecatlas_session.json` and restored on next launch.

## Example Output

The bundled demo intentionally contains five classes of findings:

- `java.ssrf.network-sink`
- `java.xxe.insecure-parser`
- `java.spel.expression-injection`
- `java.path-traversal.filesystem-sink`
- `java.file-upload.unsafe-write`

Each finding includes:

- Rule ID.
- Severity and confidence.
- File, line, and column.
- Evidence line.
- Triage note.
- Remediation recommendation.
- CWE mapping where applicable.

## CLI

```text
python -m javasecatlas gui --target <project-dir>
python -m javasecatlas scan --target <project-dir> --out <output-dir> --format all
```

GUI options:

```text
--target, -t    Default target Java project directory.
--host          HTTP host. Default: 127.0.0.1.
--port          HTTP port. Default: 8765.
--no-browser    Do not auto-open the browser.
```

Scan options:

```text
--target, -t    Target Java project directory.
--out, -o       Output directory. Default: reports.
--format, -f    all, json, markdown, md, html, or sarif. Can be passed multiple times.
--fail-on       none, high, medium, or low. Return non-zero when findings meet the threshold.
```

Examples:

```powershell
python -m javasecatlas gui -t examples/spring-vuln-demo
python -m javasecatlas scan -t examples/spring-vuln-demo -o reports -f html -f sarif
python -m javasecatlas scan -t C:\path\to\spring-app -o audit-output --fail-on high
```

## Agent Review

The Agent module sends findings to any OpenAI-compatible chat completions API for deep security review. If no Agent is configured, the GUI produces an offline review note.

### GUI Configuration (Recommended)

Open the **Agent 配置** panel in the sidebar:

1. Fill in **API 地址** (e.g. `https://api.openai.com/v1`) and **API Key**
2. Click **获取模型列表** to fetch available models from the API
3. Select a model from the dropdown
4. Click **保存**

### Review Features

- **Real-time streaming** — See the AI's response appear character by character with a progress spinner.
- **File reading** — The Agent can request any project source file by writing `[FILE:relative/path.java]` in its response. The backend reads and feeds it back for further analysis (up to 5 turns).
- **Batch review** — Click **复核全部** to send all findings sequentially and get a combined report.
- **Markdown rendering** — AI responses with headings, code blocks, bold, lists are rendered as formatted HTML.
- **Chinese-optimized prompts** — The system prompt instructs the Agent to respond in Chinese with a structured audit format covering reachability, exploit conditions, false-positive checks, fix plan, and regression test.

### Environment Variable Configuration

Alternatively, configure via environment variables:

| Variable | Description | Example |
|---|---|---|
| `JAVASECATLAS_API_URL` | API base URL | `https://api.openai.com/v1` |
| `JAVASECATLAS_API_KEY` | API key | `sk-...` |
| `JAVASECATLAS_MODEL` | Model name | `gpt-4o` |
| `JAVASECATLAS_AGENT_TIMEOUT` | Timeout seconds | `120` |

Or use the legacy command-line mode:

| Variable | Description |
|---|---|
| `JAVASECATLAS_AGENT_CMD` | Shell command receiving JSON on stdin |

## Rule Model

JavaSecAtlas v0.1.0 rules are intentionally simple and auditable:

1. Find sensitive Java/Spring APIs.
2. Check nearby code for request-controlled inputs.
3. Check nearby code for common hardening patterns.
4. Emit a finding with confidence and remediation guidance.

This keeps the tool useful for audit preparation, report generation, and rule prototyping without pretending to replace CodeQL, Semgrep, or a full interprocedural data-flow engine.

## Project Structure

```text
JavaSecAtlas/
  launch.bat                  # One-click Windows launcher
  launch.ps1                  # PowerShell launcher
  src/javasecatlas/
    agent.py                  # AI agent: API review, file reading, streaming
    cli.py                    # CLI argument parser
    gui.py                    # Browser GUI + HTTP server
    scanner.py                # Core scanner: file/route/annotation extraction
    models.py                 # Dataclasses: Finding, Route, ScanResult, etc.
    reporters.py              # JSON/Markdown/HTML/SARIF report writers
    triage.py                 # Deterministic triage notes
    rules/                    # Built-in security rules (SSRF, XXE, SpEL, etc.)
  examples/
    spring-vuln-demo/         # Vulnerable Spring Boot demo project
  tests/
  .github/workflows/
```

## Development

Run tests:

```powershell
python -m pip install -e .
python -m unittest discover -s tests
```

Run a smoke scan:

```powershell
.\launch.ps1 scan
```

## Roadmap

- CodeQL and Semgrep SARIF import.
- Configurable rule packs.
- Better Java method and annotation parsing.
- Finding status workflow (confirmed / false-positive / needs-review).
- Dubbo and Shiro attack-surface extractors.
- More vulnerable/fixed regression examples.

## Responsible Use

JavaSecAtlas is intended for authorized code review, internal AppSec workflows, open-source security research, and defensive rule development. Do not use it to scan or disclose issues outside an authorized scope.
