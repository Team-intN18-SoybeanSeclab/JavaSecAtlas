# Rule Authoring

Rules live under `src/javasecatlas/rules/`.

Each rule extends `Rule` and implements:

```python
def scan(self, context) -> list[Finding]:
    ...
```

The `context` object contains:

- `root`: target project root.
- `java_files`: discovered Java files, each with `relative_path`, `content`, and `lines`.

## Minimal Rule Shape

```python
from .base import Rule, iter_line_matches


class ExampleRule(Rule):
    rule_id = "java.example.sink"
    title = "Example sink"
    severity = "medium"
    confidence = "medium"
    cwe = "CWE-000"
    tags = ["example"]

    def scan(self, context):
        findings = []
        for java_file in context.java_files:
            for line_number, column, line, _pattern in iter_line_matches(java_file, [r"dangerousCall\s*\("]):
                findings.append(
                    self.finding(
                        java_file,
                        line_number,
                        column,
                        "Dangerous API usage found.",
                        line,
                        "Validate inputs and restrict this API usage.",
                    )
                )
        return findings
```

Register the rule in `src/javasecatlas/rules/__init__.py`.

## Good Rule Output

A useful JavaSecAtlas finding should include:

- A stable rule ID.
- Precise file/line/column.
- Evidence line.
- Confidence level.
- Short remediation advice.
- CWE mapping where possible.

