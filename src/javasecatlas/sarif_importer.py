from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import Finding


_SEVERITY_BY_LEVEL = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "low",
}

_CONFIDENCE_BY_PRECISION = {
    "very-high": "high",
    "high": "high",
    "medium": "medium",
    "low": "low",
}


def load_sarif_findings(path: Path) -> list[Finding]:
    ""