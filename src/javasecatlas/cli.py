from __future__ import annotations

import argparse
from pathlib import Path

from .gui import serve_gui
from .reporters import write_reports
from .scanner import scan_project


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="javasecatlas",
        description="Java security audit workspace for attack-surface extraction, heuristic rules, and reports.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="scan a Java project")
    scan.add_argument("--target", "-t", required=True, help="target Java project directory")
    scan.add_argument("--out", "-o", default="reports", help="output directory")
    scan.add_argument(
        "--format",
        "-f",
        action="append",
        default=["all"],
        choices=["all", "json", "markdown", "md", "html", "sarif"],
        help="report format; can be passed multiple times",
    )
    scan.add_argument(
        "--fail-on",
        choices=["none", "high", "medium", "low"],
        default="none",
        help="return non-zero when findings at or above this severity exist",
    )

    gui = subparsers.add_parser("gui", help="launch the local browser-based audit workbench")
    gui.add_argument("--target", "-t", default="", help="default target Java project directory")
    gui.add_argument("--host", default="127.0.0.1", help="HTTP host for the local workbench")
    gui.add_argument("--port", type=int, default=8765, help="HTTP port for the local workbench")
    gui.add_argument(
        "--no-browser",
        action="store_true",
        help="do not auto-open the browser when the workbench starts",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        target = Path(args.target).resolve()
        if not target.exists() or not target.is_dir():
            parser.error(f"target does not exist or is not a directory: {target}")

        result = scan_project(target)
        written = write_reports(result, Path(args.out).resolve(), args.format)

        print(f"JavaSecAtlas scanned: {target}")
        print(f"Java files: {result.project.java_files}")
        print(f"Routes: {len(result.routes)}")
        print(f"Findings: {len(result.findings)}")
        for path in written:
            print(f"Wrote: {path}")

        if _should_fail(result.findings, args.fail_on):
            return 2
        return 0

    if args.command == "gui":
        target = None
        if args.target:
            target = Path(args.target).expanduser().resolve()
            if not target.exists() or not target.is_dir():
                parser.error(f"target does not exist or is not a directory: {target}")
        return serve_gui(
            host=args.host,
            port=args.port,
            target=target,
            open_browser=not args.no_browser,
        )

    parser.error("unknown command")
    return 1


def _should_fail(findings, threshold: str) -> bool:
    if threshold == "none":
        return False
    order = {"low": 1, "medium": 2, "high": 3}
    minimum = order[threshold]
    return any(order.get(item.severity, 0) >= minimum for item in findings)
