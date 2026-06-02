from pathlib import Path
import tempfile
import unittest

from javasecatlas.agent import build_agent_prompt, review_finding
from javasecatlas.cli import build_parser
from javasecatlas.reporters import write_reports
from javasecatlas.scanner import scan_project


ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples" / "spring-vuln-demo"


class ScannerTest(unittest.TestCase):
    def test_demo_project_produces_expected_findings(self):
        result = scan_project(DEMO)
        rule_ids = {finding.rule_id for finding in result.findings}

        self.assertIn("java.ssrf.network-sink", rule_ids)
        self.assertIn("java.xxe.insecure-parser", rule_ids)
        self.assertIn("java.spel.expression-injection", rule_ids)
        self.assertIn("java.path-traversal.filesystem-sink", rule_ids)
        self.assertIn("java.file-upload.unsafe-write", rule_ids)
        self.assertGreaterEqual(len(result.routes), 5)

    def test_reporters_write_files(self):
        result = scan_project(DEMO)
        with tempfile.TemporaryDirectory() as directory:
            written = write_reports(result, Path(directory), ["all"])
            names = {path.name for path in written}

        self.assertEqual(
            names,
            {
                "javasecatlas-report.json",
                "javasecatlas-report.md",
                "javasecatlas-report.html",
                "javasecatlas-report.sarif",
            },
        )

    def test_offline_agent_review_includes_source_context(self):
        result = scan_project(DEMO)
        finding = result.findings[0]

        review = review_finding(
            root=DEMO,
            finding=finding,
            routes=result.routes,
            security_annotations=result.security_annotations,
            radius=4,
        )

        self.assertEqual(review["mode"], "offline")
        self.assertIn(finding.rule_id, review["review"])
        self.assertEqual(review["context"]["source_context"]["file"], finding.file)
        self.assertTrue(review["context"]["source_context"]["lines"])
        self.assertIn("源码上下文", build_agent_prompt(review["context"]))

    def test_cli_has_gui_command(self):
        parser = build_parser()
        args = parser.parse_args(["gui", "--target", str(DEMO), "--no-browser"])

        self.assertEqual(args.command, "gui")
        self.assertEqual(args.target, str(DEMO))
        self.assertTrue(args.no_browser)


if __name__ == "__main__":
    unittest.main()
