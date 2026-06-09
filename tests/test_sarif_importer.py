from pathlib import Path
import unittest

from javasecatlas.sarif_importer import load_sarif_findings


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "sample-semgrep.sarif"


class SarifImporterTest(unittest.TestCase):
    def test_load_semgrep_sarif_normalizes_finding_fields(self):
        findings = load_sarif_findings(FIXTURE)

        self.assertEqual(len(findings), 1)
        finding = findings[0]

        self.assertEqual(
            finding.rule_id,
            "external.semgrep.java.lang.security.audit.crypto.use-of-md5.use-of-md5",
        )
        self.assertEqual(finding.title, "Use of MD5")
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.confidence, "high")
        self.assertEqual(finding.file, "src/main/java/com/acme/Crypto.java")
        self.assertEqual(finding.line, 42)
        self.assertEqual(finding.column, 17)
        self.assertEqual(finding.message, "Detected MD5 hash algorithm.")
        self.assertEqual(finding.evidence, 'MessageDigest.getInstance("MD5")')
        self.assertIn("SHA-256", finding.recommendation)
        self.assertEqual(finding.cwe, "CWE-328")
        self.assertIn("external-sarif", finding.tags)
        self.assertIn("tool:semgrep", finding.tags)
        self.assertIn("CWE-328", finding.tags)
        self.assertIn("OWASP-A02:2021", finding.tags)
        self.assertIn(
            "https://semgrep.dev/r/java.lang.security.audit.crypto.use-of-md5.use-of-md5",
            finding.references,
        )


if __name__ == "__main__":
    unittest.main()
