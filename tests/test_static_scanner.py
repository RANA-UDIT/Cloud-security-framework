import json
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from cloudsec.static_scanner import scan_static


FIXTURE = Path(__file__).parent / "fixtures" / "sample.tf"


class StaticScannerTests(unittest.TestCase):
    def test_sample_terraform_reports_known_checkov_policy(self) -> None:
        if shutil.which("checkov"):
            findings = scan_static([str(FIXTURE)])
        else:
            output = json.dumps(
                {
                    "results": {
                        "failed_checks": [
                            {
                                "check_id": "CKV_AZURE_35",
                                "check_name": "Ensure storage account is not publicly accessible",
                                "severity": "HIGH",
                                "file_path": str(FIXTURE),
                                "file_line_range": [1, 2],
                                "guideline": "Disable public blob access.",
                            }
                        ]
                    }
                }
            )
            completed = subprocess.CompletedProcess(
                args=["checkov"], returncode=1, stdout=output, stderr=""
            )
            with patch("cloudsec.static_scanner.shutil.which", return_value="checkov"):
                with patch("cloudsec.static_scanner.subprocess.run", return_value=completed):
                    findings = scan_static([str(FIXTURE)])

        self.assertGreaterEqual(len(findings), 1)
        known_policy_ids = {"CKV_AZURE_2", "CKV_AZURE_35"}
        self.assertTrue(
            any(
                any(check_id in finding.issue for check_id in known_policy_ids)
                for finding in findings
            )
        )

    def test_missing_checkov_is_reported(self) -> None:
        with patch("cloudsec.static_scanner.shutil.which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "Checkov was not found"):
                scan_static([str(FIXTURE)])

    def test_nonzero_checkov_without_json_logs_and_returns_empty(self) -> None:
        completed = subprocess.CompletedProcess(
            args=["checkov"], returncode=1, stdout="", stderr="Checkov failed"
        )
        with patch("cloudsec.static_scanner._checkov_command", return_value=["checkov"]):
            with patch("cloudsec.static_scanner.subprocess.run", return_value=completed):
                with self.assertLogs("cloudsec.static_scanner", level="ERROR"):
                    findings = scan_static([str(FIXTURE)])

        self.assertEqual(findings, [])

    def test_severity_override_is_applied(self) -> None:
        output = json.dumps(
            {
                "results": {
                    "failed_checks": [
                        {
                            "check_id": "CKV_TEST_1",
                            "check_name": "Example",
                            "severity": "LOW",
                            "file_path": "main.tf",
                            "file_line_range": [3, 5],
                        }
                    ]
                }
            }
        )
        completed = subprocess.CompletedProcess(
            args=["checkov"], returncode=1, stdout=output, stderr=""
        )
        with patch("cloudsec.static_scanner.config.SEVERITY_OVERRIDES", {"CKV_TEST_1": "high"}):
            with patch("cloudsec.static_scanner.shutil.which", return_value="checkov"):
                with patch("cloudsec.static_scanner.subprocess.run", return_value=completed):
                    finding = scan_static([str(FIXTURE)])[0]

        self.assertEqual(finding.severity, "high")


if __name__ == "__main__":
    unittest.main()
