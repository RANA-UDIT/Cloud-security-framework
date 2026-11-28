import unittest
from pathlib import Path

from cloudsec.json_dataset import scan_json_dataset


FIXTURE = Path(__file__).parent / "fixtures" / "sample_misconfigurations.json"


class JsonDatasetTests(unittest.TestCase):
    def test_dataset_records_become_findings_with_mapped_severity(self) -> None:
        findings = scan_json_dataset([str(FIXTURE)])

        self.assertEqual(len(findings), 2)
        self.assertEqual([finding.severity for finding in findings], ["high", "medium"])
        self.assertIn("DEMO-001", findings[0].resource)
        self.assertIn("Public storage access", findings[0].issue)


if __name__ == "__main__":
    unittest.main()
