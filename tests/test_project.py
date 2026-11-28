import unittest

from cloudsec.comparison import build_comparison
from cloudsec.scanner import calculate_score, scan_demo


class ProjectTests(unittest.TestCase):
    def test_demo_findings_have_score_and_recommendations(self) -> None:
        findings = scan_demo()

        self.assertEqual(len(findings), 3)
        self.assertEqual(calculate_score(findings), 60)
        self.assertTrue(all(finding.recommendation for finding in findings))

    def test_comparison_covers_each_design_pair(self) -> None:
        comparison = build_comparison()

        self.assertEqual(len(comparison), 8)
        self.assertEqual(set(comparison["Redundancy"]), {"LRS", "ZRS", "GRS", "GZRS"})
        self.assertEqual(
            set(comparison["Failover strategy"]), {"Active-Active", "Active-Passive"}
        )


if __name__ == "__main__":
    unittest.main()
