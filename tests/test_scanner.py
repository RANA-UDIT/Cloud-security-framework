import unittest

from cloudsec.scanner import _check_properties


class AzurePropertyCheckTests(unittest.TestCase):
    def test_insecure_properties_emit_findings(self) -> None:
        properties = {
            "allowBlobPublicAccess": True,
            "supportsHttpsTrafficOnly": False,
            "minimumTlsVersion": "TLS1_0",
            "networkAcls": {"defaultAction": "Allow"},
            "publicNetworkAccess": "Enabled",
            "allowCrossTenantReplication": True,
            "isSftpEnabled": True,
            "encryption": {
                "requireInfrastructureEncryption": False,
                "keySource": "Microsoft.Storage",
            },
            "allowSharedKeyAccess": True,
            "sku": {"name": "Standard_LRS"},
        }

        findings = _check_properties(properties, resource="sample-storage")

        self.assertEqual(len(findings), 11)
        self.assertEqual({finding.resource for finding in findings}, {"sample-storage"})
        self.assertTrue(any("network default action" in item.issue for item in findings))

    def test_nested_snake_case_and_strict_unknowns(self) -> None:
        findings = _check_properties(
            {
                "network_acls": {"default_action": "Deny"},
                "public_network_access": "Disabled",
                "minimum_tls_version": "TLS1_2",
            },
            strict_mode=True,
        )

        unknowns = [
            item for item in findings if item.issue == "Property not assessed (unknown)"
        ]
        self.assertEqual(len(unknowns), 8)

    def test_unknown_properties_are_not_reported_in_default_mode(self) -> None:
        findings = _check_properties(
            {
                "networkAcls": {"defaultAction": "Deny"},
                "publicNetworkAccess": "Disabled",
                "minimumTlsVersion": "TLS1_2",
                "encryption": {"requireInfrastructureEncryption": True},
            }
        )

        self.assertFalse(any("unknown" in finding.issue.lower() for finding in findings))


if __name__ == "__main__":
    unittest.main()
