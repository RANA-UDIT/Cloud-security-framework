import json
import re
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

from cloudsec.resiliency import (
    _tiered_monthly_cost,
    generate_resiliency_estimates,
    write_estimates_csv,
)
from cloudsec.terraform_config import parse_terraform_inputs


class ResiliencyCostTests(unittest.TestCase):
    def test_tiered_cost_uses_progressive_thresholds(self) -> None:
        amount = _tiered_monthly_cost(
            quantity=Decimal("150"),
            rates=[
                {"tierMinimumUnits": 0, "retailPrice": 0.02},
                {"tierMinimumUnits": 100, "retailPrice": 0.01},
            ],
        )

        self.assertEqual(amount, Decimal("2.50"))

    def test_generates_eight_rows_and_writes_csv(self) -> None:
        scenario = {
            "primary_region": "centralindia",
            "secondary_region": "southindia",
            "currency_code": "USD",
            "storage_tier": "Hot",
            "average_stored_gb": 100,
            "compute": {
                "vm_sku": "Standard_B2s",
                "hours_per_month": 730,
                "instances": {
                    "Active-Active": {"primary": 2, "secondary": 2},
                    "Active-Passive": {"primary": 2, "secondary": 1},
                },
            },
            "recovery_targets": {
                "Active-Active": {"rto_minutes": None, "rpo_minutes": None},
                "Active-Passive": {"rto_minutes": None, "rpo_minutes": None},
            },
        }

        def fake_prices(service_name, region, currency_code, extra_filter, timeout_seconds=30):
            if service_name == "Storage":
                redundancy = next(
                    item
                    for item in ("LRS", "ZRS", "GRS", "GZRS")
                    if f"Hot {item}" in extra_filter
                )
                product = "Blob Storage" if redundancy in {"LRS", "GRS"} else "General Block Blob v2"
                primary = not (redundancy == "GRS" and product == "General Block Blob v2")
                return [
                    {
                        "skuName": f"Hot {redundancy}",
                        "meterName": f"Hot {redundancy} Data Stored",
                        "unitOfMeasure": "1 GB/Month",
                        "currencyCode": currency_code,
                        "isPrimaryMeterRegion": primary,
                        "productName": product,
                        "tierMinimumUnits": 0,
                        "retailPrice": 0.02,
                        "effectiveStartDate": "2026-01-01T00:00:00Z",
                    }
                ]
            return [
                {
                    "armSkuName": "Standard_B2s",
                    "unitOfMeasure": "1 Hour",
                    "currencyCode": currency_code,
                    "isPrimaryMeterRegion": True,
                    "productName": "Virtual Machines BS Series",
                    "meterName": "B2s",
                    "retailPrice": 0.04,
                    "effectiveStartDate": "2026-01-01T00:00:00Z",
                }
            ]

        with tempfile.TemporaryDirectory() as temp_dir:
            scenario_path = Path(temp_dir) / "scenario.json"
            output_path = Path(temp_dir) / "results.csv"
            scenario_path.write_text(json.dumps(scenario), encoding="utf-8")
            with patch("cloudsec.resiliency._fetch_retail_prices", side_effect=fake_prices):
                rows = generate_resiliency_estimates(str(scenario_path))
            written = write_estimates_csv(rows, str(output_path))

            self.assertEqual(len(rows), 8)
            self.assertTrue(written.is_file())
            self.assertIn("monthly_retail_estimate", output_path.read_text(encoding="utf-8-sig"))

    def test_terraform_literals_override_matching_scenario_inputs(self) -> None:
        scenario = {
            "primary_region": "centralindia",
            "secondary_region": "southindia",
            "currency_code": "USD",
            "storage_tier": "Hot",
            "average_stored_gb": 100,
            "compute": {
                "vm_sku": "Standard_B1s",
                "hours_per_month": 730,
                "instances": {
                    "Active-Active": {"primary": 2, "secondary": 2},
                    "Active-Passive": {"primary": 2, "secondary": 1},
                },
            },
            "recovery_targets": {
                "Active-Active": {"rto_minutes": None, "rpo_minutes": None},
                "Active-Passive": {"rto_minutes": None, "rpo_minutes": None},
            },
        }

        def fake_prices(service_name, region, currency_code, extra_filter, timeout_seconds=30):
            if service_name == "Storage":
                sku_name = re.search(r"skuName eq '([^']+)'", extra_filter).group(1)
                meter_name = re.search(r"meterName eq '([^']+)'", extra_filter).group(1)
                return [
                    {
                        "skuName": sku_name,
                        "meterName": meter_name,
                        "unitOfMeasure": "1 GB/Month",
                        "currencyCode": currency_code,
                        "isPrimaryMeterRegion": True,
                        "productName": "Blob Storage",
                        "tierMinimumUnits": 0,
                        "retailPrice": 0.03,
                        "effectiveStartDate": "2026-01-01T00:00:00Z",
                    }
                ]
            vm_sku = re.search(r"armSkuName eq '([^']+)'", extra_filter).group(1)
            return [
                {
                    "armSkuName": vm_sku,
                    "unitOfMeasure": "1 Hour",
                    "currencyCode": currency_code,
                    "isPrimaryMeterRegion": True,
                    "productName": "Virtual Machines BS Series",
                    "meterName": vm_sku,
                    "retailPrice": 0.04,
                    "effectiveStartDate": "2026-01-01T00:00:00Z",
                }
            ]

        with tempfile.TemporaryDirectory() as temp_dir:
            scenario_path = Path(temp_dir) / "scenario.json"
            scenario_path.write_text(json.dumps(scenario), encoding="utf-8")
            with patch("cloudsec.resiliency._fetch_retail_prices", side_effect=fake_prices):
                rows = generate_resiliency_estimates(
                    str(scenario_path),
                    terraform_paths=[r"tests\fixtures\resiliency_sample.tf"],
                )

        self.assertEqual(len(rows), 8)
        self.assertEqual({row["primary_region"] for row in rows}, {"eastus2"})
        self.assertEqual({row["storage_tier"] for row in rows}, {"Cool"})
        self.assertEqual({row["vm_sku"] for row in rows}, {"Standard_B2s"})
        self.assertEqual(
            {row["terraform_configured_replication_type"] for row in rows},
            {"GRS"},
        )
        self.assertEqual(
            sum(row["terraform_relationship"] == "configured redundancy" for row in rows),
            2,
        )

    def test_local_module_source_is_parsed_without_evaluating_variables(self) -> None:
        terraform = parse_terraform_inputs(
            [r"tests\fixtures\resiliency_module"]
        )

        self.assertEqual(len(terraform.storage_accounts), 1)
        account = terraform.storage_accounts[0]
        self.assertEqual(account.resource_address, "azurerm_storage_account.data")
        self.assertIsNone(account.location)
        self.assertIn("location", account.configured_fields)
        self.assertTrue(account.source_file.endswith(r"modules\storage\main.tf"))


if __name__ == "__main__":
    unittest.main()
