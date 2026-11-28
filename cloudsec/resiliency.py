"""Retail-price estimates for Azure Storage redundancy and failover scenarios."""

import csv
import copy
import json
import re
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Sequence
from urllib.error import URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

from cloudsec.terraform_config import (
    TerraformInputs,
    TerraformStorageAccount,
    parse_terraform_inputs,
)


RETAIL_PRICES_API = "https://prices.azure.com/api/retail/prices"
RETAIL_PRICES_API_VERSION = "2023-01-01-preview"
PRICE_SOURCE_URL = "https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices"
REDUNDANCY_TYPES = ("LRS", "ZRS", "GRS", "GZRS")
PRODUCT_PREFERENCE = ("General Block Blob v2", "Blob Storage")

_REDUNDANCY_NOTES = {
    "LRS": "Local redundancy only; this setting does not provide a secondary region.",
    "ZRS": "Zone redundancy in the primary region; this setting does not provide a secondary region.",
    "GRS": "Geo-replication to a secondary region; the secondary is normally read-only until failover.",
    "GZRS": "Zone redundancy in the primary plus geo-replication; secondary write access requires failover.",
}

_COST_SCOPE_NOTE = (
    "Retail estimate includes configured Blob Storage capacity and optional VM compute only; "
    "excludes storage operations, bandwidth/egress, routing, monitoring, taxes, and discounts."
)
_FAILOVER_NOTES = {
    "Active-Active": (
        "Both regions run the configured application VM counts continuously; "
        "application write consistency and traffic routing are not measured."
    ),
    "Active-Passive": (
        "Secondary VM count represents the configured standby assumption; "
        "promotion steps and recovery time are not measured."
    ),
}


def _odata_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _fetch_retail_prices(
    service_name: str,
    region: str,
    currency_code: str,
    extra_filter: str,
    timeout_seconds: int = 30,
) -> list[dict[str, Any]]:
    """Fetch all pages for a narrow Retail Prices API query."""
    filters = [
        f"serviceName eq {_odata_literal(service_name)}",
        f"armRegionName eq {_odata_literal(region)}",
        "priceType eq 'Consumption'",
        extra_filter,
    ]
    params = {
        "api-version": RETAIL_PRICES_API_VERSION,
        "$filter": " and ".join(filters),
        "currencyCode": _odata_literal(currency_code),
    }
    next_url = f"{RETAIL_PRICES_API}?{urlencode(params)}"
    records: list[dict[str, Any]] = []

    while next_url:
        parsed_url = urlparse(next_url)
        if parsed_url.scheme != "https" or parsed_url.hostname != "prices.azure.com":
            raise RuntimeError("Retail Prices API returned an unexpected pagination URL.")
        request = Request(next_url, headers={"Accept": "application/json"})
        try:
            with urlopen(request, timeout=timeout_seconds) as response:
                page = json.load(response)
        except (URLError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise RuntimeError(
                f"Could not retrieve Azure retail prices for {service_name} in {region}: {exc}"
            ) from exc

        if not isinstance(page, dict) or not isinstance(page.get("Items"), list):
            raise RuntimeError("Retail Prices API returned an unexpected response shape.")
        records.extend(item for item in page["Items"] if isinstance(item, dict))
        next_url = page.get("NextPageLink") or ""

    return records


def _decimal(value: Any, field_name: str) -> Decimal:
    try:
        result = Decimal(str(value))
    except (InvalidOperation, TypeError, ValueError) as exc:
        raise ValueError(f"Invalid numeric value for {field_name}: {value!r}") from exc
    if not result.is_finite():
        raise ValueError(f"Invalid numeric value for {field_name}: {value!r}")
    return result


def _storage_rate_tiers(
    items: list[dict[str, Any]],
    redundancy: str,
    tier: str,
    currency_code: str,
) -> list[dict[str, Any]]:
    sku_name = f"{tier} {redundancy}"
    meter_name = f"{tier} {redundancy} Data Stored"
    candidates = [
        item
        for item in items
        if item.get("skuName") == sku_name
        and item.get("meterName") == meter_name
        and item.get("unitOfMeasure") == "1 GB/Month"
        and item.get("currencyCode") == currency_code
        and item.get("isPrimaryMeterRegion") is True
    ]

    for product_name in PRODUCT_PREFERENCE:
        product_items = [
            item for item in candidates if item.get("productName") == product_name
        ]
        if product_items:
            by_threshold: dict[Decimal, dict[str, Any]] = {}
            for item in product_items:
                threshold = _decimal(item.get("tierMinimumUnits", 0), "tierMinimumUnits")
                current = by_threshold.get(threshold)
                if current is None or str(item.get("effectiveStartDate", "")) > str(
                    current.get("effectiveStartDate", "")
                ):
                    by_threshold[threshold] = item
            return [
                by_threshold[threshold]
                for threshold in sorted(by_threshold)
            ]

    raise ValueError(
        f"No primary {currency_code} price was returned for {sku_name} storage in the "
        "selected region. Check the region, tier, and current Azure price catalog."
    )


def _tiered_monthly_cost(
    quantity: Decimal, rates: list[dict[str, Any]]
) -> Decimal:
    """Apply Retail Prices tierMinimumUnits as progressive quantity thresholds."""
    ordered = sorted(
        rates,
        key=lambda item: _decimal(item.get("tierMinimumUnits", 0), "tierMinimumUnits"),
    )
    if not ordered:
        raise ValueError("No price tiers were returned.")
    if _decimal(ordered[0].get("tierMinimumUnits", 0), "tierMinimumUnits") != 0:
        raise ValueError("Retail price tiers do not include a base tier starting at zero.")

    total = Decimal("0")
    for index, rate in enumerate(ordered):
        lower_bound = _decimal(rate.get("tierMinimumUnits", 0), "tierMinimumUnits")
        if index + 1 < len(ordered):
            upper_bound = _decimal(
                ordered[index + 1].get("tierMinimumUnits", 0),
                "tierMinimumUnits",
            )
        else:
            upper_bound = quantity
        billable_quantity = max(
            Decimal("0"),
            min(quantity, upper_bound) - lower_bound,
        )
        total += billable_quantity * _decimal(rate.get("retailPrice"), "retailPrice")
    return total


def _vm_hourly_rate(
    items: list[dict[str, Any]], vm_sku: str, currency_code: str, region: str
) -> tuple[Decimal, str]:
    candidates = [
        item
        for item in items
        if item.get("armSkuName") == vm_sku
        and item.get("unitOfMeasure") == "1 Hour"
        and item.get("currencyCode") == currency_code
        and item.get("isPrimaryMeterRegion") is True
        and "windows" not in str(item.get("productName", "")).casefold()
        and "spot" not in str(item.get("meterName", "")).casefold()
    ]
    if not candidates:
        raise ValueError(
            f"No primary Linux consumption price for VM SKU {vm_sku} was returned "
            f"in {region}."
        )
    chosen = max(
        candidates,
        key=lambda item: str(item.get("effectiveStartDate", "")),
    )
    return _decimal(chosen.get("retailPrice"), "retailPrice"), str(
        chosen.get("effectiveStartDate", "")
    )


def _validate_scenario(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError("Scenario input must be a JSON object.")

    required_strings = (
        "primary_region",
        "secondary_region",
        "currency_code",
        "storage_tier",
    )
    for field in required_strings:
        if not isinstance(data.get(field), str) or not data[field].strip():
            raise ValueError(f"Scenario field {field!r} must be a non-empty string.")
    if data["primary_region"] == data["secondary_region"]:
        raise ValueError("Primary and secondary regions must be different.")

    tier = data["storage_tier"].strip()
    if tier not in {"Hot", "Cool", "Cold"}:
        raise ValueError("storage_tier must be Hot, Cool, or Cold.")
    data["storage_tier"] = tier

    storage_gb = _decimal(data.get("average_stored_gb"), "average_stored_gb")
    if storage_gb < 0:
        raise ValueError("average_stored_gb cannot be negative.")
    data["average_stored_gb"] = storage_gb

    compute = data.get("compute")
    if not isinstance(compute, dict):
        raise ValueError("Scenario field 'compute' must be an object.")
    vm_sku = compute.get("vm_sku")
    if not isinstance(vm_sku, str) or not vm_sku.strip():
        raise ValueError("compute.vm_sku must be a non-empty Azure VM SKU name.")
    monthly_hours = _decimal(compute.get("hours_per_month"), "compute.hours_per_month")
    if monthly_hours < 0:
        raise ValueError("compute.hours_per_month cannot be negative.")
    compute["hours_per_month"] = monthly_hours

    instances = compute.get("instances")
    targets = data.get("recovery_targets")
    if not isinstance(instances, dict) or not isinstance(targets, dict):
        raise ValueError("Scenario must define compute.instances and recovery_targets.")
    for strategy in ("Active-Active", "Active-Passive"):
        counts = instances.get(strategy)
        if not isinstance(counts, dict):
            raise ValueError(f"compute.instances must define {strategy}.")
        for region_key in ("primary", "secondary"):
            count = counts.get(region_key)
            if not isinstance(count, int) or count < 0:
                raise ValueError(
                    f"compute.instances.{strategy}.{region_key} must be a non-negative integer."
                )
        if not isinstance(targets.get(strategy), dict):
            raise ValueError(f"recovery_targets must define {strategy}.")

    return data


def _azure_region_slug(location: str) -> str:
    region = re.sub(r"[^a-z0-9]", "", location.casefold())
    if not region:
        raise ValueError(f"Could not convert Terraform location to an Azure region: {location!r}")
    return region


def _terraform_scenario(
    base_scenario: dict[str, Any],
    account: TerraformStorageAccount,
    terraform: TerraformInputs,
) -> tuple[dict[str, Any], dict[str, str]]:
    scenario = copy.deepcopy(base_scenario)
    notes = [
        "Average storage volume, secondary region, VM counts/hours, and recovery targets "
        "come from the scenario JSON; these are not inferred from Terraform."
    ]
    notes.extend(terraform.module_notes)

    if account.location:
        scenario["primary_region"] = _azure_region_slug(account.location)
        region_source = "Terraform literal"
    elif "location" in account.configured_fields:
        region_source = "scenario JSON fallback (Terraform location is an expression)"
        notes.append("Terraform location was not a literal; using the scenario JSON region.")
    else:
        region_source = "scenario JSON fallback (location omitted from resource)"
        notes.append("Terraform location is omitted; using the scenario JSON region.")

    if account.account_tier and account.account_tier.casefold() != "standard":
        raise ValueError(
            f"{account.resource_address} uses account_tier={account.account_tier!r}; "
            "this estimate models Standard Blob Storage only."
        )
    if account.account_tier is None and "account_tier" in account.configured_fields:
        notes.append("Terraform account_tier is an expression; Standard is assumed.")
    elif account.account_tier is None:
        notes.append("account_tier is omitted; the AzureRM Standard default is assumed.")

    if account.access_tier:
        access_tier = account.access_tier.capitalize()
        if access_tier not in {"Hot", "Cool", "Cold"}:
            raise ValueError(
                f"{account.resource_address} has unsupported access_tier "
                f"{account.access_tier!r}; supported tiers are Hot, Cool, and Cold."
            )
        scenario["storage_tier"] = access_tier
        access_tier_source = "Terraform literal"
    elif "access_tier" in account.configured_fields:
        access_tier_source = "scenario JSON fallback (Terraform access_tier is an expression)"
        notes.append("Terraform access_tier was not a literal; using the scenario JSON tier.")
    else:
        scenario["storage_tier"] = "Hot"
        access_tier_source = "Azure default (Hot)"
        notes.append("Terraform omits access_tier; the Azure Standard account default Hot is used.")

    vm_skus = sorted(
        {
            resource.size
            for resource in terraform.vm_resources
            if resource.resource_type == "azurerm_linux_virtual_machine" and resource.size
        }
    )
    if len(vm_skus) == 1:
        scenario["compute"]["vm_sku"] = vm_skus[0]
        vm_sku_source = "Terraform Linux VM literal"
    else:
        vm_sku_source = "scenario JSON"
        if len(vm_skus) > 1:
            notes.append(
                "Multiple Linux VM sizes were found; the scenario JSON VM SKU is priced "
                "because this estimator models one SKU per scenario."
            )
        else:
            notes.append("No literal Linux VM size was found; using the scenario JSON VM SKU.")
    non_linux_types = sorted(
        {
            resource.resource_type
            for resource in terraform.vm_resources
            if resource.resource_type != "azurerm_linux_virtual_machine"
        }
    )
    if non_linux_types:
        notes.append(
            "VM resources of type "
            f"{', '.join(non_linux_types)} were detected but are not separately priced; "
            "compute estimates use the selected Linux VM SKU and scenario counts/hours."
        )

    replication = account.replication_type or "unresolved"
    if replication not in REDUNDANCY_TYPES:
        if replication == "unresolved":
            notes.append(
                "Terraform replication type is not a literal; all four supported redundancy "
                "options are shown as comparisons."
            )
        else:
            notes.append(
                f"Configured replication {replication} is not one of the modeled types "
                f"{', '.join(REDUNDANCY_TYPES)}; comparison rows are alternatives."
            )

    return _validate_scenario(scenario), {
        "terraform_resource": account.resource_address,
        "terraform_source_file": account.source_file,
        "terraform_source_line": str(account.source_line),
        "terraform_input_files": ";".join(terraform.files),
        "terraform_configured_location": account.location or "unresolved",
        "terraform_region_source": region_source,
        "terraform_account_tier": account.account_tier or "unresolved/default",
        "terraform_access_tier": account.access_tier or "unresolved/default",
        "terraform_access_tier_source": access_tier_source,
        "terraform_configured_replication_type": replication,
        "terraform_vm_skus_observed": ";".join(vm_skus),
        "vm_sku_source": vm_sku_source,
        "terraform_analysis_notes": " ".join(notes),
    }


def _estimate_scenario(
    scenario: dict[str, Any],
    terraform_metadata: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    scenario = _validate_scenario(scenario)
    terraform_metadata = terraform_metadata or {
        "terraform_resource": "",
        "terraform_source_file": "",
        "terraform_source_line": "",
        "terraform_input_files": "",
        "terraform_configured_location": "",
        "terraform_region_source": "",
        "terraform_account_tier": "",
        "terraform_access_tier": "",
        "terraform_access_tier_source": "",
        "terraform_configured_replication_type": "",
        "terraform_vm_skus_observed": "",
        "vm_sku_source": "scenario JSON",
        "terraform_analysis_notes": "Scenario JSON mode; no Terraform resource was parsed.",
    }

    primary_region = scenario["primary_region"]
    secondary_region = scenario["secondary_region"]
    currency_code = scenario["currency_code"].strip().upper()
    tier = scenario["storage_tier"]
    storage_gb = scenario["average_stored_gb"]
    compute = scenario["compute"]
    vm_sku = compute["vm_sku"].strip()
    monthly_hours = compute["hours_per_month"]

    storage_tiers: dict[str, list[dict[str, Any]]] = {}
    storage_costs: dict[str, Decimal] = {}
    for redundancy in REDUNDANCY_TYPES:
        meter = f"{tier} {redundancy} Data Stored"
        items = _fetch_retail_prices(
            service_name="Storage",
            region=primary_region,
            currency_code=currency_code,
            extra_filter=(
                f"skuName eq {_odata_literal(f'{tier} {redundancy}')} and "
                f"meterName eq {_odata_literal(meter)}"
            ),
        )
        rates = _storage_rate_tiers(items, redundancy, tier, currency_code)
        storage_tiers[redundancy] = rates
        storage_costs[redundancy] = _tiered_monthly_cost(storage_gb, rates)

    vm_rates = {}
    vm_effective_dates = {}
    for region in (primary_region, secondary_region):
        items = _fetch_retail_prices(
            service_name="Virtual Machines",
            region=region,
            currency_code=currency_code,
            extra_filter=f"armSkuName eq {_odata_literal(vm_sku)}",
        )
        vm_rates[region], vm_effective_dates[region] = _vm_hourly_rate(
            items,
            vm_sku,
            currency_code,
            region,
        )

    retrieved_at = datetime.now(timezone.utc).isoformat()
    rows = []
    for redundancy in REDUNDANCY_TYPES:
        rate_dates = sorted(
            {
                str(item.get("effectiveStartDate", ""))
                for item in storage_tiers[redundancy]
                if item.get("effectiveStartDate")
            }
        )
        for strategy in ("Active-Active", "Active-Passive"):
            counts = compute["instances"][strategy]
            primary_compute_cost = (
                vm_rates[primary_region]
                * monthly_hours
                * counts["primary"]
            )
            secondary_compute_cost = (
                vm_rates[secondary_region]
                * monthly_hours
                * counts["secondary"]
            )
            compute_cost = primary_compute_cost + secondary_compute_cost
            total_cost = storage_costs[redundancy] + compute_cost
            targets = scenario["recovery_targets"][strategy]
            configured_redundancy = terraform_metadata[
                "terraform_configured_replication_type"
            ]
            if configured_redundancy == redundancy:
                terraform_relationship = "configured redundancy"
            elif configured_redundancy == "unresolved":
                terraform_relationship = "comparison; configured redundancy unresolved"
            elif configured_redundancy:
                terraform_relationship = "comparison alternative"
            else:
                terraform_relationship = "scenario comparison"
            rows.append(
                {
                    "scenario": f"{redundancy}-{strategy}",
                    "redundancy": redundancy,
                    "failover_strategy": strategy,
                    "primary_region": primary_region,
                    "secondary_region": secondary_region,
                    "storage_tier": tier,
                    "average_stored_gb": float(storage_gb),
                    "storage_rate_per_gb_month": float(
                        _decimal(storage_tiers[redundancy][0]["retailPrice"], "retailPrice")
                    ),
                    "storage_monthly_retail_estimate": round(
                        float(storage_costs[redundancy]), 6
                    ),
                    "vm_sku": vm_sku,
                    "primary_vm_instances": counts["primary"],
                    "secondary_vm_instances": counts["secondary"],
                    "hours_per_month": float(monthly_hours),
                    "primary_vm_rate_per_hour": float(vm_rates[primary_region]),
                    "secondary_vm_rate_per_hour": float(vm_rates[secondary_region]),
                    "application_compute_monthly_retail_estimate": round(
                        float(compute_cost), 6
                    ),
                    "monthly_retail_estimate": round(float(total_cost), 6),
                    "currency": currency_code,
                    "rto_target_minutes": targets.get("rto_minutes"),
                    "rpo_target_minutes": targets.get("rpo_minutes"),
                    "recovery_target_status": "user-provided target; not measured",
                    "redundancy_design_note": _REDUNDANCY_NOTES[redundancy],
                    "failover_strategy_note": _FAILOVER_NOTES[strategy],
                    "terraform_relationship": terraform_relationship,
                    "terraform_resource": terraform_metadata["terraform_resource"],
                    "terraform_source_file": terraform_metadata["terraform_source_file"],
                    "terraform_source_line": terraform_metadata["terraform_source_line"],
                    "terraform_input_files": terraform_metadata["terraform_input_files"],
                    "terraform_configured_location": terraform_metadata[
                        "terraform_configured_location"
                    ],
                    "terraform_region_source": terraform_metadata["terraform_region_source"],
                    "terraform_account_tier": terraform_metadata["terraform_account_tier"],
                    "terraform_access_tier": terraform_metadata["terraform_access_tier"],
                    "terraform_access_tier_source": terraform_metadata[
                        "terraform_access_tier_source"
                    ],
                    "terraform_configured_replication_type": configured_redundancy,
                    "terraform_vm_skus_observed": terraform_metadata[
                        "terraform_vm_skus_observed"
                    ],
                    "vm_sku_source": terraform_metadata["vm_sku_source"],
                    "storage_gb_source": "scenario JSON assumption",
                    "vm_counts_and_hours_source": "scenario JSON assumptions",
                    "terraform_analysis_notes": terraform_metadata[
                        "terraform_analysis_notes"
                    ],
                    "cost_scope_note": _COST_SCOPE_NOTE,
                    "storage_rate_effective_dates": ";".join(rate_dates),
                    "primary_vm_rate_effective_date": vm_effective_dates[primary_region],
                    "secondary_vm_rate_effective_date": vm_effective_dates[secondary_region],
                    "price_api": RETAIL_PRICES_API,
                    "price_documentation": PRICE_SOURCE_URL,
                    "retrieved_at_utc": retrieved_at,
                }
            )
    return rows


def generate_resiliency_estimates(
    scenario_file: str,
    terraform_paths: Sequence[str] | None = None,
) -> list[dict[str, Any]]:
    """Estimate scenario costs, optionally using Terraform storage and VM settings."""
    source = Path(scenario_file).expanduser()
    if not source.is_file():
        raise FileNotFoundError(f"Scenario file does not exist: {source}")
    try:
        scenario = _validate_scenario(json.loads(source.read_text(encoding="utf-8")))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid scenario JSON in {source}: {exc}") from exc

    if not terraform_paths:
        return _estimate_scenario(scenario)

    terraform = parse_terraform_inputs(terraform_paths)
    rows: list[dict[str, Any]] = []
    for account in terraform.storage_accounts:
        account_scenario, metadata = _terraform_scenario(scenario, account, terraform)
        rows.extend(_estimate_scenario(account_scenario, metadata))
    return rows


def write_estimates_csv(rows: list[dict[str, Any]], output_file: str) -> Path:
    """Write generated scenario rows to a UTF-8 CSV."""
    if not rows:
        raise ValueError("There are no resiliency estimates to write.")
    destination = Path(output_file).expanduser()
    with destination.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return destination
