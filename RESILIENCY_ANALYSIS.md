# Part 2: Azure resilience and retail-cost analysis

This part is separate from the Part 1 security scanners. It does not modify or provision
Azure resources and makes no Azure account calls. It queries Microsoft's public Azure Retail
Prices REST API and exports eight modeled combinations: LRS/ZRS/GRS/GZRS ×
Active-Active/Active-Passive.

## Calculator page versus price API

The Azure Pricing Calculator is an interactive estimator. Microsoft's documented public
interface for retrieving retail meter prices is the
[Azure Retail Prices REST API](https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices),
at `https://prices.azure.com/api/retail/prices`. It is unauthenticated and paginated. These
are public retail rates, not a personalized quote or the actual billed price. Discounts,
agreements, taxes, operations, data transfer, and other services can affect the real bill.

The script uses the API to estimate Blob Storage capacity and optional Linux VM compute.
It does not call an undocumented internal endpoint of the Pricing Calculator website.
Use the calculator page to independently review a final estimate:
https://azure.microsoft.com/en-in/pricing/calculator/

## Scenario assumptions

Edit [`resiliency_scenarios.json`](./resiliency_scenarios.json) before running:

- Primary and secondary Azure region names.
- Currency code (USD is the default retail-price currency; non-USD API results are estimates).
- Blob storage tier and average GB stored per month.
- Linux VM SKU, monthly running hours, and instance counts per region for each failover mode.
- Optional RTO/RPO targets. They start as `null`; enter measurements only after running
  controlled tests. The API does not provide RTO/RPO.

The sample uses 1,024 GB of Hot Blob Storage, `Standard_B2s` Linux VMs, and 730 VM hours/month.
The Active-Active and Active-Passive VM counts are editable modeling assumptions, not Azure
defaults. Active-Passive includes a warm standby VM in the sample; set its secondary count
to zero to model a cold/no-compute standby.

## Analyze Terraform configuration

Pass one or more `.tf` files or directories with `--terraform` (or `--tf`). The analyzer
reads HCL without running Terraform commands or changing Azure resources. Each directly
declared `azurerm_storage_account` produces eight comparison rows. Literal `location`,
`access_tier`, `account_tier`, and `account_replication_type` values are included in the CSV;
a single literal `azurerm_linux_virtual_machine.size` is used as the priced VM SKU.

The scenario JSON remains the source for average stored GB, secondary region, VM counts,
monthly VM hours, and recovery targets. Terraform resources do not state those workload or
test assumptions. If a location or tier is an expression such as `var.region`, the matching
scenario JSON value is used and the CSV notes that fallback. If a storage account omits
`access_tier`, the Azure Standard-account Hot default is used.

```powershell
python resiliency_cli.py --terraform path\to\main.tf --scenario-file resiliency_scenarios.json --output-csv tf-resiliency-cost-results.csv
python resiliency_cli.py --tf path\to\terraform-folder --scenario-file resiliency_scenarios.json --output-csv tf-resiliency-cost-results.csv
```

The CSV marks which redundancy row matches the configured Terraform value and records the
resource address, file, line, and assumptions. When multiple storage accounts are found,
the scenario file's average stored GB is applied independently to each account; edit the
scenario or analyze accounts separately if their data volumes differ. Multiple Linux VM
sizes are not added together—the scenario JSON VM SKU is priced and the CSV calls out that
fallback. Windows VM prices are not modeled.

Terraform variables, locals, `count`, and `for_each` are not evaluated. Literal local module
source paths are traversed to find resource declarations, but module input values are not
passed into or evaluated in the module; remote modules are not downloaded. Unresolved values
must be supplied through the scenario JSON. The parser is read-only and does not run
`terraform init`, `plan`, or `apply`.

## Cost model and limitations

For each redundancy/failover pair, the estimate is:

```text
monthly storage estimate = average stored GB × applicable tiered retail price per GB-month
monthly VM estimate      = (primary instances × primary-region hourly rate
                            + secondary instances × secondary-region hourly rate)
                           × configured monthly VM hours
monthly estimate         = storage estimate + VM estimate
```

Tier thresholds and rates are read at runtime from the Retail Prices API. The CSV includes
the regions, SKU, rate effective dates, retrieval time, source links, recovery targets, and
an explicit cost-scope note.

The estimate currently excludes storage read/write operations, egress/bandwidth, Azure
Front Door/Traffic Manager/load balancers, monitoring, support, discounts, and taxes. Add
those line items from the same API or validate them in the Pricing Calculator before
presenting a total bill estimate. A GRS/GZRS secondary endpoint is not made writable merely
by choosing Active-Active at the application layer; the app's consistency and write model
must be designed separately.

RTO/RPO columns are targets supplied by the scenario file, not measured outcomes. Measure
them in an isolated non-production experiment and update the scenario file/report with the
test method, timestamps, and results.

## Run and analyze

From the project directory:

```powershell
python resiliency_cli.py --scenario-file resiliency_scenarios.json --output-csv resiliency-cost-results.csv
```

Open the CSV and compare `storage_monthly_retail_estimate`,
`application_compute_monthly_retail_estimate`, and `monthly_retail_estimate` by redundancy
and failover strategy. Then add measured RTO/RPO and workload latency from your lab. Do not
interpret a cost-only estimate as proof of availability or durability.

Run the focused tests:

```powershell
python -m unittest discover -s tests -p test_resiliency.py -v
```

## Ways to extend the study

1. Add read/write operation volumes and the matching storage transaction meters to the
   pricing model.
2. Add Front Door, Traffic Manager, load balancer, and bandwidth meters as explicit
   line items.
3. Use Azure Monitor metrics and a small non-production workload to measure latency and
   recovery time; compare those observations with the estimates.
4. Compare the API-derived estimate against a manually configured Azure Pricing Calculator
   estimate and document why the values differ.
5. Add a scenario for region outage assumptions, recovery procedure, and consistency/data-loss
   validation; keep the experiment manual and limited to a sandbox subscription.
