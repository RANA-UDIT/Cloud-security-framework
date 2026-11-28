# Cloud Security and Resilience Framework

Course project for ELL8287. This provides:

- A read-only Azure Resource Graph (ARG) scanner for selected deployed Storage Account
  properties.
- A pre-deployment Checkov scanner for Terraform, YAML, JSON/ARM, and Bicep.
- A JSON misconfiguration-catalog test mode for the project's supplied test dataset.
- A qualitative LRS/ZRS/GRS/GZRS and active-active/active-passive comparison.

Static IaC findings describe configuration before deployment. ARG findings describe
properties returned for resources already deployed. Neither result is a complete security
assessment or proof of compliance.

## Configuration and credentials

[`config_user_arg_credentials.py`](./config_user_arg_credentials.py) is the central
configuration module. It reads `AZURE_SUBSCRIPTION_ID` and `AZURE_TENANT_ID` from the
environment and provides optional resource-group filters, default static-scan targets,
severity overrides, and score weights.

Configuration variables:

- `AZURE_SUBSCRIPTION_ID`: Azure subscription to scan; CLI `--subscription` overrides it.
- `AZURE_TENANT_ID`: optional tenant identifier. Azure identity selection remains with
  `DefaultAzureCredential`.
- `AZURE_RESOURCE_GROUPS`: optional list; empty means all resource groups in the subscription.
- `STATIC_SCAN_TARGETS`: optional file/directory paths used when no CLI targets are supplied.
- `SEVERITY_OVERRIDES`: optional `{check_id: "high"}` overrides for Checkov findings.
- `SCORE_WEIGHTS`: penalty per severity; defaults are high 20, medium 10, low 5.

The score is a simple project rubric: `max(0, 100 - sum(finding penalties))`. It is not
Microsoft Azure Secure Score.

## Install

Use Python 3.10+ and a virtual environment on Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Checkov is invoked as a subprocess.

## CLI use

Before Azure mode, authenticate using Azure CLI (`az login`) or another credential supported
by `DefaultAzureCredential`. These are the four main commands:

```powershell
python -m pip install -r requirements.txt
python cli.py --mode static --file tests/fixtures/sample.tf --score
python cli.py --mode azure --subscription "<subscription-id>"
python -m streamlit run app.py
```

Additional CLI examples:

```powershell
python cli.py --mode static --dir .\infra --output json --score
python cli.py --mode static --dir "test_datasets\fintech-misconfig-benchmark\variants" --output csv --csv "test_datasets\fintech-misconfig-benchmark\variants-results.csv"
python cli.py --mode static --test-json "test_datasets\data-json\misconfigurations.json" --csv "test_datasets\data-json\misconfigurations-test-results.csv" --score
python cli.py --mode static --test-json "test_datasets\data-json\cloud_security_complete.json" --output json
python cli.py --mode azure --subscription "<subscription-id>" --resource-group dev test --strict
python cli.py --mode both --subscription "<subscription-id>" --file .\infra\main.tf --score
python cli.py --mode static --file tests\fixtures\sample.tf --neurostatic --synthesis-output neurostatic-output
```

CLI modes:

- `azure`: live, read-only ARG scan.
- `static`: pre-deployment Checkov scan.
- `both`: combines both finding sets and reports one score.
- `--strict`: adds low-severity findings for ARG properties that are not returned.
- `--output table|json|csv`: selects the output representation.
- `--output csv`: writes CSV to stdout; redirect stdout to a file if needed.
- `--csv PATH`: writes findings directly to a CSV file. This flag takes precedence over
  `--output` except that it cannot be combined with `--output json`.
- `--test-json PATH [PATH ...]`: loads a security-misconfiguration catalog as test findings.
  Use this for JSON records, not ARM templates. JSON templates intended for Checkov still go
  through `--file`.
- `--score`: prints the prototype score for static or combined scans. Azure-only scans do not
  calculate or print a score.
- `--neurostatic`: opts into local Ollama remediation proposals for static IaC files; requires
  `--mode static` and `--synthesis-output DIR`. The model is set in
  `synthesis_agent/agent.py` as `_DEFAULT_OLLAMA_MODEL` (`llama2:latest`).
- `--synthesis-output DIR`: writes proposed configurations to a separate directory and never
  overwrites inputs. Existing output files are preserved unless `--overwrite-synthesis` is set.
- `--ollama-url URL`: select the loopback Ollama API address. The endpoint must be
  localhost/127.0.0.1/::1; source files are not sent to remote APIs.
- `--ollama-timeout SECONDS` and `--max-output-tokens COUNT`: bound model request time and
  generated response size (defaults: 300 seconds and 1,024 tokens).
- `--max-repair-rounds COUNT`: maximum number of Checkov-guided repair iterations per file
  (default: 5); remaining findings are reported rather than silently accepted.

Neurostatic sends Checkov findings and the corresponding file to Ollama, saves the model's
proposal separately, and runs Checkov on each generated file. Remaining Checkov findings are
reported and cause a non-zero exit status. A clean Checkov result is not a security guarantee:
review generated changes and rerun the normal static scan before using them. The tool does not
run Terraform, deploy, or apply generated configurations. Terraform proposals must parse and
preserve resource addresses plus key identity settings before they are written. `--test-json`
catalog data is not accepted in neurostatic mode.

The CLI exits with status 1 if any high-severity finding is present; otherwise it exits 0.
Input/scan errors return status 2. A high finding is not itself an execution error.
Azure-only output is a findings table by default; CSV export is optional and not required.

## Supplied test datasets

The project’s local `test_datasets/` directory and generated `Results/` directory are
intentionally excluded from Git. Dataset-based commands below work only after you supply
the datasets locally; they are not included when cloning this repository.

The Terraform benchmark under
`test_datasets\fintech-misconfig-benchmark\variants` contains variant directories with
`.tf` and `.tfvars` files. Scan the directory recursively with Checkov and export all
returned findings using the command above.

The JSON files under `test_datasets\data-json` are catalog records, not Azure Resource
Manager templates. `misconfigurations.json` contains a list of misconfiguration records;
`cloud_security_complete.json` contains a `misconfigurations` list plus best-practice and QA
data. `--test-json` reads only the misconfiguration records, maps their severity/name/
remediation into findings, and can export those records to CSV. It does not run Checkov on
these catalog records and does not claim that they were detected in deployed resources.
Use `misconfigurations.json` or `cloud_security_complete.json`; `best_practices.json`,
`qa_dataset.json`, and `dataset_statistics.json` are not misconfiguration finding lists.

## Live ARG checks

The scanner evaluates the following returned Storage Account properties:

| Property | Detection |
|---|---|
| `allowBlobPublicAccess` | `true` |
| `supportsHttpsTrafficOnly` | `false` |
| `minimumTlsVersion` | Not TLS 1.2 or TLS 1.3, including missing |
| `networkAcls.defaultAction` | `Allow` |
| `publicNetworkAccess` | `Enabled` or missing |
| `allowCrossTenantReplication` | `true` |
| `isSftpEnabled` | `true` |
| `encryption.requireInfrastructureEncryption` | `false` or missing |
| `encryption.keySource` | `Microsoft.Storage` |
| `allowSharedKeyAccess` | `true` |
| `sku.name` | Starts with `Standard_LRS` (context-dependent) |

ARG access is read-only. The scanner does not create, modify, or delete resources and never
triggers failover. Missing properties are only emitted as generic unknown findings in strict
mode, except where the rule explicitly treats a missing property as a failure.

## Static analysis

The Checkov wrapper accepts `.tf`, `.yaml`, `.yml`, `.json`, and `.bicep` files, as well as
directories. It maps Checkov CRITICAL/HIGH to `high`, MEDIUM to `medium`, and LOW/INFO to
`low`. Optional `SEVERITY_OVERRIDES` are applied by check ID. It uses Checkov's results and
does not reimplement Checkov policies.

The optional local synthesis agent is implemented in
[`synthesis_agent/agent.py`](./synthesis_agent/agent.py). It is disabled unless
`--neurostatic` is passed.

### Neurostatic analysis and synthesis

Neurostatic mode first scans each input with Checkov, sends the file and a small batch of
findings to the local Ollama model, writes a proposed configuration under
`--synthesis-output`, and reruns Checkov. It does not modify the source file or apply
Terraform. Terraform outputs must parse and retain the original resource addresses and
protected identity settings before they are written. Files with no Checkov findings are
copied unchanged. Any remaining findings are reported; a clean Checkov result is not a
security guarantee and generated files still need review.

The small four-line test input is
[`neurostatic_tiny.tf`](./tests/fixtures/neurostatic_tiny.tf). With Ollama running and
`llama2` available, try:

```powershell
python cli.py --mode static --file tests\fixtures\neurostatic_tiny.tf --neurostatic --synthesis-output .\synthesis_agent\test-output --max-repair-rounds 1 --max-output-tokens 512
```

The output should remain a small Terraform file for this fixture; Checkov may identify
additional policies that require more configuration, in which case the report will show
remaining findings rather than claim the file is vulnerability-free. On subsequent runs,
choose another output directory or add `--overwrite-synthesis`. To use a different local
model, change `_DEFAULT_OLLAMA_MODEL` in `synthesis_agent/agent.py`.
`--ollama-timeout`, `--max-output-tokens`, and `--max-repair-rounds` control request time,
response size, and remediation iterations.
The configured Ollama URL is restricted to loopback addresses so source IaC is not sent to
a remote endpoint.

Smoke-test note: with the installed `llama2:latest`, the four-line candidate was also four
lines but unchanged from the insecure input. Checkov still reported 11 findings and the
command exited with status 1. This confirms the end-to-end path and bounded output, not a
successful fix; review the generated file and findings, and do not treat it as remediated.

The included intentionally insecure Terraform fixture should report Checkov findings:
[`sample.tf`](./tests/fixtures/sample.tf). The exact checks emitted can change with Checkov
policy versions; tests accept the historical `CKV_AZURE_2` or the currently observed
`CKV_AZURE_35` default-network-rule check. Checkov versions that omit severity metadata are
treated as low unless a severity override is configured.

## Project scope and next work

The scanner does not currently assess Entra ID MFA, Azure disks, Azure SQL, networking
resources other than the selected Storage Account ACL property, or every CIS control.
Do not mark unimplemented controls as passed. Verify ARG property availability and values in
your own subscription before making claims based on a result.

For the comparative study, choose a non-production workload and region pair, record
read/write latency percentiles, transaction/replication volumes, cost estimate source/date,
RTO, and RPO. Do not trigger production failover. Active-active describes application traffic
handling and does not make a GRS/GZRS secondary storage endpoint writable.

## Tests

```powershell
python -m unittest discover -s tests -v
```
