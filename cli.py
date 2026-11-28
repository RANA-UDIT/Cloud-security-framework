"""Command-line entry point for Azure and static infrastructure scans."""

import argparse
import csv
import json
import sys
from typing import Sequence

import config_user_arg_credentials as config
from cloudsec.scoring import Finding, calculate_score
from cloudsec.json_dataset import scan_json_dataset
from cloudsec.scanner import scan_azure_storage
from cloudsec.static_scanner import scan_static
from synthesis_agent import SynthesisResult, synthesize_static_targets


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Cloud security posture scanner")
    parser.add_argument(
        "-m", "--mode", choices=("azure", "static", "both"), default="both"
    )
    parser.add_argument("-s", "--subscription", metavar="SUB_ID")
    parser.add_argument("-g", "--resource-group", nargs="+", metavar="RG")
    parser.add_argument("-f", "--file", nargs="+", metavar="PATH")
    parser.add_argument("-d", "--dir", nargs="+", metavar="PATH")
    parser.add_argument(
        "--test-json",
        nargs="+",
        metavar="PATH",
        help="load misconfiguration-catalog JSON as test findings (not ARM templates)",
    )
    parser.add_argument(
        "--neurostatic",
        action="store_true",
        help="use local Ollama to propose IaC fixes and validate outputs with Checkov",
    )
    parser.add_argument(
        "--synthesis-output",
        metavar="DIR",
        help="separate directory for neurostatic output files (required with --neurostatic)",
    )
    parser.add_argument(
        "--ollama-url",
        default="http://127.0.0.1:11434",
        metavar="URL",
        help="loopback Ollama API base URL (default: http://127.0.0.1:11434)",
    )
    parser.add_argument(
        "--ollama-timeout",
        type=int,
        default=300,
        metavar="SECONDS",
        help="maximum wait for each local model response (default: 300)",
    )
    parser.add_argument(
        "--max-output-tokens",
        type=int,
        default=1024,
        metavar="COUNT",
        help="maximum tokens generated per file (default: 1024)",
    )
    parser.add_argument(
        "--max-repair-rounds",
        type=int,
        default=5,
        metavar="COUNT",
        help="maximum Checkov-guided local-model repair rounds per file (default: 5)",
    )
    parser.add_argument(
        "--overwrite-synthesis",
        action="store_true",
        help="allow neurostatic outputs to replace files already in --synthesis-output",
    )
    parser.add_argument(
        "-o", "--output", choices=("table", "json", "csv"), default="table"
    )
    parser.add_argument(
        "-c",
        "--csv",
        metavar="PATH",
        help="write findings to this CSV file; takes precedence over --output",
    )
    parser.add_argument("-S", "--score", action="store_true")
    parser.add_argument("-t", "--strict", action="store_true")
    return parser


def _print_findings(
    findings: list[Finding],
    output_format: str,
    include_score: bool,
    csv_path: str | None = None,
    use_pandas: bool = True,
) -> None:
    data = [finding.to_dict() for finding in findings]
    columns = ["severity", "resource", "issue", "recommendation"]
    frame = None
    if use_pandas and (csv_path is not None or output_format in {"table", "csv"}):
        import pandas as pd

        frame = pd.DataFrame(data, columns=columns)
    score = calculate_score(findings) if include_score else None
    if csv_path is not None:
        if frame is not None:
            frame.to_csv(csv_path, index=False)
        else:
            with open(csv_path, "w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=columns)
                writer.writeheader()
                writer.writerows(data)
        print(f"CSV results written to {csv_path}")
        if score is not None:
            print(f"Prototype score: {score}/100")
        return
    if output_format == "json":
        result: dict[str, object] = {"findings": data}
        if score is not None:
            result["score"] = score
        print(json.dumps(result, indent=2))
        return

    if output_format == "csv":
        if frame is not None:
            print(frame.to_csv(index=False), end="")
        else:
            writer = csv.DictWriter(sys.stdout, fieldnames=columns)
            writer.writeheader()
            writer.writerows(data)
        if score is not None:
            print(f"Prototype score: {score}/100", file=sys.stderr)
        return

    if frame is not None:
        print(frame.to_string(index=False))
    else:
        widths = {
            column: max(
                [len(column), *(len(str(row[column])) for row in data)]
            )
            for column in columns
        }
        print("  ".join(column.ljust(widths[column]) for column in columns))
        print("  ".join("-" * widths[column] for column in columns))
        for row in data:
            print("  ".join(str(row[column]).ljust(widths[column]) for column in columns))
    if score is not None:
        print(f"\nPrototype score: {score}/100")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    subscription_id = (
        args.subscription
        if args.subscription is not None
        else config.AZURE_SUBSCRIPTION_ID
    )
    resource_groups = (
        args.resource_group
        if args.resource_group is not None
        else config.AZURE_RESOURCE_GROUPS
    )
    static_targets = [
        *config.STATIC_SCAN_TARGETS,
        *(args.file or []),
        *(args.dir or []),
    ]
    test_json_paths = args.test_json or []
    validation_targets = [*static_targets, *test_json_paths]
    if args.mode == "azure" and test_json_paths:
        parser.error("--test-json can only be used with --mode static or --mode both.")
    if args.csv is not None and args.output == "json":
        parser.error("--csv cannot be combined with --output json.")
    if args.neurostatic and args.mode != "static":
        parser.error("--neurostatic requires --mode static; it does not scan Azure resources.")
    if args.neurostatic and not args.synthesis_output:
        parser.error("--neurostatic requires --synthesis-output DIR.")
    if args.synthesis_output and not args.neurostatic:
        parser.error("--synthesis-output can only be used with --neurostatic.")
    if args.overwrite_synthesis and not args.neurostatic:
        parser.error("--overwrite-synthesis can only be used with --neurostatic.")
    if args.neurostatic and test_json_paths:
        parser.error("--neurostatic only accepts infrastructure files, not --test-json catalogs.")

    try:
        config.validate(
            args.mode,
            subscription_id=subscription_id,
            static_targets=validation_targets,
        )
        findings: list[Finding] = []
        synthesis_results: list[SynthesisResult] = []
        if args.mode in {"azure", "both"}:
            from azure.core.exceptions import AzureError

            try:
                findings.extend(
                    scan_azure_storage(
                        subscription_id,
                        resource_groups=resource_groups,
                        strict_mode=args.strict,
                    )
                )
            except AzureError as exc:
                print(
                    f"Azure scan failed: {exc}. Confirm authentication and read permissions.",
                    file=sys.stderr,
                )
                return 2
        if args.mode in {"static", "both"}:
            if args.neurostatic:
                synthesis_results = synthesize_static_targets(
                    static_targets,
                    args.synthesis_output,
                    ollama_url=args.ollama_url,
                    timeout_seconds=args.ollama_timeout,
                    max_output_tokens=args.max_output_tokens,
                    max_repair_rounds=args.max_repair_rounds,
                    overwrite=args.overwrite_synthesis,
                )
                for result in synthesis_results:
                    findings.extend(result.original_findings)
            elif static_targets:
                findings.extend(scan_static(static_targets))
            if test_json_paths:
                findings.extend(scan_json_dataset(test_json_paths))
    except (ValueError, RuntimeError, FileNotFoundError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.mode == "azure" and args.score:
        print("Note: --score is ignored for Azure-only scans.", file=sys.stderr)
    include_score = args.score and args.mode != "azure"
    output_format = "csv" if args.csv is not None else args.output
    try:
        _print_findings(
            findings,
            output_format,
            include_score,
            csv_path=args.csv,
            use_pandas=not args.neurostatic,
        )
    except OSError as exc:
        print(f"Could not write output: {exc}", file=sys.stderr)
        return 2
    for result in synthesis_results:
        status = (
            "Checkov validation: no failed checks"
            if result.checkov_validation_passed
            else f"Checkov validation: {len(result.validation_findings)} finding(s) remain"
        )
        print(
            f"Neurostatic output: {result.source_path} -> {result.output_path}\n"
            f"{status}. {''.join(char for char in result.summary if char.isprintable())}",
            file=sys.stderr,
        )
    has_high_findings = any(finding.severity == "high" for finding in findings)
    has_unresolved_generated_findings = any(
        result.validation_findings for result in synthesis_results
    )
    return 1 if has_high_findings or has_unresolved_generated_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
