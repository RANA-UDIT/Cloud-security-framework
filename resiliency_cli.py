"""Run the separate Azure resilience cost-estimation module."""

import argparse
import sys
from typing import Sequence

from cloudsec.resiliency import generate_resiliency_estimates, write_estimates_csv


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Estimate monthly Azure Storage resilience scenario costs."
    )
    parser.add_argument(
        "--scenario-file",
        default="resiliency_scenarios.json",
        help=(
            "JSON inputs for missing workload assumptions and recovery targets; "
            "also supplements Terraform input."
        ),
    )
    parser.add_argument(
        "--terraform",
        "--tf",
        nargs="+",
        metavar="PATH",
        help="Terraform .tf file(s) or directory(ies) to analyze without applying them.",
    )
    parser.add_argument(
        "--output-csv",
        default="resiliency-cost-results.csv",
        help="CSV path to write the eight scenario estimates.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        rows = generate_resiliency_estimates(
            args.scenario_file,
            terraform_paths=args.terraform,
        )
        destination = write_estimates_csv(rows, args.output_csv)
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"Resiliency cost estimate failed: {exc}", file=sys.stderr)
        return 2

    print(f"Wrote {len(rows)} scenario estimates to {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
