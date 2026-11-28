"""Load security-misconfiguration catalog JSON as test findings.

These records are knowledge-base/test data, not deployed resources or ARM templates.
"""

import json
from pathlib import Path
from typing import Any

from cloudsec.scoring import Finding


_SEVERITY_MAP = {
    "CRITICAL": "high",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "low",
}


def _extract_misconfigurations(data: Any, source: Path) -> list[dict[str, Any]]:
    if isinstance(data, dict):
        data = data.get("misconfigurations")
    if not isinstance(data, list):
        raise ValueError(
            f"{source} must contain a list of misconfigurations or a "
            "'misconfigurations' list."
        )
    if any(not isinstance(record, dict) for record in data):
        raise ValueError(f"{source} contains a misconfiguration record that is not an object.")
    if data and not any("severity" in record for record in data):
        raise ValueError(
            f"{source} does not look like a misconfiguration dataset: "
            "records must include a severity field."
        )
    return data


def scan_json_dataset(paths: list[str]) -> list[Finding]:
    """Convert misconfiguration catalog records into findings for test/report purposes."""
    if not paths:
        raise ValueError("Provide at least one JSON dataset path.")

    findings: list[Finding] = []
    for raw_path in paths:
        source = Path(raw_path).expanduser()
        if not source.is_file():
            raise FileNotFoundError(f"JSON dataset file does not exist: {source}")
        if source.suffix.lower() != ".json":
            raise ValueError(f"JSON dataset path must end in .json: {source}")

        try:
            data = json.loads(source.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON dataset {source}: {exc}") from exc

        records = _extract_misconfigurations(data, source)
        for index, record in enumerate(records, start=1):
            check_id = str(record.get("id") or f"record-{index}")
            name = (
                record.get("name_en")
                or record.get("name")
                or record.get("name_fr")
                or check_id
            )
            severity = _SEVERITY_MAP.get(
                str(record.get("severity") or "LOW").strip().upper(),
                "low",
            )
            recommendation = (
                record.get("remediation_en")
                or record.get("remediation")
                or record.get("remediation_fr")
                or "No remediation guidance is present in this dataset record."
            )
            findings.append(
                Finding(
                    severity=severity,
                    resource=f"{source.name}#{check_id}",
                    issue=f"{check_id} — {name}",
                    recommendation=str(recommendation),
                )
            )

    return findings
