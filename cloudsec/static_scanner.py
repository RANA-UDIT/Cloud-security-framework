"""Checkov subprocess wrapper for pre-deployment infrastructure scans."""

import importlib.util
import json
import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import config_user_arg_credentials as config
from cloudsec.scoring import Finding


logger = logging.getLogger(__name__)
_SUPPORTED_SUFFIXES = {".tf", ".yaml", ".yml", ".json", ".bicep"}
_SEVERITY_MAP = {
    "CRITICAL": "high",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "low",
}


def _checkov_command() -> list[str]:
    executable = shutil.which("checkov")
    if os.name == "nt":
        executable = next(
            (
                candidate
                for suffix in (".exe", ".com", ".bat", ".cmd")
                if (candidate := shutil.which(f"checkov{suffix}")) is not None
            ),
            executable,
        )
    if executable is None:
        raise RuntimeError(
            "Checkov was not found. Install it in this Python environment with "
            "`python -m pip install checkov`."
        )

    if os.name == "nt" and Path(executable).suffix.lower() in {".cmd", ".bat"}:
        if importlib.util.find_spec("checkov") is None:
            raise RuntimeError(
                "The Checkov command is present, but Checkov is not installed in the "
                "active Python environment. Install it with `python -m pip install checkov`."
            )
        runner = (
            "import sys; from checkov.main import Checkov; "
            "sys.argv = ['checkov', *sys.argv[1:]]; "
            "raise SystemExit(Checkov().run())"
        )
        return [sys.executable, "-c", runner]

    return [executable]


def _parse_checkov_output(output: str, target: str) -> list[dict[str, Any]]:
    try:
        parsed = json.loads(output)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Checkov returned invalid JSON for {target}: {exc}") from exc

    if isinstance(parsed, dict):
        return parsed.get("results", {}).get("failed_checks", []) or []
    if isinstance(parsed, list):
        failed_checks: list[dict[str, Any]] = []
        for result in parsed:
            if isinstance(result, dict):
                failed_checks.extend(result.get("results", {}).get("failed_checks", []) or [])
        return failed_checks
    raise ValueError(f"Checkov returned an unsupported JSON shape for {target}.")


def _finding_from_check(check: dict[str, Any]) -> Finding:
    check_id = str(check.get("check_id") or "UNKNOWN_CHECK")
    check_name = str(check.get("check_name") or check_id)
    raw_severity = str(check.get("severity") or "LOW").upper()
    severity = _SEVERITY_MAP.get(raw_severity, "low")
    override = config.SEVERITY_OVERRIDES.get(check_id)
    if override is not None:
        normalized_override = override.lower()
        if normalized_override not in {"high", "medium", "low"}:
            raise ValueError(
                f"Invalid severity override for {check_id}: {override!r}; "
                "use high, medium, or low."
            )
        severity = normalized_override

    file_path = str(check.get("file_path") or check.get("repo_file_path") or "unknown")
    line_range = check.get("file_line_range") or "unknown lines"
    if isinstance(line_range, list):
        line_range = "-".join(str(line) for line in line_range)
    guideline = check.get("guideline") or check_name

    return Finding(
        severity=severity,
        resource=f"{file_path}:{line_range}",
        issue=f"{check_id} — {check_name}",
        recommendation=str(guideline),
    )


def scan_static(paths: list[str]) -> list[Finding]:
    """Run Checkov on Terraform, YAML, JSON/ARM, and Bicep targets."""
    command = _checkov_command()
    if not paths:
        raise ValueError("At least one static scan file or directory is required.")

    findings: list[Finding] = []
    for raw_path in paths:
        target = Path(raw_path).expanduser()
        if not target.exists():
            raise FileNotFoundError(f"Static scan target does not exist: {target}")
        if target.is_file() and target.suffix.lower() not in _SUPPORTED_SUFFIXES:
            supported = ", ".join(sorted(_SUPPORTED_SUFFIXES))
            raise ValueError(f"Unsupported static scan file {target}; supported: {supported}")

        if target.is_dir():
            target_args = ["-d", str(target)]
        else:
            target_args = ["-f", str(target)]
        args = [*target_args, "--output", "json", "--quiet", "--compact"]
        try:
            result = subprocess.run(
                [*command, *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
        except OSError as exc:
            raise RuntimeError(f"Could not launch Checkov for {target}: {exc}") from exc

        output = result.stdout.strip()
        if not output:
            if result.returncode != 0:
                logger.error(
                    "Checkov exited with code %s and no JSON output for %s: %s",
                    result.returncode,
                    target,
                    result.stderr.strip(),
                )
                continue
            raise RuntimeError(f"Checkov returned no JSON output for {target}.")

        try:
            checks = _parse_checkov_output(output, str(target))
        except ValueError:
            if result.returncode != 0:
                logger.error(
                    "Checkov exited with code %s and invalid JSON for %s: %s",
                    result.returncode,
                    target,
                    result.stderr.strip(),
                )
                continue
            raise

        findings.extend(_finding_from_check(check) for check in checks)

    return findings
