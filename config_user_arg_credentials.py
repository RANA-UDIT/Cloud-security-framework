"""User/project configuration.

Do NOT commit real secrets; prefer environment variables.

Set AZURE_SUBSCRIPTION_ID and, when needed by your credential flow,
AZURE_TENANT_ID in the environment. Configure optional scan targets and scoring
below. This module contains no credentials by default.
"""

import os


AZURE_SUBSCRIPTION_ID = os.environ.get("AZURE_SUBSCRIPTION_ID", "")
"""Subscription to scan; can be overridden with the CLI --subscription option."""

AZURE_TENANT_ID = os.environ.get("AZURE_TENANT_ID", "")
"""Optional tenant identifier used by the active Azure identity configuration."""

AZURE_RESOURCE_GROUPS: list[str] = []
"""Optional Azure resource-group filter; an empty list scans the whole subscription."""

STATIC_SCAN_TARGETS: list[str] = []
"""Default Terraform, YAML, JSON/ARM, or Bicep files and directories for static scans."""

SEVERITY_OVERRIDES: dict[str, str] = {}
"""Optional Checkov check-ID overrides, for example {"CKV_AZURE_2": "high"}."""

SCORE_WEIGHTS: dict[str, int] = {"high": 20, "medium": 10, "low": 5}
"""Penalty per finding severity in the prototype score (not Azure Secure Score)."""


def validate(
    mode: str,
    *,
    subscription_id: str | None = None,
    static_targets: list[str] | None = None,
) -> None:
    """Raise a clear error when the selected scan mode has no required input."""
    normalized_mode = mode.lower()
    if normalized_mode not in {"azure", "static", "both"}:
        raise ValueError("mode must be one of: azure, static, both")

    if normalized_mode in {"azure", "both"}:
        selected_subscription = (
            AZURE_SUBSCRIPTION_ID if subscription_id is None else subscription_id
        )
        if not selected_subscription.strip():
            raise ValueError(
                "Azure mode requires a subscription ID; use --subscription or set "
                "AZURE_SUBSCRIPTION_ID."
            )

    if normalized_mode in {"static", "both"} and not static_targets:
        raise ValueError(
            "Static mode requires scan targets; use --file/--dir or configure "
            "STATIC_SCAN_TARGETS."
        )
