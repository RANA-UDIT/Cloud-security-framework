"""Read-only Azure storage checks and a local demonstration dataset."""

import json
from typing import Any

import config_user_arg_credentials as config
from cloudsec.scoring import Finding, _SEVERITY_WEIGHTS, calculate_score

__all__ = [
    "Finding",
    "_SEVERITY_WEIGHTS",
    "calculate_score",
    "scan_azure_storage",
    "scan_demo",
    "_check_properties",
    "_read_property",
]


def scan_demo() -> list[Finding]:
    """Return deterministic sample findings without contacting Azure."""
    return [
        Finding(
            severity="high",
            resource="demo-storage-public",
            issue="Anonymous blob access is enabled.",
            recommendation="Disable anonymous blob access unless it is explicitly required.",
        ),
        Finding(
            severity="medium",
            resource="demo-storage-https",
            issue="Secure transfer is not required.",
            recommendation="Require HTTPS for storage account requests.",
        ),
        Finding(
            severity="medium",
            resource="demo-storage-tls",
            issue="Minimum TLS version is below TLS 1.2 or not configured.",
            recommendation="Set the minimum TLS version to TLS 1.2.",
        ),
    ]


def _read_property(properties: dict[str, Any], name: str) -> Any:
    """Read dotted Azure property paths with camelCase/snake_case tolerance."""
    current: Any = properties
    for path_part in name.split("."):
        if not isinstance(current, dict):
            return None

        if path_part in current:
            current = current[path_part]
            continue

        snake_name = []
        for character in path_part:
            if character.isupper():
                snake_name.extend(("_", character.lower()))
            else:
                snake_name.append(character)
        snake_key = "".join(snake_name)
        if snake_key in current:
            current = current[snake_key]
            continue

        normalized = path_part.replace("_", "").lower()
        matching_key = next(
            (
                key
                for key in current
                if isinstance(key, str) and key.replace("_", "").lower() == normalized
            ),
            None,
        )
        if matching_key is None:
            return None
        current = current[matching_key]

    return current


def _check_properties(
    properties: dict[str, Any],
    resource: str = "unknown storage account",
    strict_mode: bool = False,
) -> list[Finding]:
    """Evaluate the selected Storage controls without requiring Azure SDK access."""
    findings: list[Finding] = []

    checks = [
        (
            "allowBlobPublicAccess",
            lambda value: value is True,
            "high",
            "Anonymous blob access is enabled.",
            "Disable anonymous blob access unless it is explicitly required.",
        ),
        (
            "supportsHttpsTrafficOnly",
            lambda value: value is False,
            "medium",
            "Secure transfer is not required.",
            "Require HTTPS for storage account requests.",
        ),
        (
            "minimumTlsVersion",
            lambda value: str(value).upper() not in {"TLS1_2", "TLS1_3"},
            "medium",
            "Minimum TLS version is below TLS 1.2 or not configured.",
            "Set the minimum TLS version to TLS 1.2.",
        ),
        (
            "networkAcls.defaultAction",
            lambda value: isinstance(value, str) and value.casefold() == "allow",
            "high",
            "The storage network default action allows traffic.",
            "Set the network ACL default action to Deny and explicitly allow trusted access.",
        ),
        (
            "publicNetworkAccess",
            lambda value: value is None
            or (isinstance(value, str) and value.casefold() == "enabled"),
            "high",
            "Public network access is enabled or not configured.",
            "Disable public network access or document and restrict the required exposure.",
        ),
        (
            "allowCrossTenantReplication",
            lambda value: value is True,
            "medium",
            "Cross-tenant replication is enabled.",
            "Disable cross-tenant replication unless it is explicitly required.",
        ),
        (
            "isSftpEnabled",
            lambda value: value is True,
            "low",
            "SFTP access is enabled.",
            "Disable SFTP if it is not required and review local-user access.",
        ),
        (
            "encryption.requireInfrastructureEncryption",
            lambda value: value is False or value is None,
            "medium",
            "Infrastructure encryption is disabled or not configured.",
            "Enable infrastructure encryption where required by the security policy.",
        ),
        (
            "encryption.keySource",
            lambda value: isinstance(value, str)
            and value.casefold() == "microsoft.storage",
            "low",
            "Storage uses Microsoft-managed encryption keys.",
            "Assess whether customer-managed keys are required by the organization.",
        ),
        (
            "allowSharedKeyAccess",
            lambda value: value is True,
            "medium",
            "Shared key authorization is enabled.",
            "Disable shared key access when workloads can use Microsoft Entra ID.",
        ),
        (
            "sku.name",
            lambda value: isinstance(value, str)
            and value.casefold().startswith("standard_lrs"),
            "low",
            "The storage account uses LRS (context-dependent).",
            "Confirm LRS meets the workload's availability and disaster-recovery needs.",
        ),
    ]

    for property_path, fails, severity, issue, recommendation in checks:
        value = _read_property(properties, property_path)
        if value is None and strict_mode:
            findings.append(
                Finding(
                    severity="low",
                    resource=resource,
                    issue="Property not assessed (unknown)",
                    recommendation=f"Review the {property_path} setting and confirm it is available.",
                )
            )
        if fails(value):
            findings.append(
                Finding(
                    severity=severity,
                    resource=resource,
                    issue=issue,
                    recommendation=recommendation,
                )
            )

    return findings


def _build_query(resource_groups: list[str] | None) -> str:
    query = """
Resources
| where type =~ 'microsoft.storage/storageaccounts'
"""
    if resource_groups:
        group_literals = ", ".join(json.dumps(group) for group in resource_groups)
        query += f"| where resourceGroup in~ ({group_literals})\n"
    query += "| project id, name, properties, sku"
    return query


def scan_azure_storage(
    subscription_id: str | None = None,
    resource_groups: list[str] | None = None,
    strict_mode: bool = False,
) -> list[Finding]:
    """Query selected Storage properties through read-only Azure Resource Graph."""
    selected_subscription = (
        config.AZURE_SUBSCRIPTION_ID if subscription_id is None else subscription_id
    )
    selected_groups = (
        config.AZURE_RESOURCE_GROUPS if resource_groups is None else resource_groups
    )
    if not selected_subscription.strip():
        raise ValueError("subscription_id must not be empty")

    from azure.identity import DefaultAzureCredential
    from azure.mgmt.resourcegraph import ResourceGraphClient
    from azure.mgmt.resourcegraph.models import QueryRequest

    credential = DefaultAzureCredential()
    client = None
    try:
        client = ResourceGraphClient(credential)
        response = client.resources(
            QueryRequest(
                subscriptions=[selected_subscription],
                query=_build_query(selected_groups),
            )
        )
        rows = response.data or []
    finally:
        if client is not None:
            client.close()
        credential.close()

    findings: list[Finding] = []
    for row in rows:
        properties = dict(row.get("properties") or {})
        if "sku" not in properties and row.get("sku") is not None:
            properties["sku"] = row["sku"]
        resource_name = row.get("name") or row.get("id") or "unknown storage account"
        findings.extend(
            _check_properties(
                properties,
                resource=resource_name,
                strict_mode=strict_mode,
            )
        )

    return findings
