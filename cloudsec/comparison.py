"""Qualitative comparison baseline for redundancy and failover designs."""

import pandas as pd


_REDUNDANCY = {
    "LRS": (
        "Lowest relative storage cost",
        "Low latency for local access",
        "Copies within one datacenter/region; regional disaster recovery is not provided",
    ),
    "ZRS": (
        "Higher than LRS",
        "Low latency for zonal workloads",
        "Copies across availability zones in a region",
    ),
    "GRS": (
        "Higher than LRS",
        "Low latency for primary-region access; secondary reads depend on RA-GRS",
        "Copies to a paired secondary region; secondary is normally not directly writable",
    ),
    "GZRS": (
        "Higher than ZRS",
        "Low latency for primary-region access; secondary reads depend on RA-GZRS",
        "Zone redundancy in the primary region plus replication to a secondary region",
    ),
}

_FAILOVER = {
    "Active-Passive": (
        "Lower when the secondary is kept minimally provisioned",
        "Failover is required; recovery time depends on detection, promotion, and routing",
        "Simpler write ownership; define and test promotion and data recovery",
    ),
    "Active-Active": (
        "Higher because multiple regions serve traffic",
        "Can serve nearby users, but cross-region writes and routing add complexity",
        "Requires application-level consistency, conflict handling, and health-based routing",
    ),
}


def build_comparison() -> pd.DataFrame:
    """Return an eight-row qualitative design matrix, not measured benchmark results."""
    rows = []
    for redundancy, details in _REDUNDANCY.items():
        for strategy, failover in _FAILOVER.items():
            rows.append(
                {
                    "Redundancy": redundancy,
                    "Failover strategy": strategy,
                    "Relative storage cost": details[0],
                    "Expected latency profile": details[1],
                    "Durability / replication design": details[2],
                    "Operational cost / complexity": failover[0],
                    "Availability / recovery trade-off": failover[1],
                    "Design notes": failover[2],
                }
            )
    return pd.DataFrame(rows)
