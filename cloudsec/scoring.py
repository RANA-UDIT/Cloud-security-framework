"""Shared finding model and project scoring."""

from dataclasses import asdict, dataclass

import config_user_arg_credentials as config


FindingWeights = dict[str, int]
_SEVERITY_WEIGHTS: FindingWeights = config.SCORE_WEIGHTS


@dataclass(frozen=True)
class Finding:
    severity: str
    resource: str
    issue: str
    recommendation: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def calculate_score(findings: list[Finding]) -> int:
    """Return a project rubric score, not Microsoft's Azure Secure Score."""
    weights = config.SCORE_WEIGHTS
    penalty = sum(weights.get(item.severity.lower(), 0) for item in findings)
    return max(0, 100 - penalty)
