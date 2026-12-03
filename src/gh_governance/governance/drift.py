"""Configuration Drift Detector comparing declared YAML baselines to live/discovered snapshots."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List

from gh_governance.configuration import GovernanceConfig
from gh_governance.governance.compliance import ComplianceEngine


@dataclass
class DriftItem:
    control_id: str
    domain: str
    resource: str
    declared: Any
    actual: Any
    severity: str
    remediation_owner: str  # terraform | api | manual


@dataclass
class DriftReport:
    enterprise: str
    checked_at: str
    drifted_items: List[DriftItem] = field(default_factory=list)

    @property
    def has_drift(self) -> bool:
        return len(self.drifted_items) > 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enterprise": self.enterprise,
            "checked_at": self.checked_at,
            "has_drift": self.has_drift,
            "drift_count": len(self.drifted_items),
            "items": [asdict(i) for i in self.drifted_items],
        }


class DriftDetector:
    """Detects configuration drift and classifies the engine responsible for convergence."""

    def __init__(self, config: GovernanceConfig) -> None:
        self.config = config
        self._compliance = ComplianceEngine(config)

    @staticmethod
    def _owner_for_control(control_id: str) -> str:
        if control_id.startswith(("ORG-", "ACT-", "REPO-")):
            return "terraform"
        if control_id.startswith(("AI-", "SEC-", "OBS-")):
            return "api"
        return "manual"

    def detect(self, inventory: Dict[str, Any]) -> DriftReport:
        report = self._compliance.evaluate(inventory)
        items = [
            DriftItem(
                control_id=f.control_id,
                domain=f.domain,
                resource=f.resource,
                declared=f.expected_value,
                actual=f.current_value,
                severity=f.severity.value,
                remediation_owner=self._owner_for_control(f.control_id),
            )
            for f in report.findings
            if f.status == "FAIL"
        ]
        return DriftReport(
            enterprise=self.config.enterprise_slug,
            checked_at=datetime.now(timezone.utc).isoformat(),
            drifted_items=items,
        )
