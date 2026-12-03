"""Baseline Discovery Gap Assessment & Manual Administrative Actions Report."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from gh_governance.configuration import GovernanceConfig


@dataclass
class AssessmentReport:
    enterprise_slug: str
    compliant: List[str] = field(default_factory=list)
    missing_or_weak: List[Dict[str, Any]] = field(default_factory=list)
    breaking_change_risks: List[Dict[str, str]] = field(default_factory=list)
    manual_actions: List[Dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enterprise": self.enterprise_slug,
            "summary": {
                "compliant_controls": len(self.compliant),
                "missing_or_weak_controls": len(self.missing_or_weak),
                "breaking_change_risks": len(self.breaking_change_risks),
                "manual_actions_required": len(self.manual_actions),
            },
            "compliant": self.compliant,
            "missing_or_weak": self.missing_or_weak,
            "breaking_change_risks": self.breaking_change_risks,
            "manual_actions": self.manual_actions,
        }


def assess_inventory(inventory: Dict[str, Any], config: GovernanceConfig) -> AssessmentReport:
    """Assess discovered state against declared policies without modifying anything."""
    report = AssessmentReport(enterprise_slug=config.enterprise_slug)

    ent = inventory.get("enterprise", {})
    streams = ent.get("audit_log_streams") or []
    if any(s.get("enabled") for s in streams if isinstance(s, dict)):
        report.compliant.append("Enterprise audit log streaming active (Azure Event Hubs / Blob)")
    else:
        report.missing_or_weak.append(
            {
                "area": "Observability",
                "finding": "No active enterprise audit log stream configured",
                "remediation": "Enable Azure Event Hubs stream via POST /enterprises/{enterprise}/audit-log/streams",
            }
        )

    custom_src = ent.get("copilot_custom_agents_source") or {}
    if (custom_src.get("repository") or {}).get("name") == ".github-private":
        report.compliant.append("Enterprise .github-private AI governance source configured")
    else:
        report.missing_or_weak.append(
            {
                "area": "Copilot AI Governance",
                "finding": "Enterprise .github-private source repository not bound",
                "remediation": "Provision .github-private via Terraform and bind via PUT /enterprises/{enterprise}/copilot/custom-agents/source",
            }
        )

    for org in inventory.get("organizations", []):
        slug = org.get("slug", "unknown")
        if org.get("default_repository_permission") != "none":
            report.missing_or_weak.append(
                {
                    "area": "Organization Access",
                    "resource": slug,
                    "finding": f"Base repository permission is '{org.get('default_repository_permission')}' instead of 'none'",
                    "remediation": "Set default_repository_permission='none' after verifying team access mappings.",
                }
            )
            report.breaking_change_risks.append(
                {
                    "resource": slug,
                    "change": "Lowering default_repository_permission to 'none'",
                    "impact": "Users relying on implicit org-wide read access without team membership will lose repository read access.",
                    "mitigation": "Map all members to Entra-synced teams before applying in prod.",
                }
            )
        else:
            report.compliant.append(f"Org '{slug}' enforces base permission = none")

        actions = org.get("actions_permissions") or {}
        if actions.get("sha_pinning_required") is not True:
            report.missing_or_weak.append(
                {
                    "area": "Actions Supply Chain",
                    "resource": slug,
                    "finding": "SHA pinning for third-party Actions is not enforced",
                    "remediation": "Enable sha_pinning_required=true via Terraform github_actions_organization_permissions.",
                }
            )
            report.breaking_change_risks.append(
                {
                    "resource": slug,
                    "change": "Enabling sha_pinning_required = true",
                    "impact": "Existing workflows using floating version tags (e.g., @v4) will fail until pinned to 40-char commit SHAs.",
                    "mitigation": "Run Dependabot Actions updates and pin SHAs across repos before enforcing.",
                }
            )

        if actions.get("default_workflow_permissions") != "read":
            report.missing_or_weak.append(
                {
                    "area": "Actions Token Boundary",
                    "resource": slug,
                    "finding": "Default GITHUB_TOKEN permission is 'write' instead of 'read'",
                    "remediation": "Set default_workflow_permissions='read' and declare explicit job permissions.",
                }
            )

    # Include documented manual-only administrative checklist from enterprise.yaml
    for item in config.enterprise.get("enterprise", {}).get("manual_actions_required", []):
        report.manual_actions.append(dict(item))

    return report
