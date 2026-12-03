"""Continuous Compliance Engine (Desired State vs Actual State).

Evaluates Enterprise, Organization, Repository, Actions, Security, Copilot AI Controls,
and Exception Waivers with Critical/High/Medium/Low/Informational risk classifications.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from gh_governance.configuration import GovernanceConfig


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"


@dataclass
class ComplianceFinding:
    control_id: str
    domain: str
    resource: str
    current_value: Any
    expected_value: Any
    severity: Severity
    status: str  # PASS | FAIL | WAIVED
    remediation: str
    automated_remediation: bool
    doc_url: str
    waiver_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class ComplianceReport:
    enterprise: str
    generated_at: str
    findings: List[ComplianceFinding] = field(default_factory=list)

    @property
    def summary(self) -> Dict[str, Any]:
        total = len(self.findings)
        passed = sum(1 for f in self.findings if f.status == "PASS")
        waived = sum(1 for f in self.findings if f.status == "WAIVED")
        failed = [f for f in self.findings if f.status == "FAIL"]
        by_sev = {s.value: 0 for s in Severity}
        for f in failed:
            by_sev[f.severity.value] += 1
        score = round(((passed + waived) / total) * 100, 1) if total else 100.0
        return {
            "total_controls": total,
            "passed": passed,
            "waived": waived,
            "failed": len(failed),
            "compliance_score_percent": score,
            "failed_by_severity": by_sev,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enterprise": self.enterprise,
            "generated_at": self.generated_at,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
        }


class ComplianceEngine:
    """Evaluates discovered GitHub Enterprise state against declared YAML policies."""

    def __init__(self, config: GovernanceConfig) -> None:
        self.config = config

    def _find_waiver(
        self, control_id: str, resource: str, active_waivers: List[Dict[str, Any]]
    ) -> Optional[str]:
        for w in active_waivers:
            if w.get("control_id") == control_id and w.get("resource") == resource:
                return str(w.get("id"))
        return None

    def evaluate(
        self, inventory: Dict[str, Any], as_of: Optional[date] = None
    ) -> ComplianceReport:
        today = as_of or date.today()
        active_waivers = self.config.active_exceptions(today)
        expired_waivers = self.config.expired_exceptions(today)
        findings: List[ComplianceFinding] = []

        def record(
            control_id: str,
            domain: str,
            resource: str,
            current: Any,
            expected: Any,
            passed: bool,
            severity: Severity,
            remediation: str,
            automated: bool,
            doc_url: str,
        ) -> None:
            waiver_id = None if passed else self._find_waiver(control_id, resource, active_waivers)
            status = "PASS" if passed else ("WAIVED" if waiver_id else "FAIL")
            findings.append(
                ComplianceFinding(
                    control_id=control_id,
                    domain=domain,
                    resource=resource,
                    current_value=current,
                    expected_value=expected,
                    severity=severity,
                    status=status,
                    remediation=remediation,
                    automated_remediation=automated,
                    doc_url=doc_url,
                    waiver_id=waiver_id,
                )
            )

        ent = inventory.get("enterprise", {})
        ent_slug = self.config.enterprise_slug

        # 1. Expired waivers check
        for exp in expired_waivers:
            record(
                control_id="GOV-WAIVER-EXP",
                domain="Governance Waivers",
                resource=str(exp.get("resource")),
                current=f"expired on {exp.get('expires_on')}",
                expected="active unexpired exception or remediated control",
                passed=False,
                severity=Severity.HIGH,
                remediation=f"Remediate {exp.get('control_id')} or renew exception {exp.get('id')} with Security approval.",
                automated=False,
                doc_url="https://docs.github.com/en/enterprise-cloud@latest/admin/policies",
            )

        # 2. Enterprise Audit Log Streaming
        streams = ent.get("audit_log_streams") or []
        has_stream = any(isinstance(s, dict) and s.get("enabled") for s in streams)
        record(
            control_id="OBS-001",
            domain="Security & Observability",
            resource=f"enterprise/{ent_slug}",
            current="enabled" if has_stream else "disabled",
            expected="enabled (Azure Event Hubs / Blob)",
            passed=has_stream,
            severity=Severity.CRITICAL,
            remediation="Configure Enterprise Audit Log Streaming to Azure Event Hubs / Microsoft Sentinel.",
            automated=True,
            doc_url="https://docs.github.com/en/enterprise-cloud@latest/rest/enterprise-admin/audit-log",
        )

        # 3. Enterprise Copilot Default Model Policy (fail-closed)
        desired_model_def = (
            self.config.ai_models.get("enterprise_model_policy", {}).get("default_availability", "disabled")
        )
        actual_model_def = (
            (ent.get("copilot_model_policies") or {}).get("default_availability") or {}
        ).get("policy_state", "unconfigured")
        record(
            control_id="AI-001",
            domain="Copilot AI Governance",
            resource=f"enterprise/{ent_slug}/copilot/model-policies",
            current=actual_model_def,
            expected=desired_model_def,
            passed=actual_model_def == desired_model_def,
            severity=Severity.HIGH,
            remediation="Run `governance copilot apply` to set enterprise model default_availability to fail-closed.",
            automated=True,
            doc_url="https://docs.github.com/en/enterprise-cloud@latest/rest/enterprise-admin/ai-controls",
        )

        # 4. Prohibited AI models disabled
        prohibited = {
            m["model_name"]
            for m in self.config.ai_models.get("enterprise_model_policy", {}).get("prohibited_models", [])
        }
        live_models = {
            m["model_name"]: m.get("policy_state")
            for m in (ent.get("copilot_model_policies") or {}).get("models", [])
        }
        for model_name in sorted(prohibited):
            if model_name in live_models:
                record(
                    control_id="AI-002",
                    domain="Copilot AI Governance",
                    resource=f"enterprise/{ent_slug}/model/{model_name}",
                    current=live_models[model_name],
                    expected="disabled",
                    passed=live_models[model_name] == "disabled",
                    severity=Severity.HIGH,
                    remediation=f"Disable prohibited model '{model_name}' via PATCH /enterprises/{ent_slug}/copilot/model-policies.",
                    automated=True,
                    doc_url="https://docs.github.com/en/enterprise-cloud@latest/rest/enterprise-admin/ai-controls",
                )

        # 5. Enterprise .github-private source configured
        src_repo = ((ent.get("copilot_custom_agents_source") or {}).get("repository") or {}).get("name")
        record(
            control_id="AI-003",
            domain="Copilot AI Governance",
            resource=f"enterprise/{ent_slug}/custom-agents/source",
            current=src_repo or "not_configured",
            expected=".github-private",
            passed=src_repo == ".github-private",
            severity=Severity.MEDIUM,
            remediation="Bind .github-private via PUT /enterprises/{enterprise}/copilot/custom-agents/source.",
            automated=True,
            doc_url="https://docs.github.com/en/enterprise-cloud@latest/rest/copilot/copilot-custom-agents",
        )

        # 6. Organization & Repository Controls
        org_defaults = self.config.organizations.get("organization_defaults", {})
        for org in inventory.get("organizations", []):
            slug = org.get("slug", "unknown")

            record(
                control_id="ORG-001",
                domain="Organization Governance",
                resource=f"org/{slug}",
                current=org.get("default_repository_permission"),
                expected=org_defaults.get("default_repository_permission", "none"),
                passed=org.get("default_repository_permission")
                == org_defaults.get("default_repository_permission", "none"),
                severity=Severity.HIGH,
                remediation="Apply Terraform module.organization to set default_repository_permission = 'none'.",
                automated=True,
                doc_url="https://docs.github.com/en/organizations/managing-user-access-to-your-organizations-repositories",
            )

            record(
                control_id="ORG-002",
                domain="Organization Governance",
                resource=f"org/{slug}/public-repo-creation",
                current=org.get("members_can_create_public_repositories"),
                expected=False,
                passed=org.get("members_can_create_public_repositories") is False,
                severity=Severity.CRITICAL,
                remediation="Disable members_can_create_public_repositories via Terraform github_organization_settings.",
                automated=True,
                doc_url="https://docs.github.com/en/organizations/managing-organization-settings",
            )

            record(
                control_id="IAM-001",
                domain="Identity & Access",
                resource=f"org/{slug}/two-factor",
                current=org.get("two_factor_requirement_enabled"),
                expected=True,
                passed=org.get("two_factor_requirement_enabled") is True,
                severity=Severity.CRITICAL,
                remediation="Enforce Entra ID Conditional Access MFA and GitHub two-factor authentication.",
                automated=False,
                doc_url="https://docs.github.com/en/organizations/keeping-your-organization-secure",
            )

            actions = org.get("actions_permissions") or {}
            record(
                control_id="ACT-001",
                domain="Actions Supply Chain",
                resource=f"org/{slug}/actions-default-token",
                current=actions.get("default_workflow_permissions"),
                expected="read",
                passed=actions.get("default_workflow_permissions") == "read",
                severity=Severity.HIGH,
                remediation="Set default_workflow_permissions='read' via Terraform github_actions_organization_workflow_permissions.",
                automated=True,
                doc_url="https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions",
            )

            record(
                control_id="ACT-002",
                domain="Actions Supply Chain",
                resource=f"org/{slug}/actions-sha-pinning",
                current=actions.get("sha_pinning_required"),
                expected=True,
                passed=actions.get("sha_pinning_required") is True,
                severity=Severity.HIGH,
                remediation="Enable sha_pinning_required=true via Terraform github_actions_organization_permissions.",
                automated=True,
                doc_url="https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions",
            )

            # Repository-level tier checks
            for repo in org.get("repositories", []):
                if repo.get("archived"):
                    continue
                full_name = repo.get("full_name", f"{slug}/{repo.get('name')}")
                tier = repo.get("tier", "tier-2-standard")

                record(
                    control_id="REPO-001",
                    domain="Repository Governance",
                    resource=full_name,
                    current=repo.get("visibility"),
                    expected="internal or private",
                    passed=repo.get("visibility") in {"internal", "private"},
                    severity=Severity.CRITICAL,
                    remediation=f"Convert '{full_name}' from public to internal/private visibility unless explicitly waived.",
                    automated=True,
                    doc_url="https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features",
                )

                record(
                    control_id="SEC-001",
                    domain="GitHub Advanced Security",
                    resource=full_name,
                    current=repo.get("push_protection"),
                    expected="enabled",
                    passed=repo.get("push_protection") == "enabled",
                    severity=Severity.CRITICAL if tier == "tier-1-critical" else Severity.HIGH,
                    remediation=f"Attach enforced Code Security Configuration enabling Secret Scanning Push Protection on '{full_name}'.",
                    automated=True,
                    doc_url="https://docs.github.com/en/rest/code-security/configurations",
                )

                if tier == "tier-1-critical":
                    record(
                        control_id="SEC-004",
                        domain="Repository Governance",
                        resource=full_name,
                        current=repo.get("signed_commits_required"),
                        expected=True,
                        passed=repo.get("signed_commits_required") is True,
                        severity=Severity.MEDIUM,
                        remediation="Enforce required_signatures=true on Tier 1 organization ruleset.",
                        automated=True,
                        doc_url="https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets",
                    )

        return ComplianceReport(
            enterprise=ent_slug,
            generated_at=datetime.now(timezone.utc).isoformat(),
            findings=findings,
        )
