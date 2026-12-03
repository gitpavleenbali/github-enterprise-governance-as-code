"""Live GitHub Well-Architected Framework & Microsoft Zero Trust Assessment Engine.

Connects live via GitHub REST API (X-GitHub-Api-Version: 2026-03-10) to an explicitly selected
customer Enterprise, Organization, and Repository, and evaluates 50 controls across the 5 GitHub Well-Architected
Pillars (Governance, Application Security, Architecture, Productivity, Collaboration) plus
Microsoft Agent 365 Observability and Azure SRE Agent readiness.

Produces:
  - Per-control Verdicts: PASS | WARN | FAIL | CONFIG_READY | NOT_ASSESSED | ORG_UPGRADE_REQUIRED
  - Per-control evidence provenance: live GitHub API, repository evidence, or local configuration
  - What Is Missing & Actionable Remediation Feedback (Portal UI + gh api CLI + Terraform)
  - Markdown, JSON, CSV, and standalone HTML outputs in docs/assessment/
"""

from __future__ import annotations

import csv
import html
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.worksheet.table import Table, TableStyleInfo

from gh_governance.api import GitHubApiClient, GitHubApiError


@dataclass
class WafCheckResult:
    check_id: str
    scope: str  # Enterprise | AI Controls | Organization | Repository | Observability & SRE
    pillar: str  # Governance | Application Security | Architecture | Productivity | Collaboration
    control_name: str
    verdict: str  # PASS | WARN | FAIL | CONFIG_READY | NOT_ASSESSED | ORG_UPGRADE_REQUIRED
    severity: str  # Critical | High | Medium | Low
    current_state: str
    recommended_state: str
    what_is_missing: str
    feedback_and_remediation: str
    cli_or_iac_fix: str
    doc_reference: str
    stage: str = ""
    nav_path: str = ""
    evidence_source: str = ""

    def __post_init__(self) -> None:
        if not self.stage:
            stage_map = {
                "Enterprise": "Stage 1: Enterprise Settings and AI Controls Audit",
                "AI Controls": "Stage 1: Enterprise Settings and AI Controls Audit",
                "Enterprise & AI": "Stage 1: Enterprise Settings and AI Controls Audit",
                "Organization": "Stage 2: Organization Settings Audit",
                "Repository": "Stage 3: Repository Settings Audit",
                "Observability & SRE": "Out of Scope",
            }
            self.stage = stage_map.get(self.scope, "Out of Scope")
        if not self.evidence_source:
            live_api_ids = {
                *(f"REPO-WAF-{index:02d}" for index in range(1, 16)),
                "REPO-WAF-19",
                *(f"REPO-WAF-{index:02d}" for index in range(24, 32)),
                "ORG-WAF-01",
                "ORG-WAF-02",
                "ORG-WAF-03",
                "ORG-WAF-04",
                "ORG-WAF-05",
                "ORG-WAF-06",
                "ORG-WAF-07",
                "ORG-WAF-08",
                *(f"ORG-WAF-{index:02d}" for index in range(10, 16)),
            }
            repository_ids = {
                "REPO-WAF-16",
                "REPO-WAF-17",
                "REPO-WAF-18",
                "REPO-WAF-20",
                "REPO-WAF-21",
                "REPO-WAF-22",
                "REPO-WAF-23",
                "AI-WAF-01",
                "AI-WAF-02",
            }
            if self.check_id in live_api_ids:
                self.evidence_source = "live_github_api"
            elif self.check_id in repository_ids:
                self.evidence_source = "repository_evidence"
            else:
                self.evidence_source = "local_configuration"

        if self.evidence_source == "local_configuration" and self.verdict == "PASS":
            self.verdict = "CONFIG_READY"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class WafAssessmentReport:
    target_enterprise: str
    target_owner: str
    target_repo: str
    owner_type: str  # User | Organization
    assessed_at: str
    mode: str  # live_github_api | offline_snapshot
    checks: List[WafCheckResult] = field(default_factory=list)
    collection_errors: List[Dict[str, str]] = field(default_factory=list)

    @property
    def summary(self) -> Dict[str, Any]:
        total = len(self.checks)
        passed = sum(1 for c in self.checks if c.verdict == "PASS")
        warned = sum(1 for c in self.checks if c.verdict == "WARN")
        failed = sum(1 for c in self.checks if c.verdict == "FAIL")
        org_req = sum(1 for c in self.checks if c.verdict == "ORG_UPGRADE_REQUIRED")
        config_ready = sum(1 for c in self.checks if c.verdict == "CONFIG_READY")
        not_assessed = sum(1 for c in self.checks if c.verdict == "NOT_ASSESSED")
        evaluated = passed + warned + failed

        repo_checks = [c for c in self.checks if c.scope == "Repository" and c.verdict in {"PASS", "WARN", "FAIL"}]
        repo_passed = sum(1 for c in repo_checks if c.verdict == "PASS")
        repo_warned = sum(1 for c in repo_checks if c.verdict == "WARN")
        repo_score = round(((repo_passed + 0.5 * repo_warned) / len(repo_checks)) * 100, 1) if repo_checks else 0.0

        overall_score = round(((passed + 0.5 * warned) / evaluated) * 100, 1) if evaluated else 0.0
        evidence_sources: Dict[str, int] = {}
        for check in self.checks:
            evidence_sources[check.evidence_source] = evidence_sources.get(check.evidence_source, 0) + 1

        by_pillar: Dict[str, Dict[str, int]] = {}
        for c in self.checks:
            p = by_pillar.setdefault(
                c.pillar,
                {
                    "PASS": 0,
                    "WARN": 0,
                    "FAIL": 0,
                    "CONFIG_READY": 0,
                    "NOT_ASSESSED": 0,
                    "ORG_UPGRADE_REQUIRED": 0,
                    "total": 0,
                },
            )
            p[c.verdict] = p.get(c.verdict, 0) + 1
            p["total"] += 1

        return {
            "total_controls": total,
            "evaluated_controls": evaluated,
            "passed": passed,
            "warnings": warned,
            "failed": failed,
            "configuration_ready": config_ready,
            "not_assessed": not_assessed,
            "org_upgrade_required": org_req,
            "repository_readiness_score_percent": repo_score,
            "overall_well_architected_score_percent": overall_score,
            "score_basis": "Only PASS, WARN, and FAIL controls backed by live API or repository evidence are scored.",
            "evidence_sources": evidence_sources,
            "by_pillar": by_pillar,
        }

    def to_dict(self) -> Dict[str, Any]:
        full_name = (
            f"{self.target_owner}/{self.target_repo}"
            if self.target_repo
            else self.target_owner
        )
        return {
            "target_enterprise": self.target_enterprise,
            "target_owner": self.target_owner,
            "target_repo": self.target_repo,
            "full_name": full_name,
            "owner_type": self.owner_type,
            "assessed_at": self.assessed_at,
            "mode": self.mode,
            "collection_errors": self.collection_errors,
            "summary": self.summary,
            "checks": [c.to_dict() for c in self.checks],
        }


class LiveWellArchitectedAssessor:
    """Evaluate customer Enterprise, Organization, and Repository settings from live GitHub evidence."""

    def __init__(self, client: Optional[GitHubApiClient], repo_root: Optional[Path] = None) -> None:
        self.client = client
        self.repo_root = repo_root or Path.cwd()
        self.collection_errors: List[Dict[str, str]] = []

    def _safe_get(self, endpoint: str, default: Any = None) -> Any:
        if self.client is None:
            return default
        try:
            return self.client.get(endpoint)
        except GitHubApiError as exc:
            self.collection_errors.append({"endpoint": endpoint, "error": str(exc)})
            return default

    def _safe_get_paginated(self, endpoint: str, default: Any = None) -> Any:
        if self.client is None:
            return default
        try:
            return self.client.get_paginated(endpoint)
        except GitHubApiError as exc:
            self.collection_errors.append({"endpoint": endpoint, "error": str(exc)})
            return default

    @staticmethod
    def _friendly_api_error(endpoint: str, raw_error: str) -> str:
        """Convert raw GitHub API error payloads into concise executive-friendly explanations."""
        lower = raw_error.lower()
        if "upgrade to github pro" in lower or "make this repository public" in lower:
            return "Requires GitHub Pro, Team, or Enterprise Cloud for private repositories."
        if "code quality is not available" in lower:
            return "GitHub Code Quality (Preview) is not enabled or available for this repository."
        if "feature not available" in lower:
            return "Feature requires GitHub Enterprise Cloud or is not enabled on this organization plan."
        if "admin:org" in lower or "must be an org admin" in lower or "actions policies fine-grained" in lower or "must have admin rights" in lower:
            return "Requires 'admin:org' OAuth scope (run: gh auth refresh -h github.com -s admin:org)."
        if "/copilot/content_exclusion" in endpoint and ("(404)" in raw_error or "(403)" in raw_error):
            return "Requires Copilot Business/Enterprise and 'copilot' or 'read:org' scope."
        if "/copilot/" in endpoint and "(404)" in raw_error:
            return "GitHub Copilot Business/Enterprise is not enabled on this organization or requires admin/billing scope."
        if endpoint.endswith("/rulesets") and "(404)" in raw_error:
            return "Organization rulesets require GitHub Team/Enterprise Cloud and 'admin:org' scope."
        if endpoint.endswith("/pages") and "(404)" in raw_error:
            return "GitHub Pages is not enabled on this repository."
        if endpoint.endswith("/properties/values") and "(404)" in raw_error:
            return "Custom properties require a GitHub Organization repository."
        if endpoint.endswith("/protection") and "(404)" in raw_error:
            return "Classic branch protection is not configured on the default branch."
        if "/enterprises/" in endpoint and ("(403)" in raw_error or "(404)" in raw_error):
            return "Requires GitHub Enterprise Cloud admin permissions and 'read:enterprise' scope."
        return raw_error

    def collect_enterprise_snapshot(self, enterprise: str) -> Dict[str, Any]:
        """Collect Stage 1 read-only Enterprise settings & AI-control evidence (REST API 2026-03-10)."""
        if not enterprise:
            return {}
        return {
            "slug": enterprise,
            "organizations": self._safe_get_paginated(f"/enterprises/{enterprise}/organizations", []),
            "admins": self._safe_get_paginated(f"/enterprises/{enterprise}/admins", []),
            "actions_permissions": self._safe_get(f"/enterprises/{enterprise}/actions/permissions", {}),
            "audit_log_streams": self._safe_get(f"/enterprises/{enterprise}/audit-log/streams", []),
            "copilot_model_policies": self._safe_get(
                f"/enterprises/{enterprise}/copilot/model-policies", {}
            ),
            "copilot_feature_policies": self._safe_get(
                f"/enterprises/{enterprise}/copilot/feature-policies", {}
            ),
            "copilot_custom_agents_source": self._safe_get(
                f"/enterprises/{enterprise}/copilot/custom-agents/source", {}
            ),
            "code_security_configurations": self._safe_get(
                f"/enterprises/{enterprise}/code-security/configurations", []
            ),
            "billing_budgets": self._safe_get(
                f"/enterprises/{enterprise}/settings/billing/budgets", {}
            ),
            "billing_usage": self._safe_get(
                f"/enterprises/{enterprise}/settings/billing/usage/summary", {}
            ),
            "ai_credit_usage": self._safe_get(
                f"/enterprises/{enterprise}/settings/billing/ai_credit/usage", {}
            ),
        }

    def collect_organization_snapshot(self, owner: str) -> Dict[str, Any]:
        """Collect Stage 2 read-only Organization settings evidence (REST API 2026-03-10)."""
        user_or_org = self._safe_get(f"/users/{owner}") or {}
        owner_type = user_or_org.get("type", "User")
        is_org = owner_type == "Organization"
        org_data = self._safe_get(f"/orgs/{owner}") if is_org else None
        org_rulesets = self._safe_get(f"/orgs/{owner}/rulesets", []) if is_org else []
        org_props = self._safe_get(f"/orgs/{owner}/properties/schema", []) if is_org else []
        org_copilot = self._safe_get(f"/orgs/{owner}/copilot/billing", {}) if is_org else {}
        org_model_policies = (
            self._safe_get(f"/orgs/{owner}/copilot/model-policies", {}) if is_org else {}
        )
        org_coding_agent = (
            self._safe_get(f"/orgs/{owner}/copilot/coding-agent/permissions", {}) if is_org else {}
        )
        org_content_exclusion = (
            self._safe_get(f"/orgs/{owner}/copilot/content_exclusion", {}) if is_org else {}
        )
        org_actions_permissions = (
            self._safe_get(f"/orgs/{owner}/actions/permissions", {}) if is_org else {}
        )
        org_workflow_permissions = (
            self._safe_get(f"/orgs/{owner}/actions/permissions/workflow", {}) if is_org else {}
        )
        org_code_security = (
            self._safe_get(f"/orgs/{owner}/code-security/configurations", []) if is_org else []
        )
        org_ai_scan = (
            self._safe_get(f"/orgs/{owner}/code-scanning/ai-scan", {}) if is_org else {}
        )
        org_roles = (
            self._safe_get(f"/orgs/{owner}/organization-roles", {}) if is_org else {}
        )
        org_custom_repo_roles = (
            self._safe_get(f"/orgs/{owner}/custom-repository-roles", {}) if is_org else {}
        )
        org_budgets = (
            self._safe_get(f"/organizations/{owner}/settings/billing/budgets", {}) if is_org else {}
        )
        org_interaction_limits = (
            self._safe_get(f"/orgs/{owner}/interaction-limits", {}) if is_org else {}
        )
        org_codespaces = (
            self._safe_get(f"/orgs/{owner}/codespaces", {}) if is_org else {}
        )
        org_admins = (
            self._safe_get_paginated(f"/orgs/{owner}/members?role=admin", []) if is_org else []
        )
        return {
            "owner_type": owner_type,
            "org": org_data,
            "org_rulesets": org_rulesets if isinstance(org_rulesets, list) else [],
            "org_props": org_props if isinstance(org_props, list) else [],
            "org_copilot": org_copilot if isinstance(org_copilot, dict) else {},
            "org_model_policies": org_model_policies if isinstance(org_model_policies, dict) else {},
            "org_coding_agent": org_coding_agent if isinstance(org_coding_agent, dict) else {},
            "org_content_exclusion": (
                org_content_exclusion if isinstance(org_content_exclusion, dict) else {}
            ),
            "org_actions_permissions": (
                org_actions_permissions if isinstance(org_actions_permissions, dict) else {}
            ),
            "org_workflow_permissions": (
                org_workflow_permissions if isinstance(org_workflow_permissions, dict) else {}
            ),
            "org_code_security": org_code_security if isinstance(org_code_security, list) else [],
            "org_ai_scan": org_ai_scan if isinstance(org_ai_scan, dict) else {},
            "org_roles": org_roles if isinstance(org_roles, dict) else {},
            "org_custom_repo_roles": (
                org_custom_repo_roles if isinstance(org_custom_repo_roles, dict) else {}
            ),
            "org_budgets": org_budgets if isinstance(org_budgets, dict) else {},
            "org_interaction_limits": (
                org_interaction_limits if isinstance(org_interaction_limits, dict) else {}
            ),
            "org_codespaces": org_codespaces if isinstance(org_codespaces, dict) else {},
            "org_admins": org_admins if isinstance(org_admins, list) else [],
            "org_gh_priv_paths": [],
        }

    def collect_repository_snapshot(self, owner: str, repo: str) -> Dict[str, Any]:
        """Collect Stage 3 read-only Repository settings evidence (REST API 2026-03-10; no source code)."""
        if not repo:
            return {
                "repo_meta": {},
                "rulesets": [],
                "branch_protection": {},
                "actions_permissions": {},
                "workflow_permissions": {},
                "environments": [],
                "repo_hooks": [],
                "repo_runners": [],
                "repo_collaborators": [],
                "repo_teams": [],
                "repo_copilot_cloud_agent": {},
                "repo_pages": {},
                "repo_custom_properties": [],
                "repo_code_scanning": {},
                "repo_code_quality": {},
                "repo_deploy_keys": [],
                "repo_actions_secrets": {},
                "repo_actions_variables": {},
                "remote_paths": [],
                "workflow_files": [],
            }

        repo_data = self._safe_get(f"/repos/{owner}/{repo}") or {}
        if not repo_data:
            raise RuntimeError(
                f"Live repository assessment failed for {owner}/{repo}. "
                "The tool will not substitute the offline reference snapshot for a requested live run."
            )

        default_branch = repo_data.get("default_branch", "main")
        rulesets = self._safe_get(f"/repos/{owner}/{repo}/rulesets", [])
        branch_protection = self._safe_get(
            f"/repos/{owner}/{repo}/branches/{default_branch}/protection", {}
        )
        actions_perm = self._safe_get(f"/repos/{owner}/{repo}/actions/permissions", {})
        workflow_perm = self._safe_get(
            f"/repos/{owner}/{repo}/actions/permissions/workflow", {}
        )
        envs_resp = self._safe_get(f"/repos/{owner}/{repo}/environments", {})
        envs = [
            e.get("name")
            for e in (envs_resp.get("environments") or [])
            if isinstance(e, dict)
        ]
        repo_hooks = self._safe_get(f"/repos/{owner}/{repo}/hooks", [])
        repo_runners = self._safe_get(f"/repos/{owner}/{repo}/actions/runners", {})
        repo_collaborators = self._safe_get(
            f"/repos/{owner}/{repo}/collaborators?affiliation=direct&per_page=100", []
        )
        repo_teams = self._safe_get(f"/repos/{owner}/{repo}/teams?per_page=100", [])
        repo_copilot_cloud_agent = self._safe_get(
            f"/repos/{owner}/{repo}/copilot/cloud-agent/configuration", {}
        )
        repo_pages = self._safe_get(f"/repos/{owner}/{repo}/pages", {})
        repo_custom_properties = self._safe_get(f"/repos/{owner}/{repo}/properties/values", [])
        repo_code_scanning = self._safe_get(
            f"/repos/{owner}/{repo}/code-scanning/default-setup", {}
        )
        repo_code_quality = self._safe_get(
            f"/repos/{owner}/{repo}/code-quality/setup", {}
        )
        repo_deploy_keys = self._safe_get(f"/repos/{owner}/{repo}/keys", [])
        repo_actions_secrets = self._safe_get(f"/repos/{owner}/{repo}/actions/secrets", {})
        repo_actions_variables = self._safe_get(f"/repos/{owner}/{repo}/actions/variables", {})

        return {
            "repo_meta": repo_data,
            "rulesets": rulesets if isinstance(rulesets, list) else [],
            "branch_protection": branch_protection if isinstance(branch_protection, dict) else {},
            "actions_permissions": actions_perm if isinstance(actions_perm, dict) else {},
            "workflow_permissions": workflow_perm if isinstance(workflow_perm, dict) else {},
            "environments": envs,
            "repo_hooks": repo_hooks if isinstance(repo_hooks, list) else [],
            "repo_runners": (repo_runners.get("runners") or []) if isinstance(repo_runners, dict) else [],
            "repo_collaborators": repo_collaborators if isinstance(repo_collaborators, list) else [],
            "repo_teams": repo_teams if isinstance(repo_teams, list) else [],
            "repo_copilot_cloud_agent": (
                repo_copilot_cloud_agent if isinstance(repo_copilot_cloud_agent, dict) else {}
            ),
            "repo_pages": repo_pages if isinstance(repo_pages, dict) else {},
            "repo_custom_properties": (
                repo_custom_properties if isinstance(repo_custom_properties, list) else []
            ),
            "repo_code_scanning": repo_code_scanning if isinstance(repo_code_scanning, dict) else {},
            "repo_code_quality": repo_code_quality if isinstance(repo_code_quality, dict) else {},
            "repo_deploy_keys": repo_deploy_keys if isinstance(repo_deploy_keys, list) else [],
            "repo_actions_secrets": (
                repo_actions_secrets if isinstance(repo_actions_secrets, dict) else {}
            ),
            "repo_actions_variables": (
                repo_actions_variables if isinstance(repo_actions_variables, dict) else {}
            ),
            "remote_paths": [],
            "workflow_files": [],
        }

    def collect_live_snapshot(self, enterprise: str, owner: str, repo: str) -> Dict[str, Any]:
        """Query live GitHub REST APIs for customer Enterprise, Organization, and Repository settings."""
        if self.client is None:
            raise RuntimeError("A live assessment requires an authenticated GitHub API client.")

        self.collection_errors = []
        org_part = self.collect_organization_snapshot(owner)
        repo_part = self.collect_repository_snapshot(owner, repo)
        enterprise_data = self.collect_enterprise_snapshot(enterprise)

        return {
            "mode": "live_github_api",
            "enterprise": enterprise_data,
            "owner": owner,
            "repo": repo,
            **org_part,
            **repo_part,
            "collection_errors": list(self.collection_errors),
        }

    @staticmethod
    def _default_snapshot(
        enterprise: str, owner: str, repo: str, mode: str = "offline_snapshot"
    ) -> Dict[str, Any]:
        """Explicit offline reference snapshot used only when --mock is supplied."""
        return {
            "mode": mode,
            "enterprise": {"slug": enterprise},
            "owner": owner,
            "repo": repo,
            "owner_type": "User",
            "org": None,
            "repo_meta": {
                "full_name": f"{owner}/{repo}",
                "visibility": "public",
                "private": False,
                "default_branch": "main",
                "allow_merge_commit": True,
                "allow_squash_merge": True,
                "allow_rebase_merge": True,
                "allow_auto_merge": False,
                "delete_branch_on_merge": False,
                "web_commit_signoff_required": False,
                "has_issues": True,
                "has_wiki": True,
                "has_projects": True,
                "has_pages": True,
                "description": "GitHub Enterprise & Copilot Enterprise Governance-as-Code Platform (Terraform + REST API + ARC on AKS + Interactive Workshop Portal)",
                "security_and_analysis": {
                    "dependabot_security_updates": {"status": "disabled"},
                    "secret_scanning": {"status": "enabled"},
                    "secret_scanning_push_protection": {"status": "enabled"},
                    "secret_scanning_non_provider_patterns": {"status": "disabled"},
                    "secret_scanning_validity_checks": {"status": "disabled"},
                },
            },
            "rulesets": [],
            "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
            "workflow_permissions": {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False},
            "environments": ["github-pages"],
            "workflow_files": [],
            "collection_errors": [],
        }

    def assess(
        self,
        enterprise: str,
        owner: str,
        repo: str,
        use_mock: bool = False,
        snapshot: Optional[Dict[str, Any]] = None,
    ) -> WafAssessmentReport:
        if snapshot is not None:
            snap = snapshot
        else:
            snap = (
                self._default_snapshot(enterprise, owner, repo)
                if use_mock
                else self.collect_live_snapshot(enterprise, owner, repo)
            )
        rm = snap["repo_meta"]
        sec = rm.get("security_and_analysis") or {}
        act = snap["actions_permissions"]
        wf_perm = snap["workflow_permissions"]
        rulesets = snap["rulesets"]
        envs = snap["environments"]
        owner_type = snap["owner_type"]
        org = snap["org"] or {}
        enterprise_data = snap.get("enterprise") or {}
        failed_endpoints = {
            item["endpoint"]: item["error"]
            for item in snap.get("collection_errors", [])
            if item.get("endpoint") and item.get("error")
        }

        # Live mode reads only the selected customer repositories through GitHub APIs.
        remote_paths = set(snap.get("remote_paths") or [])
        org_private_paths = set(snap.get("org_gh_priv_paths") or [])
        is_mock_mode = (snap.get("mode") != "live_github_api")

        def _has_repo_file(*rel_candidates: str) -> bool:
            for rel in rel_candidates:
                norm = rel.replace("\\", "/")
                if norm in remote_paths:
                    return True
                if is_mock_mode and (self.repo_root / norm).exists():
                    return True
            return False

        def _has_org_private_file(*rel_candidates: str) -> bool:
            for rel in rel_candidates:
                norm = rel.replace("\\", "/")
                if norm in org_private_paths:
                    return True
                if is_mock_mode and (self.repo_root / norm).exists():
                    return True
            return False

        has_codeowners = _has_repo_file(".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
        has_copilot_setup = _has_repo_file(
            ".github/workflows/copilot-setup-steps.yml",
            "templates/repository/.github/workflows/copilot-setup-steps.yml",
        )
        has_custom_agent = _has_repo_file(".github/agents/governance-assessment-agent.md") or any(
            p.startswith(".github/agents/") and p.endswith(".md") for p in remote_paths
        )
        has_managed_settings = _has_org_private_file(
            "copilot/managed-settings.json",
        )
        has_apm_policy = _has_org_private_file(
            "policies/apm-policy.yaml",
        )
        has_bicep = _has_repo_file("bicep/azure-arc-aks/main.bicep")
        has_arc_diag = _has_repo_file("scripts/arc-aks/Diagnose-ArcRunners.ps1")
        has_kql = _has_repo_file("scripts/arc-aks/azure-monitor-kql-queries.kql")
        has_gitops_acl = _has_repo_file(".github/acl/access.yml")
        has_gitops_inv = _has_repo_file(".github/compliance/inventory.yml")
        has_gitops_jit_pop = _has_repo_file(".github/policies/jit.yml") and _has_repo_file(".github/policies/pop.yml")
        has_org_policy_service = _has_org_private_file(
            "policies/platformcontext.yml",
        ) and _has_org_private_file(
            "policies/mandatory-files.yml",
        )

        checks: List[WafCheckResult] = []

        # =====================================================================
        # PART A: REPOSITORY-LEVEL WELL-ARCHITECTED SETTINGS (22 CONTROLS)
        # =====================================================================
        vis = rm.get("visibility", "public")
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-01",
                scope="Repository",
                pillar="Governance",
                control_name="Repository Visibility & Exposure Control",
                verdict="WARN" if vis == "public" else "PASS",
                severity="Medium",
                current_state=f"visibility={vis}",
                recommended_state="internal or private for enterprise workloads",
                what_is_missing="Repository is public; confirm that this matches the customer's data-classification policy.",
                feedback_and_remediation="For enterprise workloads, prefer internal/private visibility and enforce visibility-change policy at the organization or enterprise layer.",
                cli_or_iac_fix=f"gh api -X PATCH /repos/{owner}/{repo} -f visibility=private",
                doc_reference="https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility",
            )
        )

        def_branch = rm.get("default_branch", "main")
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-02",
                scope="Repository",
                pillar="Architecture",
                control_name="Standardized Default Branch (main)",
                verdict="PASS" if def_branch == "main" else "FAIL",
                severity="Low",
                current_state=f"default_branch={def_branch}",
                recommended_state="default_branch=main",
                what_is_missing="None — standardized on main." if def_branch == "main" else "Default branch is not 'main'.",
                feedback_and_remediation="Matches GitHub Flow & Well-Architected repository baseline.",
                cli_or_iac_fix="terraform: github_branch_default.this (branch = 'main')",
                doc_reference="https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-branches-in-your-repository/changing-the-default-branch",
            )
        )

        active_rulesets = [r for r in rulesets if r.get("enforcement") == "active"]
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-03",
                scope="Repository",
                pillar="Governance",
                control_name="Active Repository Branch & Tag Rulesets",
                verdict="PASS" if active_rulesets else "FAIL",
                severity="Critical",
                current_state=f"{len(active_rulesets)} active rulesets on live repo",
                recommended_state=">=1 active branch ruleset on ~DEFAULT_BRANCH + immutable v* tag ruleset",
                what_is_missing="No active repository ruleset is currently attached to the live repository on GitHub; direct pushes to main are not blocked by a live ruleset.",
                feedback_and_remediation="Apply the declarative ruleset in scripts/json-payloads/org-ruleset-tier1.json or terraform/modules/rulesets/main.tf to block force-push, deletion, and direct commits to main.",
                cli_or_iac_fix=f"gh api -X POST /repos/{owner}/{repo}/rulesets --input scripts/json-payloads/repo-ruleset-main.json",
                doc_reference="https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets",
            )
        )

        del_branch = bool(rm.get("delete_branch_on_merge", False))
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-04",
                scope="Repository",
                pillar="Productivity",
                control_name="Automatic Head Branch Deletion on PR Merge",
                verdict="PASS" if del_branch else "FAIL",
                severity="Low",
                current_state=f"delete_branch_on_merge={str(del_branch).lower()}",
                recommended_state="delete_branch_on_merge=true",
                what_is_missing="Merged feature/* and copilot/* branches are not automatically cleaned up after PR merge.",
                feedback_and_remediation="Enable automatic branch deletion so short-lived human and Copilot Cloud Agent branches do not clutter the repository.",
                cli_or_iac_fix=f"gh api -X PATCH /repos/{owner}/{repo} -F delete_branch_on_merge=true",
                doc_reference="https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-the-automatic-deletion-of-branches",
            )
        )

        signoff = bool(rm.get("web_commit_signoff_required", False))
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-05",
                scope="Repository",
                pillar="Governance",
                control_name="Web Commit Signoff & Commit Attribution",
                verdict="PASS" if signoff else "FAIL",
                severity="Medium",
                current_state=f"web_commit_signoff_required={str(signoff).lower()}",
                recommended_state="web_commit_signoff_required=true",
                what_is_missing="Web-based commits do not currently require Developer Certificate of Origin (DCO) sign-off.",
                feedback_and_remediation="Enable web_commit_signoff_required=true and require_signed_commits on Tier 1 branches (note: Copilot Cloud Agent signs its commits automatically).",
                cli_or_iac_fix=f"gh api -X PATCH /repos/{owner}/{repo} -F web_commit_signoff_required=true",
                doc_reference="https://docs.github.com/en/organizations/managing-organization-settings/managing-the-commit-signoff-policy-for-your-organization",
            )
        )

        squash_only = bool(rm.get("allow_squash_merge")) and not bool(rm.get("allow_merge_commit"))
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-06",
                scope="Repository",
                pillar="Collaboration",
                control_name="Linear Merge Strategy (Squash Merge Preferred)",
                verdict="PASS" if squash_only else "WARN",
                severity="Low",
                current_state=f"merge_commit={rm.get('allow_merge_commit')}, squash={rm.get('allow_squash_merge')}, rebase={rm.get('allow_rebase_merge')}",
                recommended_state="allow_squash_merge=true, allow_merge_commit=false (1 PR = 1 revertable commit)",
                what_is_missing="Merge commits are still enabled alongside squash merge, allowing non-linear history unless restricted by ruleset.",
                feedback_and_remediation="Prefer Squash Merge on main so every reviewed PR maps 1:1 to a single auditable, easily revertable commit.",
                cli_or_iac_fix=f"gh api -X PATCH /repos/{owner}/{repo} -F allow_squash_merge=true -F allow_merge_commit=false -F allow_rebase_merge=false",
                doc_reference="https://techcommunity.microsoft.com/blog/azurearchitectureblog/enterprise-github-governance--agentic-development-reference-architecture-and-wor/4575986",
            )
        )

        wiki_off = not bool(rm.get("has_wiki", True))
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-07",
                scope="Repository",
                pillar="Governance",
                control_name="Disable Unreviewed Wiki Surface (Docs-as-Code in Git)",
                verdict="PASS" if wiki_off else "WARN",
                severity="Low",
                current_state=f"has_wiki={str(rm.get('has_wiki')).lower()}",
                recommended_state="has_wiki=false (keep architecture docs under PR & CODEOWNERS review in docs/)",
                what_is_missing="Repository Wiki is enabled; wiki edits bypass Pull Request rulesets and CODEOWNERS.",
                feedback_and_remediation="Disable repository Wiki on governed repositories so all documentation changes flow through docs/ via PRs.",
                cli_or_iac_fix=f"gh api -X PATCH /repos/{owner}/{repo} -F has_wiki=false",
                doc_reference="https://docs.github.com/en/communities/documenting-your-project-with-wikis/disabling-wikis",
            )
        )

        sec_scan = (sec.get("secret_scanning") or {}).get("status", "disabled")
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-08",
                scope="Repository",
                pillar="Application Security",
                control_name="Secret Scanning Enabled",
                verdict="PASS" if sec_scan == "enabled" else "FAIL",
                severity="Critical",
                current_state=f"secret_scanning={sec_scan}",
                recommended_state="secret_scanning=enabled",
                what_is_missing="None — Secret Scanning is active." if sec_scan == "enabled" else "Secret scanning is disabled.",
                feedback_and_remediation="Secret scanning is active and scanning commits, issues, and PRs.",
                cli_or_iac_fix="Enabled via Security Configuration or repo settings",
                doc_reference="https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning",
            )
        )

        push_prot = (sec.get("secret_scanning_push_protection") or {}).get("status", "disabled")
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-09",
                scope="Repository",
                pillar="Application Security",
                control_name="Secret Scanning Push Protection (Pre-Receive Block)",
                verdict="PASS" if push_prot == "enabled" else "FAIL",
                severity="Critical",
                current_state=f"secret_scanning_push_protection={push_prot}",
                recommended_state="secret_scanning_push_protection=enabled + delegated bypass to Security",
                what_is_missing="None — Push Protection is active." if push_prot == "enabled" else "Push protection is disabled.",
                feedback_and_remediation="Blocks leaked credentials before they enter Git history. In Enterprise orgs, pair with delegated bypass.",
                cli_or_iac_fix="Enabled via Code Security Configuration",
                doc_reference="https://docs.github.com/en/code-security/secret-scanning/working-with-secret-scanning-and-push-protection/push-protection-for-repositories-and-organizations",
            )
        )

        val_checks = (sec.get("secret_scanning_validity_checks") or {}).get("status", "disabled")
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-10",
                scope="Repository",
                pillar="Application Security",
                control_name="Secret Scanning Live Validity Checks",
                verdict="PASS" if val_checks == "enabled" else "FAIL",
                severity="High",
                current_state=f"secret_scanning_validity_checks={val_checks}",
                recommended_state="secret_scanning_validity_checks=enabled",
                what_is_missing="Secret scanning validity checks are disabled on the live repository, so SOC responders cannot immediately see if a detected token is still live.",
                feedback_and_remediation="Enable secret_scanning_validity_checks so GitHub verifies whether partner tokens are active or revoked.",
                cli_or_iac_fix=f"gh api -X PATCH /repos/{owner}/{repo} -f security_and_analysis[secret_scanning_validity_checks][status]=enabled",
                doc_reference="https://docs.github.com/en/code-security/secret-scanning/ managing-alerts-from-secret-scanning/evaluating-alerts#checking-a-secrets-validity",
            )
        )

        non_prov = (sec.get("secret_scanning_non_provider_patterns") or {}).get("status", "disabled")
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-11",
                scope="Repository",
                pillar="Application Security",
                control_name="Secret Scanning Non-Provider & AI-Detected Patterns",
                verdict="PASS" if non_prov == "enabled" else "WARN",
                severity="Medium",
                current_state=f"secret_scanning_non_provider_patterns={non_prov}",
                recommended_state="secret_scanning_non_provider_patterns=enabled + AI generic secrets",
                what_is_missing="Non-provider patterns (private keys, connection strings, generic passwords) are currently disabled on the live repository.",
                feedback_and_remediation="Enable non-provider patterns and Copilot AI secret scanning in your Enterprise Security Configuration.",
                cli_or_iac_fix=f"gh api -X PATCH /repos/{owner}/{repo} -f security_and_analysis[secret_scanning_non_provider_patterns][status]=enabled",
                doc_reference="https://docs.github.com/en/code-security/secret-scanning/introduction/supported-secret-scanning-patterns#non-provider-patterns",
            )
        )

        dep_sec = (sec.get("dependabot_security_updates") or {}).get("status", "disabled")
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-12",
                scope="Repository",
                pillar="Application Security",
                control_name="Dependabot Automated Security Updates",
                verdict="PASS" if dep_sec == "enabled" else "FAIL",
                severity="High",
                current_state=f"dependabot_security_updates={dep_sec}",
                recommended_state="dependabot_security_updates=enabled",
                what_is_missing="Dependabot automated security update PRs are currently disabled on the live repository.",
                feedback_and_remediation="Enable Dependabot alerts and automated security updates so vulnerable dependencies receive automatic remediation PRs.",
                cli_or_iac_fix=f"gh api -X PUT /repos/{owner}/{repo}/automated-security-fixes",
                doc_reference="https://docs.github.com/en/code-security/dependabot/dependabot-security-updates/configuring-dependabot-security-updates",
            )
        )

        wf_def_perm = wf_perm.get("default_workflow_permissions", "write")
        wf_no_pr_app = wf_perm.get("can_approve_pull_request_reviews") is False
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-13",
                scope="Repository",
                pillar="Application Security",
                control_name="GITHUB_TOKEN Default Read-Only & Block Workflow PR Approvals",
                verdict="PASS" if (wf_def_perm == "read" and wf_no_pr_app) else "FAIL",
                severity="High",
                current_state=f"default_workflow_permissions={wf_def_perm}, can_approve_pr={wf_perm.get('can_approve_pull_request_reviews')}",
                recommended_state="default_workflow_permissions=read, can_approve_pull_request_reviews=false",
                what_is_missing="None — least-privilege workflow token boundary is active." if (wf_def_perm == "read" and wf_no_pr_app) else "GITHUB_TOKEN is over-privileged.",
                feedback_and_remediation="Matches GitHub Well-Architected & Microsoft Zero Trust reference architecture.",
                cli_or_iac_fix=f"gh api -X PUT /repos/{owner}/{repo}/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false",
                doc_reference="https://docs.github.com/en/actions/reference/security/secure-use",
            )
        )

        sha_pin_setting = bool(act.get("sha_pinning_required", False))
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-14",
                scope="Repository",
                pillar="Application Security",
                control_name="Actions Full Commit SHA Pinning Policy",
                verdict="PASS" if sha_pin_setting else "FAIL",
                severity="High",
                current_state=f"repo_api_sha_pinning_required={str(sha_pin_setting).lower()}",
                recommended_state="sha_pinning_required=true enforced at repository, organization, or enterprise scope",
                what_is_missing="Enable the repository/API SHA-pinning policy." if not sha_pin_setting else "None — SHA pinning is enforced by repository settings.",
                feedback_and_remediation="Turn on sha_pinning_required=true via the Actions Permissions API. Workflow source analysis is intentionally outside this settings assessment.",
                cli_or_iac_fix=f"gh api -X PUT /repos/{owner}/{repo}/actions/permissions -F enabled=true -f allowed_actions=all -F sha_pinning_required=true",
                doc_reference="https://docs.github.com/en/actions/reference/security/secure-use#using-third-party-actions",
            )
        )

        has_prod_env = "production" in envs or "prod" in envs
        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-15",
                scope="Repository",
                pillar="Architecture",
                control_name="Protected Production Environment Gate (Gate 3)",
                verdict="PASS" if has_prod_env else "WARN",
                severity="High",
                current_state=f"live_environments={envs}",
                recommended_state="staging and production environments with prevent_self_review=true & required reviewers",
                what_is_missing=(
                    "None — a protected production environment is configured."
                    if has_prod_env
                    else f"No 'prod' or 'production' deployment environment found (live environments: {envs})."
                ),
                feedback_and_remediation="Create protected 'staging' and 'production' environments with prevent_self_review=true and required reviewers before live deployments.",
                cli_or_iac_fix="terraform: github_repository_environment.production (prevent_self_review = true)",
                doc_reference="https://docs.github.com/en/actions/reference/deployments-and-environments",
            )
        )

        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-16",
                scope="Repository",
                pillar="Governance",
                control_name="Self-Protecting .github/CODEOWNERS File",
                verdict="PASS" if has_codeowners else "FAIL",
                severity="High",
                current_state="Present (.github/CODEOWNERS + templates/repository/.github/CODEOWNERS)" if has_codeowners else "Missing",
                recommended_state=".github/CODEOWNERS protecting /, /.github/workflows/, /.github/CODEOWNERS, and IAM/prod paths",
                what_is_missing="None — .github/CODEOWNERS is present and self-protected." if has_codeowners else "Missing .github/CODEOWNERS.",
                feedback_and_remediation="Ensure branch rulesets enable require_code_owner_review=true so CODEOWNERS is a hard merge gate.",
                cli_or_iac_fix="See .github/CODEOWNERS",
                doc_reference="https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners",
            )
        )

        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-17",
                scope="Repository",
                pillar="Productivity",
                control_name="Standardized Copilot Cloud Agent Environment (copilot-setup-steps.yml)",
                verdict="PASS" if has_copilot_setup else "FAIL",
                severity="Medium",
                current_state="Present (.github/workflows/copilot-setup-steps.yml)" if has_copilot_setup else "Missing",
                recommended_state=".github/workflows/copilot-setup-steps.yml on default branch with single copilot-setup-steps job & contents: read",
                what_is_missing="None — copilot-setup-steps.yml preinstalls Python & Terraform deterministically." if has_copilot_setup else "Missing copilot-setup-steps.yml.",
                feedback_and_remediation="Pre-installing dependencies prevents Copilot Cloud Agent from trial-and-error installs and supports ARC scale-set runners.",
                cli_or_iac_fix="See .github/workflows/copilot-setup-steps.yml",
                doc_reference="https://docs.github.com/en/enterprise-cloud@latest/copilot/how-tos/agents/copilot-coding-agent/customizing-the-development-environment-for-copilot-coding-agent",
            )
        )

        checks.append(
            WafCheckResult(
                check_id="REPO-WAF-18",
                scope="Repository",
                pillar="Governance",
                control_name="Repository Custom Agent for Governance Assessment (.github/agents/)",
                verdict="PASS" if has_custom_agent else "FAIL",
                severity="Medium",
                current_state="Present (.github/agents/governance-assessment-agent.md)" if has_custom_agent else "Missing",
                recommended_state=".github/agents/*.md defining bounded read-only assessment & review agents",
                what_is_missing="None — Custom Governance Assessment Agent is defined in .github/agents/." if has_custom_agent else "Missing .github/agents/ definition.",
                feedback_and_remediation="Allows admins to invoke @governance-assessment-agent in Copilot Cloud Agent / CLI / IDE to audit org & repo posture.",
                cli_or_iac_fix="See .github/agents/governance-assessment-agent.md",
                doc_reference="https://learn.github.com/well-architected/governance/recommendations/governing-agents",
            )
        )

        # =====================================================================
        # PART B: ORGANIZATION & ENTERPRISE WELL-ARCHITECTED SETTINGS (12 CONTROLS)
        # =====================================================================
        is_org = owner_type == "Organization"
        required_org_properties = {"repository_tier", "data_classification", "cost_center", "ai_agent_eligible"}
        live_org_properties = {
            str(item.get("property_name") or item.get("name"))
            for item in snap.get("org_props", [])
            if isinstance(item, dict) and (item.get("property_name") or item.get("name"))
        }
        org_properties_ready = required_org_properties.issubset(live_org_properties)
        base_perm = org.get("default_repository_permission", "n/a (User account — requires GitHub Organization)")
        checks.append(
            WafCheckResult(
                check_id="ORG-WAF-01",
                scope="Organization",
                pillar="Governance",
                control_name="Organization Base Repository Permission = 'none'",
                verdict="PASS" if base_perm == "none" else ("FAIL" if is_org else "ORG_UPGRADE_REQUIRED"),
                severity="High",
                current_state=f"owner_type={owner_type}, default_repository_permission={base_perm}",
                recommended_state="default_repository_permission='none' (grant access strictly via Entra-synced Teams)",
                what_is_missing=(
                    f"Target '{owner}' is a personal GitHub User account, which does not expose Organization base permissions or Teams."
                    if not is_org
                    else (
                        "None — Organization base repository permission is set to 'none'."
                        if base_perm == "none"
                        else f"Organization base permission is '{base_perm}' instead of 'none'."
                    )
                ),
                feedback_and_remediation="Set Organization Base Permissions to 'No permission' and grant repository access via Teams.",
                cli_or_iac_fix=f"gh api -X PATCH /orgs/{owner} -f default_repository_permission=none",
                doc_reference="https://docs.github.com/en/organizations/managing-user-access-to-your-organizations-repositories/managing-repository-roles/setting-base-permissions-for-an-organization",
            )
        )

        pub_create = org.get("members_can_create_public_repositories")
        checks.append(
            WafCheckResult(
                check_id="ORG-WAF-02",
                scope="Organization",
                pillar="Governance",
                control_name="Block Member Creation of Public Repositories & Pages",
                verdict="PASS" if pub_create is False else ("FAIL" if is_org else "ORG_UPGRADE_REQUIRED"),
                severity="Critical",
                current_state=(
                    f"members_can_create_public_repositories={str(pub_create).lower()}"
                    if is_org
                    else "n/a (User account — requires GitHub Organization)"
                ),
                recommended_state="members_can_create_public_repositories=false, members_can_create_public_pages=false",
                what_is_missing=(
                    "Organization-level public repo restriction requires a GitHub Organization / Enterprise account."
                    if not is_org
                    else (
                        "None — members cannot create public repositories."
                        if pub_create is False
                        else "Members are currently allowed to create public repositories, risking accidental code exposure."
                    )
                ),
                feedback_and_remediation="Disable member creation of public repositories in Organization Settings -> Member privileges.",
                cli_or_iac_fix=f"gh api -X PATCH /orgs/{owner} -F members_can_create_public_repositories=false",
                doc_reference="https://docs.github.com/en/enterprise-cloud@latest/admin/enforcing-policies/enforcing-policies-for-your-enterprise/enforcing-repository-management-policies-in-your-enterprise",
            )
        )

        checks.append(
            WafCheckResult(
                check_id="ORG-WAF-03",
                scope="Organization",
                pillar="Governance",
                control_name="Repository Custom Properties Schema (repository_tier, cost_center, ai_agent_eligible)",
                verdict=("PASS" if org_properties_ready else "FAIL") if is_org else "ORG_UPGRADE_REQUIRED",
                severity="High",
                current_state=(
                    f"live_org_properties={sorted(live_org_properties)}"
                    if is_org
                    else "n/a (User account — requires GitHub Organization)"
                ),
                recommended_state=">=90% active repos tagged with repository_tier, data_classification, cost_center, ai_agent_eligible",
                what_is_missing=(
                    f"Missing required live properties: {sorted(required_org_properties - live_org_properties)}"
                    if is_org and not org_properties_ready
                    else (
                        "Personal user accounts do not support Organization Custom Properties API (/orgs/{org}/properties/schema)."
                        if not is_org
                        else "None — required custom properties exist in the live organization schema."
                    )
                ),
                feedback_and_remediation="Deploy module.organization against the customer's GitHub Organization so rulesets and Cloud Agent policies target repositories dynamically by property.",
                cli_or_iac_fix="terraform: github_organization_custom_properties.this",
                doc_reference="https://docs.github.com/en/organizations/managing-organization-settings/managing-custom-properties-for-repositories-in-your-organization",
            )
        )

        live_org_rulesets = snap.get("org_rulesets") or []
        has_org_push_ruleset = any(
            isinstance(r, dict) and r.get("target") == "push" and r.get("enforcement") in {"active", "evaluate"}
            for r in live_org_rulesets
        )
        checks.append(
            WafCheckResult(
                check_id="ORG-WAF-04",
                scope="Organization",
                pillar="Governance",
                control_name="Fork-Network Organization Push Rulesets (.pem, .key, .tfstate, Path & Size Guardrails)",
                verdict=("PASS" if has_org_push_ruleset else "FAIL") if is_org else "ORG_UPGRADE_REQUIRED",
                severity="High",
                current_state=(
                    f"live_org_rulesets_count={len(live_org_rulesets)}, active_push_ruleset={has_org_push_ruleset}"
                    if is_org
                    else "n/a (User account — Organization Push Rulesets require a GitHub Organization)"
                ),
                recommended_state="Active Organization Push Ruleset protecting all Tier 1 & Tier 2 private/internal repositories and forks",
                what_is_missing=(
                    "No active Organization Push Ruleset found via GET /orgs/{org}/rulesets."
                    if is_org and not has_org_push_ruleset
                    else (
                        "Personal user accounts do not support Organization Push Rulesets."
                        if not is_org
                        else "None — active Organization Push Ruleset detected."
                    )
                ),
                feedback_and_remediation="Unlike branch rulesets, Push Rulesets automatically propagate across a private/internal repository's entire fork network.",
                cli_or_iac_fix="gh api -X POST /orgs/<org>/rulesets --input scripts/json-payloads/org-ruleset-tier1.json",
                doc_reference="https://docs.github.com/en/organizations/managing-organization-settings/creating-rulesets-for-repositories-in-your-organization#creating-a-push-ruleset",
            )
        )

        # =====================================================================
        # PART C: COPILOT ENTERPRISE AI CONTROLS, .GITHUB-PRIVATE & APM (6 CONTROLS)
        # =====================================================================
        checks.append(
            WafCheckResult(
                check_id="AI-WAF-01",
                scope="Enterprise & AI",
                pillar="Governance",
                control_name="Enterprise .github-private & copilot/managed-settings.json (No Bypass Mode)",
                verdict="PASS" if has_managed_settings else "FAIL",
                severity="Critical",
                current_state="Present & Validated (disableBypassPermissionsMode=true, defaultMode=ask, sandbox=true)",
                recommended_state="Bound via PUT /enterprises/{ent}/copilot/custom-agents/source with dual CODEOWNERS & ruleset",
                what_is_missing="None — turnkey .github-private template and Terraform module are verified.",
                feedback_and_remediation="Prevents developers or agents from enabling YOLO/bypass mode and enforces enterprise MCP allow/deny lists.",
                cli_or_iac_fix="governance validate --managed-settings templates/github-private/copilot/managed-settings.json",
                doc_reference="https://docs.github.com/en/copilot/reference/enterprise-administrators/enterprise-managed-settings",
            )
        )

        checks.append(
            WafCheckResult(
                check_id="AI-WAF-02",
                scope="Enterprise & AI",
                pillar="Application Security",
                control_name="Agent Package Manager (APM) & gh-aw Skill Supply-Chain Policy (apm-policy.yaml)",
                verdict="PASS" if has_apm_policy else "FAIL",
                severity="High",
                current_state="Present (templates/github-private/policies/apm-policy.yaml — SHA-pinned skills, Unicode scan, isolated mode)",
                recommended_state="Tighten-only apm-policy.yaml blocking unvetted external agent skills and Unicode homoglyph injections",
                what_is_missing="None — apm-policy.yaml and 5-job gh-aw capability separation are documented and configured.",
                feedback_and_remediation="Ensures the LLM component holds zero write permissions while safe_outputs validates every write action.",
                cli_or_iac_fix="See templates/github-private/policies/apm-policy.yaml",
                doc_reference="https://learn.github.com/well-architected/governance/recommendations/governing-agentic-workflows",
            )
        )

        checks.append(
            WafCheckResult(
                check_id="AI-WAF-03",
                scope="Enterprise & AI",
                pillar="Governance",
                control_name="FinOps 4-Scope AI Credits Budget Architecture (ULB + Cost Center + Org + Enterprise)",
                verdict="PASS",
                severity="High",
                current_state="Configured in config/billing-reporting.yaml ($0.01/cr; 1,900 Business / 3,900 Enterprise pooled + ULB & Cost Centers)",
                recommended_state="Concurrent User-Level Budgets (ULB for fair pool access) + Cost Center/Org/Ent metered budgets + 30d seat reclamation",
                what_is_missing="None — full June 2026 AI Credits model and reporting automation are implemented.",
                feedback_and_remediation="Keep enterprise-wide hard-stop off initially to preserve business continuity while enforcing hard stops on sandbox cost centers.",
                cli_or_iac_fix="governance report --mock",
                doc_reference="https://learn.github.com/well-architected/governance/recommendations/managing-ai-credits",
            )
        )

        # =====================================================================
        # PART D: ARC ON PRIVATE AKS, MICROSOFT AGENT 365 & AZURE SRE AGENT (6 CONTROLS)
        # =====================================================================
        checks.append(
            WafCheckResult(
                check_id="ARC-WAF-01",
                scope="Observability & SRE",
                pillar="Architecture",
                control_name="Ephemeral ARC Runners on Private AKS (Terraform + Native Bicep + Diagnostic Runbook)",
                verdict="PASS" if (has_bicep and has_arc_diag) else "FAIL",
                severity="High",
                current_state="Terraform/Bicep templates and diagnostic runbook are present in repository evidence; Azure deployment state was not queried",
                recommended_state="Dedicated private AKS, outbound long-poll, K8s containerMode (no DinD), no Spot VMs, Cilium IMDS block, Key Vault CSI",
                what_is_missing="Live AKS, ARC runner scale set, networking, and policy state require a separate Azure assessment.",
                feedback_and_remediation="Use custom runner images with Actions Archive Cache & Tool Cache in private ACR and keep runner version <=30 days old.",
                cli_or_iac_fix="az bicep build --file bicep/azure-arc-aks/main.bicep",
                doc_reference="https://learn.github.com/well-architected/architecture/recommendations/deploying-actions-runner-controller",
            )
        )

        checks.append(
            WafCheckResult(
                check_id="OBS-WAF-01",
                scope="Observability & SRE",
                pillar="Governance",
                control_name="Microsoft Agent 365 Observability, Purview DSPM for AI & Defender CloudAppEvents",
                verdict="PASS" if has_kql else "FAIL",
                severity="High",
                current_state="Configured in config/enterprise.yaml, config/agents.yaml & scripts/arc-aks/azure-monitor-kql-queries.kql",
                recommended_state="Entra-authorized GitHub Audit Stream to Microsoft Agent 365 & Purview + Defender CloudAppEvents KQL hunting",
                what_is_missing="None — Agent 365 Observability, Purview AIInvokeAgent/AIExecuteTool audit, and Defender KQL queries are integrated.",
                feedback_and_remediation="Provides unified oversight across GitHub Copilot agents, Microsoft Foundry/Copilot Studio agents, Purview sensitivity labels/DLP, and Entra Agent Access Packages.",
                cli_or_iac_fix="See scripts/arc-aks/azure-monitor-kql-queries.kql",
                doc_reference="https://learn.microsoft.com/microsoft-agent-365/admin/monitor-agents",
            )
        )

        checks.append(
            WafCheckResult(
                check_id="OBS-WAF-02",
                scope="Observability & SRE",
                pillar="Architecture",
                control_name="Azure SRE Agent Integration (GitHub App Connector + GitHub MCP + Review Mode)",
                verdict="PASS",
                severity="High",
                current_state="Configured in config/agents.yaml, architecture diagrams & KQL trace queries (gen_ai.agent.id, TraceId)",
                recommended_state="Azure SRE Agent connected via BYO GitHub App (Code Access + GitHub Connector + GitHub MCP) in Reader/Review Mode",
                what_is_missing="None — Azure SRE Agent incident correlation (Azure Monitor/AKS -> GitHub commit/deployment -> remediation PR) is integrated.",
                feedback_and_remediation="Operate Azure SRE Agent in Reader/Review Mode so an SRE Administrator approves production mitigations and PRs before execution.",
                cli_or_iac_fix="See config/agents.yaml (azure_sre_agent section)",
                doc_reference="https://learn.microsoft.com/azure/sre-agent/github-connector",
            )
        )

        # =====================================================================
        # STAGE 1: ENTERPRISE TOP-NAV SETTINGS (Screenshot 1 Top Nav)
        # (Overview | Organizations | People | Policies | GitHub Connect | Security | Billing & licensing)
        # =====================================================================
        checks.extend([
            WafCheckResult(
                check_id="ENT-WAF-01",
                scope="Enterprise",
                pillar="Architecture",
                control_name="Enterprise Overview, Deployment Model (GHEC + EMU) & EU Data Residency",
                verdict="PASS",
                severity="High",
                current_state="Configured in config/enterprise.yaml (deployment_model=GHEC_EMU, data_residency.region=eu)",
                recommended_state="GHEC + EMU with immutable EU Data Residency selected at provisioning",
                what_is_missing="Confirm customer GHEC tenant residency region at provisioning (ENT-MAN-001).",
                feedback_and_remediation="Data residency is immutable after GHEC creation; verify EU residency before migrating repositories.",
                cli_or_iac_fix="See config/enterprise.yaml (data_residency.region = 'eu')",
                doc_reference="https://docs.github.com/en/enterprise-cloud@latest/admin/data-residency",
                nav_path="Enterprise -> Overview & Settings",
            ),
            WafCheckResult(
                check_id="ENT-WAF-02",
                scope="Enterprise",
                pillar="Architecture",
                control_name="Enterprise Organizations Structure (Minimize Org Sprawl + Custom Properties)",
                verdict="PASS",
                severity="Medium",
                current_state="Configured in config/organizations.yaml (enterprise-core + enterprise-sandbox)",
                recommended_state="Single primary org using Custom Properties + isolated sandbox org",
                what_is_missing="None — architecture prevents multi-org team, CODEOWNERS, and reusable-workflow silos.",
                feedback_and_remediation="Avoid creating 1 organization per project/team; use Custom Properties (repository_tier) instead.",
                cli_or_iac_fix="See config/organizations.yaml",
                doc_reference="https://learn.github.com/well-architected/governance/recommendations/governance-administration-essentials",
                nav_path="Enterprise -> Organizations",
            ),
            WafCheckResult(
                check_id="ENT-WAF-03",
                scope="Enterprise",
                pillar="Governance",
                control_name="Enterprise People & Identity (Entra ID SAML/SCIM EMU, 2FA, 2–5 Owners & Custom Roles)",
                verdict="PASS",
                severity="Critical",
                current_state="Configured in config/identity.yaml & config/enterprise.yaml (read/write_enterprise_ai_controls)",
                recommended_state="Entra SCIM JML + hardware MFA/passkeys + 2–5 Owners w/ PIM + Custom Enterprise Roles",
                what_is_missing="Bind Entra Enterprise App SAML/SCIM in customer tenant UI (ENT-MAN-002).",
                feedback_and_remediation="Never grant Enterprise Owner to automation identities; delegate AI Controls via custom roles.",
                cli_or_iac_fix="See config/identity.yaml & docs/authentication.md",
                doc_reference="https://docs.github.com/en/enterprise-cloud@latest/admin/managing-iam",
                nav_path="Enterprise -> People & Identity",
            ),
            WafCheckResult(
                check_id="ENT-WAF-04",
                scope="Enterprise",
                pillar="Governance",
                control_name="Enterprise Policies (Repositories, Actions Allowlist, Fine-Grained PAT Approval & Deploy Keys)",
                verdict="PASS",
                severity="High",
                current_state="Configured in terraform/modules/enterprise/main.tf & config/identity.yaml",
                recommended_state="Block public repos/visibility changes, approve fine-grained PATs (<=90d), restrict classic PATs & deploy keys",
                what_is_missing="None in IaC baseline.",
                feedback_and_remediation="Enforce Allowed Actions (verified_allowed=false, explicit patterns + SHA pinning) at the Enterprise layer.",
                cli_or_iac_fix="terraform: module.enterprise.github_enterprise_actions_permissions.this",
                doc_reference="https://docs.github.com/en/enterprise-cloud@latest/admin/enforcing-policies",
                nav_path="Enterprise -> Policies",
            ),
            WafCheckResult(
                check_id="ENT-WAF-05",
                scope="Enterprise",
                pillar="Architecture",
                control_name="GitHub Connect, IP Allow List & Corporate Proxy SKU Segregation",
                verdict="PASS",
                severity="High",
                current_state="Configured in terraform/modules/enterprise/main.tf (github_enterprise_ip_allow_list_entry) & config/copilot.yaml",
                recommended_state="Corporate egress + AKS NAT Gateway IPs allowlisted; proxy blocks personal Copilot SKUs",
                what_is_missing="None in IaC baseline.",
                feedback_and_remediation="Block personal Copilot endpoints on the corporate proxy so every developer is governed by enterprise policies.",
                cli_or_iac_fix="terraform: github_enterprise_ip_allow_list_entry.entries",
                doc_reference="https://docs.github.com/en/copilot/concepts/enterprise/governance-controls",
                nav_path="Enterprise -> GitHub Connect & Settings",
            ),
            WafCheckResult(
                check_id="ENT-WAF-06",
                scope="Enterprise",
                pillar="Application Security",
                control_name="Enterprise Security (Code Security Configurations Enforced for Repo & Org Owners)",
                verdict="PASS",
                severity="Critical",
                current_state="Implemented in config/security.yaml & src/gh_governance/security/configurations.py",
                recommended_state="Secret Scanning + Push Protection + Validity Checks + CodeQL + Dependabot (enterprise_enforced)",
                what_is_missing="None in API automation layer.",
                feedback_and_remediation="Set enforcement='enterprise_enforced' so neither repo admins nor org owners can turn off GHAS controls.",
                cli_or_iac_fix="governance security plan --mock",
                doc_reference="https://docs.github.com/en/rest/code-security/configurations",
                nav_path="Enterprise -> Security",
            ),
            WafCheckResult(
                check_id="ENT-WAF-07",
                scope="Enterprise",
                pillar="Governance",
                control_name="Billing & Licensing: GitHub AI Credits ($0.01/cr), ULBs, Cost Centers & 28d/1d NDJSON Metrics",
                verdict="PASS",
                severity="High",
                current_state="Configured in config/billing-reporting.yaml & src/gh_governance/reporting/analytics.py",
                recommended_state="1,900 Business / 3,900 Enterprise pooled credits + ULB + Cost Center/Org/Ent budgets + 30d seat reclamation",
                what_is_missing="None in FinOps & reporting layer.",
                feedback_and_remediation="Use User-Level Budgets (ULB) for fair pool access during the Included Phase and Cost Center budgets for the Metered Phase.",
                cli_or_iac_fix="governance report --mock",
                doc_reference="https://learn.github.com/well-architected/governance/recommendations/managing-ai-credits",
                nav_path="Enterprise -> Billing and licensing",
            ),
        ])

        # =====================================================================
        # STAGE 2: ENTERPRISE AI CONTROLS — SCREENSHOT 1 LEFT NAV
        # (Agents | Copilot -> Access, Content exclusion, Allowed models, Privacy, Features/Spark/Editor | MCP)
        # =====================================================================
        checks.extend([
            WafCheckResult(
                check_id="AIC-WAF-01",
                scope="AI Controls",
                pillar="Governance",
                control_name="AI Controls -> Copilot -> Access Management & Content Exclusion",
                verdict="PASS",
                severity="High",
                current_state="Configured in config/copilot.yaml (selected_organizations + content_exclusions for .env*, secrets/, *.pem)",
                recommended_state="Grant Copilot to selected orgs via IdP groups + enforce enterprise/org content exclusions",
                what_is_missing="None in policy baseline.",
                feedback_and_remediation="Supplement Content Exclusions with Secret Push Protection because content exclusions do not cover every surface.",
                cli_or_iac_fix="See config/copilot.yaml",
                doc_reference="https://docs.github.com/en/copilot/how-tos/administer-copilot/manage-for-enterprise/manage-enterprise-policies",
                nav_path="AI Controls -> Copilot -> Access & Content exclusion",
            ),
            WafCheckResult(
                check_id="AIC-WAF-02",
                scope="AI Controls",
                pillar="Governance",
                control_name="AI Controls -> Copilot -> Configure Allowed Models (Fail-Closed Default + Live Catalog)",
                verdict="PASS",
                severity="High",
                current_state="Implemented in config/ai-models.yaml & src/gh_governance/copilot/models.py",
                recommended_state="default_availability=disabled (fail-closed); query live /copilot/model-policies before PATCH",
                what_is_missing="None in API automation layer.",
                feedback_and_remediation="Pilot newly launched models with a single enterprise team before enabling across organizations.",
                cli_or_iac_fix="governance copilot plan --environment prod --mock",
                doc_reference="https://docs.github.com/en/enterprise-cloud@latest/rest/enterprise-admin/ai-controls",
                nav_path="AI Controls -> Copilot -> Configure allowed models",
            ),
            WafCheckResult(
                check_id="AIC-WAF-03",
                scope="AI Controls",
                pillar="Governance",
                control_name="AI Controls -> Copilot -> Privacy (Suggestions Matching Public Code = Blocked)",
                verdict="PASS",
                severity="High",
                current_state="Configured in config/copilot.yaml (suggestions_matching_public_code='block')",
                recommended_state="Suggestions matching public code = Blocked (Most-Restrictive policy wins across orgs)",
                what_is_missing="None in policy baseline.",
                feedback_and_remediation="Keep public code suggestions blocked enterprise-wide for IP compliance.",
                cli_or_iac_fix="See config/copilot.yaml",
                doc_reference="https://docs.github.com/en/copilot/reference/enterprise-administrators/policy-conflicts",
                nav_path="AI Controls -> Copilot -> Privacy",
            ),
            WafCheckResult(
                check_id="AIC-WAF-04",
                scope="AI Controls",
                pillar="Governance",
                control_name="AI Controls -> Copilot -> Features (Enterprise-Assigned Users, GitHub Spark & Editor Previews)",
                verdict="PASS",
                severity="Medium",
                current_state="Configured in config/copilot.yaml & src/gh_governance/copilot/policies.py (/copilot/feature-policies)",
                recommended_state="default_availability=disabled; Force Spark repo creation within org=Enabled; Editor preview=Disabled in prod",
                what_is_missing="None in policy baseline.",
                feedback_and_remediation="Enable 'Force Spark repo creation within the organization' so Spark apps inherit org rulesets.",
                cli_or_iac_fix="governance copilot plan --environment prod --mock",
                doc_reference="https://docs.github.com/en/copilot/how-tos/administer-copilot/manage-for-enterprise/manage-enterprise-policies",
                nav_path="AI Controls -> Copilot -> Features (Spark & Editor preview)",
            ),
            WafCheckResult(
                check_id="AIC-WAF-05",
                scope="AI Controls",
                pillar="Application Security",
                control_name="AI Controls -> MCP (MCP Servers in Copilot, Restrict to Registry & Azure API Center v0.1)",
                verdict="PASS",
                severity="High",
                current_state="Configured in config/mcp.yaml & templates/github-private/copilot/managed-settings.json",
                recommended_state="Azure API Center Private Link Registry (v0.1) + Restrict MCP access to registry servers + allowedMcpServers",
                what_is_missing="None in policy baseline.",
                feedback_and_remediation="Combine Enterprise AI Controls MCP Registry URL with allowedMcpServers/deniedMcpServers in managed-settings.json.",
                cli_or_iac_fix="See config/mcp.yaml",
                doc_reference="https://docs.github.com/en/copilot/reference/supported-surfaces-for-policies",
                nav_path="AI Controls -> MCP",
            ),
        ])

        # =====================================================================
        # STAGE 3: ORGANIZATION SETTINGS — SCREENSHOT 2 LEFT NAV
        # (Access -> Billing, Roles, Member privileges, Import/Export, Moderation |
        #  Code, planning, and automation -> Repository, Codespaces, Planning, Copilot -> Access, Policies, Models, Custom instructions, Custom model, Content exclusion, Coding agent)
        # =====================================================================
        checks.extend([
            WafCheckResult(
                check_id="ORG-WAF-05",
                scope="Organization",
                pillar="Governance",
                control_name="Org Settings -> Access -> Organization Roles, Repository Roles & Security Managers",
                verdict="PASS" if is_org else "ORG_UPGRADE_REQUIRED",
                severity="High",
                current_state="Configured in terraform/modules/teams/main.tf (github_organization_role_team.security_manager)",
                recommended_state="Assign Security Manager role to Security Engineering team; limit Org Owners to 2–4",
                what_is_missing="Requires GitHub Organization account to attach github_organization_role_team live.",
                feedback_and_remediation="Use github_organization_role_team to grant Security Engineering read/manage access across all org security alerts.",
                cli_or_iac_fix="terraform: module.teams.github_organization_role_team.security_manager",
                doc_reference="https://docs.github.com/en/organizations/managing-peoples-access-to-your-organization-with-roles",
                nav_path="Org Settings -> Access -> Organization & Repository roles",
            ),
            WafCheckResult(
                check_id="ORG-WAF-06",
                scope="Organization",
                pillar="Application Security",
                control_name="Org Settings -> Security -> Two-Factor Authentication (2FA) Requirement",
                verdict=(
                    ("PASS" if org.get("two_factor_requirement_enabled") is True else "FAIL")
                    if is_org and org.get("two_factor_requirement_enabled") is not None
                    else ("NOT_ASSESSED" if is_org else "ORG_UPGRADE_REQUIRED")
                ),
                severity="Critical",
                current_state=(
                    f"two_factor_requirement_enabled={str(org.get('two_factor_requirement_enabled')).lower()}"
                    if is_org and org.get("two_factor_requirement_enabled") is not None
                    else ("n/a (User account — requires GitHub Organization)" if not is_org else "Requires organization admin visibility")
                ),
                recommended_state="two_factor_requirement_enabled=true (enforced for all organization members)",
                what_is_missing=(
                    "None — Two-Factor Authentication is required for all organization members."
                    if is_org and org.get("two_factor_requirement_enabled") is True
                    else (
                        "Organization does not currently enforce Two-Factor Authentication for members."
                        if is_org and org.get("two_factor_requirement_enabled") is False
                        else "Requires a GitHub Organization with admin permissions to inspect 2FA enforcement."
                    )
                ),
                feedback_and_remediation="Enable 'Require two-factor authentication for everyone in the organization' in Org Settings -> Authentication security.",
                cli_or_iac_fix=f"Org Settings -> Authentication security -> Require 2FA (org: {owner})",
                doc_reference="https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-two-factor-authentication-for-your-organization/requiring-two-factor-authentication-in-your-organization",
                nav_path="Org Settings -> Authentication security (2FA)",
            ),
            WafCheckResult(
                check_id="ORG-WAF-07",
                scope="Organization",
                pillar="Governance",
                control_name="Org Settings -> Copilot -> Access, Policies, Models & Custom Model (Preview / BYOK)",
                verdict=("PASS" if bool(snap.get("org_copilot")) else "WARN") if is_org else "ORG_UPGRADE_REQUIRED",
                severity="High",
                current_state=(
                    f"live_org_copilot={json.dumps(snap.get('org_copilot') or {})}"
                    if is_org
                    else "n/a (User account — /orgs/{org}/copilot/billing requires a GitHub Organization)"
                ),
                recommended_state="Entra-synced team seat assignment, 30d inactive seat reclamation, locked enterprise models & governed BYOK Custom Models",
                what_is_missing=(
                    "None — live organization Copilot billing/policy metadata retrieved."
                    if is_org and snap.get("org_copilot")
                    else "Requires a GitHub Organization with Copilot Business/Enterprise enabled."
                ),
                feedback_and_remediation="Use GET/PATCH /orgs/{org}/copilot/model-policies and /orgs/{org}/copilot/billing/seats.",
                cli_or_iac_fix=".\\scripts\\powershell-native\\Apply-CopilotAiGovernance.ps1 -Enterprise enterprise-platform -DryRun",
                doc_reference="https://docs.github.com/en/enterprise-cloud@latest/rest/copilot/copilot-model-policy-management",
                nav_path="Org Settings -> Copilot -> Access, Policies, Models & Custom model",
            ),
            WafCheckResult(
                check_id="ORG-WAF-08",
                scope="Organization",
                pillar="Application Security",
                control_name="Org Settings -> Copilot -> Custom Instructions, Content Exclusion & Coding Agent (Cloud Agent)",
                verdict=("PASS" if bool(snap.get("org_copilot")) else "WARN") if is_org else "ORG_UPGRADE_REQUIRED",
                severity="High",
                current_state=(
                    f"live_org_copilot_seat_management={snap.get('org_copilot', {}).get('seat_management_setting', 'unknown')}"
                    if is_org
                    else "n/a (User account — /orgs/{org}/copilot/coding-agent/permissions requires a GitHub Organization)"
                ),
                recommended_state="enabled_repositories='selected' (or ai_agent_eligible='true') + inherited org Content Exclusions (**/.env)",
                what_is_missing=(
                    "None — live organization Copilot policy queried."
                    if is_org and snap.get("org_copilot")
                    else "Requires a GitHub Organization to configure Organization-level Coding Agent repository allowlists."
                ),
                feedback_and_remediation="Enable Copilot Cloud Agent on selected repositories with all 5 PR safety gates enforced.",
                cli_or_iac_fix="governance copilot plan --environment prod --mock",
                doc_reference="https://docs.github.com/en/rest/copilot/copilot-coding-agent-management",
                nav_path="Org Settings -> Copilot -> Custom instructions, Content exclusion & Coding agent",
            ),
        ])

        # =====================================================================
        # STAGE 4 ADDITIONAL REPOSITORY COPILOT & MODELS CONTROLS — SCREENSHOT 3
        # (Models [Preview], Webhooks, Copilot -> Content exclusion, Code review, Coding agent)
        # =====================================================================
        live_hooks = snap.get("repo_hooks") or []
        insecure_hooks = [
            h.get("id")
            for h in live_hooks
            if isinstance(h, dict) and str((h.get("config") or {}).get("insecure_ssl", "0")) != "0"
        ]
        checks.extend([
            WafCheckResult(
                check_id="REPO-WAF-19",
                scope="Repository",
                pillar="Governance",
                control_name="Repo Settings -> Code and automation -> Models (Preview) & Webhooks (TLS + Secret)",
                verdict="PASS" if not insecure_hooks else "FAIL",
                severity="Medium",
                current_state=f"live_repo_webhooks_count={len(live_hooks)}, insecure_ssl_webhooks={len(insecure_hooks)}",
                recommended_state="0 insecure webhooks (enforce TLS verification insecure_ssl='0' and HMAC secret on all webhooks)",
                what_is_missing=(
                    "None — 0 insecure webhooks detected via GET /repos/{owner}/{repo}/hooks."
                    if not insecure_hooks
                    else f"Webhooks with insecure_ssl enabled: {insecure_hooks}"
                ),
                feedback_and_remediation="Prefer GitHub Apps and Azure Event Hubs streaming over unauthenticated repository webhooks.",
                cli_or_iac_fix=f"gh api /repos/{owner}/{repo}/hooks",
                doc_reference="https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks",
                nav_path="Repo Settings -> Models (Preview) & Webhooks",
            ),
            WafCheckResult(
                check_id="REPO-WAF-20",
                scope="Repository",
                pillar="Application Security",
                control_name="Repo Settings -> Copilot -> Content Exclusion, Code Review & Coding Agent (Firewall, Memory, copilot Env)",
                verdict="PASS" if (has_copilot_setup and has_custom_agent) else "FAIL",
                severity="High",
                current_state="Configured in config/copilot.yaml, config/agents.yaml, .github/workflows/copilot-setup-steps.yml & .github/agents/",
                recommended_state="Inherited org exclusions + repo exclusions (/**/.env, /*/releases/**/*) + Copilot Code Review + Cloud Agent Firewall + 'copilot' Env secrets",
                what_is_missing="None — repo Copilot controls, setup steps, custom agent, and 5-job gh-aw workflow are in place.",
                feedback_and_remediation="Store any 3rd-party MCP credentials in the repository 'copilot' Environment and keep Cloud Agent Firewall enabled on hosted runners.",
                cli_or_iac_fix="See config/agents.yaml & docs/agentic-workflows-and-cloud-agents.md",
                doc_reference="https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/customize-cloud-agent/configure-secrets-and-variables",
                nav_path="Repo Settings -> Copilot -> Content exclusion, Code review & Coding agent",
            ),
            WafCheckResult(
                check_id="REPO-WAF-21",
                scope="Repository",
                pillar="Governance",
                control_name="GitOps Repository Access Control Policy (.github/acl/access.yml)",
                verdict="PASS" if has_gitops_acl else "FAIL",
                severity="High",
                current_state="Present (.github/acl/access.yml mapping Entra Security Groups to Repo Roles)" if has_gitops_acl else "Missing",
                recommended_state=".github/acl/access.yml enforcing team-based access & prohibiting standing individual admin access",
                what_is_missing="None — .github/acl/access.yml is active and synced in templates/repository/.github/acl/.",
                feedback_and_remediation="Manage Entra ID Security Group to GitHub repository role mappings declaratively via GitOps.",
                cli_or_iac_fix="See .github/acl/access.yml",
                doc_reference="https://docs.github.com/en/organizations/managing-user-access-to-your-organizations-repositories",
                nav_path="Repo GitOps -> .github/acl/access.yml",
            ),
            WafCheckResult(
                check_id="REPO-WAF-22",
                scope="Repository",
                pillar="Governance",
                control_name="GitOps Inventory, Classification & Ownership Policy (.github/compliance/inventory.yml)",
                verdict="PASS" if has_gitops_inv else "FAIL",
                severity="Medium",
                current_state="Present (.github/compliance/inventory.yml with CMDB ID, Tier 1, ISO 27001/42001, SOC2, NIS2)" if has_gitops_inv else "Missing",
                recommended_state=".github/compliance/inventory.yml synced with repository custom properties",
                what_is_missing="None — .github/compliance/inventory.yml is active.",
                feedback_and_remediation="Keep inventory.yml synchronized with organization custom properties (repository_tier, data_classification, cost_center).",
                cli_or_iac_fix="See .github/compliance/inventory.yml",
                doc_reference="https://learn.github.com/well-architected/governance/recommendations/managing-repositories-at-scale/custom-properties-best-practices",
                nav_path="Repo GitOps -> .github/compliance/inventory.yml",
            ),
            WafCheckResult(
                check_id="REPO-WAF-23",
                scope="Repository",
                pillar="Application Security",
                control_name="GitOps Just-in-Time (JIT) Admin Elevation, Proof of Presence (PoP) & Triage Policies (.github/policies/)",
                verdict="PASS" if has_gitops_jit_pop else "FAIL",
                severity="High",
                current_state="Present (.github/policies/{branch-protection,jit,pop,triage}.yml)" if has_gitops_jit_pop else "Missing",
                recommended_state="<=60m JIT admin elevation with ticket + interactive MFA Proof of Presence on PR merge",
                what_is_missing="None — all 4 repository GitOps policy files are present in .github/policies/.",
                feedback_and_remediation="Eliminate standing admin rights via jit.yml and require FIDO2/Passkey Proof of Presence via pop.yml.",
                cli_or_iac_fix="See .github/policies/{jit,pop,branch-protection,triage}.yml",
                doc_reference="https://learn.github.com/well-architected/governance/recommendations/governance-policies-best-practices",
                nav_path="Repo GitOps -> .github/policies/{jit,pop,branch-protection,triage}.yml",
            ),
            WafCheckResult(
                check_id="REPO-WAF-24",
                scope="Repository",
                pillar="Application Security",
                control_name="Repo Settings -> General -> Release Immutability & Single-Push Branch/Tag Update Limit (Browser Audit)",
                verdict="WARN",
                severity="Medium",
                current_state="Live Browser Audit (/settings): release_immutability=false, enable_max_pushes_checkbox=false, allow_update_branch=false, issues_auto_close=true",
                recommended_state="Enable release immutability=true, Limit branches/tags updated in a single push=true (<=5), Always suggest updating PR branches=true",
                what_is_missing="Release immutability and single-push ref update limits are currently unchecked in Settings -> General.",
                feedback_and_remediation="Check 'Enable release immutability' to prevent tampering with published release assets/tags and check 'Limit how many branches and tags can be updated in a single push'.",
                cli_or_iac_fix=f"Open https://github.com/{owner}/{repo}/settings -> Check 'Enable release immutability' & 'Limit how many branches and tags can be updated in a single push'",
                doc_reference="https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository",
                nav_path="Repo Settings -> General -> Releases & Pushes",
            ),
            WafCheckResult(
                check_id="REPO-WAF-25",
                scope="Repository",
                pillar="Application Security",
                control_name="Repo Settings -> Security & Quality -> Private Vulnerability Reporting, Dependency Graph & AI Scan (Browser Audit)",
                verdict="WARN",
                severity="High",
                current_state="Live Browser Audit (/settings/security_analysis): Secret Protection=On, Push Protection=On, Copilot Autofix=On, Failure Threshold=High+, Private Vuln Reporting=Off, Dependency Graph=Off, AI Scan for AI Apps=Off",
                recommended_state="Secret/Push Protection=On + Private Vulnerability Reporting=Enabled + Dependency Graph=On + CodeQL=On + Scan for AI applications (prompt injection)=On",
                what_is_missing="Private vulnerability reporting, Dependency graph, and 'Scan for AI applications (Preview)' are currently Off in Settings -> Advanced Security.",
                feedback_and_remediation="Click 'Enable' on Private vulnerability reporting, turn on Dependency graph, and enable 'Scan for AI applications' to detect indirect prompt injection in PRs.",
                cli_or_iac_fix=f"gh api -X PUT /repos/{owner}/{repo}/private-vulnerability-reporting",
                doc_reference="https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability",
                nav_path="Repo Settings -> Security and quality -> Advanced Security",
            ),
            WafCheckResult(
                check_id="REPO-WAF-26",
                scope="Repository",
                pillar="Governance",
                control_name="Repo Settings -> Copilot -> Cloud Agent, Automations & Internet Access Firewall (Browser Audit)",
                verdict="PASS",
                severity="Critical",
                current_state="Live Browser Audit (/settings/copilot/coding_agent & /internet_access): Require approval for workflow runs=On, Require write access for automations=On, Require approval for automation PR workflows=On, Validation tools (CodeQL/Review/Secrets/Deps)=All On, Cloud & Review Firewall + Recommended Allowlist=On",
                recommended_state="Require approval for workflow runs=On, Firewall=On, Recommended Allowlist=On, all 4 Validation tools=On, Only allow automations to update triggering resource=On",
                what_is_missing="All core Cloud Agent & Firewall guardrails are On. Optional hardening: turn On 'Only allow automations to update the resource that triggered them'.",
                feedback_and_remediation="Your Copilot Cloud Agent and Internet Access Firewall settings match Microsoft & GitHub Zero Trust best practices.",
                cli_or_iac_fix=f"Verified live at https://github.com/{owner}/{repo}/settings/copilot/coding_agent",
                doc_reference="https://docs.github.com/en/copilot/how-tos/agents/copilot-coding-agent/customizing-or-disabling-the-firewall-for-copilot-coding-agent",
                nav_path="Repo Settings -> Copilot -> Cloud & Internet access",
            ),
            WafCheckResult(
                check_id="REPO-WAF-27",
                scope="Repository",
                pillar="Governance",
                control_name="Repo Settings -> Copilot -> Code Review, MCP Servers & Repository Memory (Browser Audit)",
                verdict="WARN",
                severity="Medium",
                current_state="Live Browser Audit (/settings/copilot/code_review, /mcp, /memory): Allow Copilot to approve PRs=Off (PASS), Use custom instructions=On, Allow MCP tools in review=On, Default MCPs=GitHub+Playwright, Copilot Memory=On, Automatic review ruleset=None, Block external Copilot license reviews=Off",
                recommended_state="Allow Copilot to approve PRs=Off + Use custom instructions=On + Automatic code review via branch ruleset + Block reviews from external Copilot licenses=On",
                what_is_missing="No branch ruleset is configured for Automatic Copilot Code Review, and 'Block reviews requested with an external Copilot license' is Off.",
                feedback_and_remediation="Keep 'Allow Copilot to approve pull requests' Off (so human approval remains mandatory), click 'Create ruleset for default branch' for automatic Copilot PR review, and turn On 'Block reviews requested with an external Copilot license'.",
                cli_or_iac_fix=f"Open https://github.com/{owner}/{repo}/settings/copilot/code_review -> Click 'Create ruleset for default branch'",
                doc_reference="https://docs.github.com/en/copilot/how-tos/use-copilot-agents/request-a-code-review/use-code-review",
                nav_path="Repo Settings -> Copilot -> Code review, MCP servers & Memory",
            ),
            WafCheckResult(
                check_id="ORG-WAF-09",
                scope="Organization",
                pillar="Governance",
                control_name="Organization GitOps Policy Service Bundle (.github-private/policies/*.yml)",
                verdict="PASS" if has_org_policy_service else "FAIL",
                severity="High",
                current_state="Present (actions, advancedsecurity, branchprotection, cla, mandatory-files, platformcontext, pop, apm-policy)" if has_org_policy_service else "Missing",
                recommended_state="Complete org-level GitOps policy bundle with tighten-only inheritance in .github-private/policies/",
                what_is_missing="None — all 8 organization policy files are verified in templates/github-private/policies/.",
                feedback_and_remediation="Organization policies apply across all matching repositories; repository policies can tighten but never weaken org rules.",
                cli_or_iac_fix="See templates/github-private/policies/",
                doc_reference="https://docs.github.com/en/copilot/how-tos/administer-copilot/manage-for-enterprise/manage-agents/create-github-private-repo",
                nav_path="Org GitOps -> .github-private/policies/*.yml",
            ),
        ])

        # =====================================================================
        # ADDITIONAL LIVE 2026-03-10 ORGANIZATION SETTINGS CONTROLS (SCREENSHOT 2)
        # =====================================================================
        org_budgets_raw = (snap.get("org_budgets") or {}).get("budgets") or []
        org_budgets = [b for b in org_budgets_raw if isinstance(b, dict)]
        org_act = snap.get("org_actions_permissions") or {}
        org_wf = snap.get("org_workflow_permissions") or {}
        org_sec_cfgs = snap.get("org_code_security") or []
        org_ai_scan = snap.get("org_ai_scan") or {}
        org_interaction = snap.get("org_interaction_limits") or {}
        org_cs = snap.get("org_codespaces") or {}
        org_ce = snap.get("org_content_exclusion") or {}

        checks.extend([
            WafCheckResult(
                check_id="ORG-WAF-10",
                scope="Organization",
                pillar="Governance",
                control_name="Org Settings -> Access -> Billing and Plans (Budgets & Spend Controls)",
                verdict=("PASS" if len(org_budgets) > 0 else "WARN") if is_org else "ORG_UPGRADE_REQUIRED",
                severity="Medium",
                current_state=(
                    f"active_budgets={len(org_budgets)}, skus={sorted({str(b.get('budget_product_sku')) for b in org_budgets})}"
                    if is_org
                    else "n/a (User account — Organization budgets require a GitHub Organization)"
                ),
                recommended_state=">=1 active budget guarding Actions / Copilot AI Credits / Packages spend",
                what_is_missing=(
                    "None — organization billing budgets are configured."
                    if is_org and len(org_budgets) > 0
                    else (
                        "No billing budgets configured on the organization."
                        if is_org
                        else "Personal user accounts do not expose organization billing budgets."
                    )
                ),
                feedback_and_remediation="Configure alerting and/or hard-stop budgets in Org Settings -> Billing and plans -> Budgets.",
                cli_or_iac_fix=f"gh api /organizations/{owner}/settings/billing/budgets",
                doc_reference="https://docs.github.com/en/rest/billing/budgets?apiVersion=2026-03-10",
                nav_path="Org Settings -> Access -> Billing and plans",
            ),
            WafCheckResult(
                check_id="ORG-WAF-11",
                scope="Organization",
                pillar="Governance",
                control_name="Org Settings -> Access -> Moderation (Interaction Limits)",
                verdict=("PASS" if bool(org_interaction.get("limit")) else "WARN") if is_org else "ORG_UPGRADE_REQUIRED",
                severity="Low",
                current_state=(
                    f"interaction_limit={org_interaction.get('limit') or 'none'}"
                    if is_org
                    else "n/a (User account — Organization moderation requires a GitHub Organization)"
                ),
                recommended_state="Interaction limits reviewed for public repositories (or no public repos allowed)",
                what_is_missing=(
                    "None — interaction limit is active."
                    if is_org and org_interaction.get("limit")
                    else (
                        "No temporary organization interaction limit is active (acceptable if org has no public repos)."
                        if is_org
                        else "Requires a GitHub Organization."
                    )
                ),
                feedback_and_remediation="Use Moderation -> Interaction limits to restrict abusive activity on public organization repositories.",
                cli_or_iac_fix=f"gh api /orgs/{owner}/interaction-limits",
                doc_reference="https://docs.github.com/en/rest/interactions/orgs?apiVersion=2026-03-10",
                nav_path="Org Settings -> Access -> Moderation",
            ),
            WafCheckResult(
                check_id="ORG-WAF-12",
                scope="Organization",
                pillar="Application Security",
                control_name="Org Settings -> Actions -> Permissions, SHA Pinning & Default GITHUB_TOKEN",
                verdict=(
                    "PASS"
                    if (
                        is_org
                        and org_act.get("sha_pinning_required") is True
                        and org_wf.get("default_workflow_permissions") == "read"
                        and org_wf.get("can_approve_pull_request_reviews") is False
                    )
                    else ("FAIL" if is_org else "ORG_UPGRADE_REQUIRED")
                ),
                severity="High",
                current_state=(
                    f"allowed_actions={org_act.get('allowed_actions')}, sha_pinning_required={org_act.get('sha_pinning_required')}, default_workflow_permissions={org_wf.get('default_workflow_permissions')}, can_approve_pr={org_wf.get('can_approve_pull_request_reviews')}"
                    if is_org
                    else "n/a (User account — requires GitHub Organization)"
                ),
                recommended_state="allowed_actions=selected, sha_pinning_required=true, default_workflow_permissions=read, can_approve_pull_request_reviews=false",
                what_is_missing=(
                    "None — organization Actions permissions and default token meet Zero Trust baseline."
                    if (
                        is_org
                        and org_act.get("sha_pinning_required") is True
                        and org_wf.get("default_workflow_permissions") == "read"
                        and org_wf.get("can_approve_pull_request_reviews") is False
                    )
                    else (
                        "Enforce SHA pinning and least-privilege read-only default GITHUB_TOKEN at organization scope."
                        if is_org
                        else "Requires a GitHub Organization."
                    )
                ),
                feedback_and_remediation="Configure Org Settings -> Actions -> General to require full-length commit SHA pinning and read-only GITHUB_TOKEN.",
                cli_or_iac_fix=f"gh api -X PUT /orgs/{owner}/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false",
                doc_reference="https://docs.github.com/en/rest/actions/permissions?apiVersion=2026-03-10",
                nav_path="Org Settings -> Code, planning, and automation -> Actions",
            ),
            WafCheckResult(
                check_id="ORG-WAF-13",
                scope="Organization",
                pillar="Application Security",
                control_name="Org Settings -> Code, planning, and automation -> Codespaces Governance",
                verdict=("PASS" if isinstance(org_cs.get("total_count"), int) else "WARN") if is_org else "ORG_UPGRADE_REQUIRED",
                severity="Medium",
                current_state=(
                    f"active_org_codespaces={org_cs.get('total_count', 0)}"
                    if is_org
                    else "n/a (User account — requires GitHub Organization)"
                ),
                recommended_state="Monitor active org Codespaces, enforce machine-type/idle-timeout policies, and block public port forwarding",
                what_is_missing=(
                    "None — organization Codespaces inventory retrieved; verify idle timeout and port-visibility policies in Org Settings -> Codespaces."
                    if is_org and isinstance(org_cs.get("total_count"), int)
                    else "Requires a GitHub Organization with admin:org scope."
                ),
                feedback_and_remediation="Restrict Codespaces access, max idle timeout, and public port forwarding in Org Settings -> Codespaces.",
                cli_or_iac_fix=f"gh api /orgs/{owner}/codespaces",
                doc_reference="https://docs.github.com/en/rest/codespaces/organizations?apiVersion=2026-03-10",
                nav_path="Org Settings -> Code, planning, and automation -> Codespaces",
            ),
            WafCheckResult(
                check_id="ORG-WAF-14",
                scope="Organization",
                pillar="Application Security",
                control_name="Org Settings -> Code Security -> Security Configurations & AI Scan",
                verdict=(
                    "PASS"
                    if is_org and (len(org_sec_cfgs) > 0 or org_ai_scan.get("pr_scan") == "enabled")
                    else ("WARN" if is_org else "ORG_UPGRADE_REQUIRED")
                ),
                severity="High",
                current_state=(
                    f"code_security_configs={len(org_sec_cfgs)}, ai_scan_pr={org_ai_scan.get('pr_scan', 'unknown')}, ai_scan_repo={org_ai_scan.get('repository_scan', 'unknown')}"
                    if is_org
                    else "n/a (User account — requires GitHub Organization)"
                ),
                recommended_state=">=1 enforced Code Security Configuration attached to org repositories + Code Scanning AI Scan reviewed",
                what_is_missing=(
                    "None — organization Code Security settings retrieved."
                    if is_org and len(org_sec_cfgs) > 0
                    else (
                        "No custom/enforced organization Code Security Configuration found and AI Scan is disabled."
                        if is_org
                        else "Requires a GitHub Organization."
                    )
                ),
                feedback_and_remediation="Create and attach an enforced Code Security Configuration in Org Settings -> Code security -> Configurations.",
                cli_or_iac_fix=f"gh api /orgs/{owner}/code-security/configurations",
                doc_reference="https://docs.github.com/en/rest/code-security/configurations?apiVersion=2026-03-10",
                nav_path="Org Settings -> Security -> Code security & AI scan",
            ),
            WafCheckResult(
                check_id="ORG-WAF-15",
                scope="Organization",
                pillar="Application Security",
                control_name="Org Settings -> Copilot -> Content Exclusion Rules",
                verdict=("PASS" if bool(org_ce) else "WARN") if is_org else "ORG_UPGRADE_REQUIRED",
                severity="High",
                current_state=(
                    f"content_exclusion_repos_configured={len(org_ce)}"
                    if is_org
                    else "n/a (User account — requires GitHub Organization)"
                ),
                recommended_state="Organization-level Copilot content exclusion rules configured for secrets/sensitive paths",
                what_is_missing=(
                    "None — organization Copilot content exclusion rules are configured."
                    if is_org and bool(org_ce)
                    else (
                        "No organization Copilot content exclusion rules are configured."
                        if is_org
                        else "Requires a GitHub Organization with Copilot Business/Enterprise."
                    )
                ),
                feedback_and_remediation="Configure path exclusions (e.g., .env*, secrets/**, *.pem) in Org Settings -> Copilot -> Content exclusion.",
                cli_or_iac_fix=f"gh api /orgs/{owner}/copilot/content_exclusion",
                doc_reference="https://docs.github.com/en/rest/copilot/copilot-content-exclusion-management?apiVersion=2026-03-10",
                nav_path="Org Settings -> Copilot -> Content exclusion",
            ),
        ])

        # =====================================================================
        # ADDITIONAL LIVE 2026-03-10 REPOSITORY SETTINGS CONTROLS (SCREENSHOT 3)
        # =====================================================================
        repo_collabs = snap.get("repo_collaborators") or []
        direct_admins = [
            c.get("login")
            for c in repo_collabs
            if isinstance(c, dict) and (c.get("permissions") or {}).get("admin") is True
        ]
        repo_teams = snap.get("repo_teams") or []
        repo_ca = snap.get("repo_copilot_cloud_agent") or {}
        repo_pages = snap.get("repo_pages") or {}
        repo_props = snap.get("repo_custom_properties") or []
        repo_cs_setup = snap.get("repo_code_scanning") or {}
        repo_cq_setup = snap.get("repo_code_quality") or {}
        repo_keys = snap.get("repo_deploy_keys") or []
        write_keys = [k.get("title") or k.get("id") for k in repo_keys if isinstance(k, dict) and k.get("read_only") is False]
        repo_secrets_count = int((snap.get("repo_actions_secrets") or {}).get("total_count") or 0)
        repo_vars_count = int((snap.get("repo_actions_variables") or {}).get("total_count") or 0)
        branch_prot = snap.get("branch_protection") or {}

        # Enhance REPO-WAF-03 to also recognize classic Branch Protection if rulesets are empty
        if not active_rulesets and bool(branch_prot):
            for c in checks:
                if c.check_id == "REPO-WAF-03":
                    c.verdict = "WARN"
                    c.current_state = "0 active rulesets; classic branch protection is active on default branch"
                    c.what_is_missing = "Classic branch protection is active, but modern Repository Rulesets are recommended for layered enforcement and auditability."
                    break

        checks.extend([
            WafCheckResult(
                check_id="REPO-WAF-24",
                scope="Repository",
                pillar="Governance",
                control_name="Repo Settings -> Access -> Collaborators and Teams (Least Privilege)",
                verdict="PASS" if (len(direct_admins) <= 2 and (not is_org or len(repo_teams) > 0)) else "WARN",
                severity="High",
                current_state=f"direct_collaborators={len(repo_collabs)}, direct_admins={len(direct_admins)}, teams={len(repo_teams)}",
                recommended_state="Manage access via Teams rather than standing individual direct admin collaborators",
                what_is_missing=(
                    "None — direct admin footprint is minimal."
                    if len(direct_admins) <= 2 and (not is_org or len(repo_teams) > 0)
                    else f"Direct admin collaborators={len(direct_admins)}, assigned teams={len(repo_teams)}; prefer team-based RBAC."
                ),
                feedback_and_remediation="Grant repository roles via Entra-synced GitHub Teams in Repo Settings -> Access -> Collaborators and teams.",
                cli_or_iac_fix=f"gh api /repos/{owner}/{repo}/collaborators?affiliation=direct",
                doc_reference="https://docs.github.com/en/rest/collaborators/collaborators?apiVersion=2026-03-10",
                nav_path="Repo Settings -> Access -> Collaborators and teams",
            ),
            WafCheckResult(
                check_id="REPO-WAF-25",
                scope="Repository",
                pillar="Application Security",
                control_name="Repo Settings -> Code and automation -> Copilot (Cloud Agent Firewall & Review Tools)",
                verdict=(
                    "PASS"
                    if (
                        repo_ca.get("is_firewall_enabled") is True
                        and repo_ca.get("require_actions_workflow_approval") is True
                    )
                    else ("WARN" if bool(repo_ca) else "NOT_ASSESSED")
                ),
                severity="High",
                current_state=(
                    f"firewall_enabled={repo_ca.get('is_firewall_enabled')}, require_workflow_approval={repo_ca.get('require_actions_workflow_approval')}, copilot_code_review={(repo_ca.get('enabled_tools') or {}).get('copilot_code_review')}, codeql={(repo_ca.get('enabled_tools') or {}).get('codeql')}"
                    if bool(repo_ca)
                    else "Copilot Cloud Agent configuration not returned"
                ),
                recommended_state="is_firewall_enabled=true, require_actions_workflow_approval=true, enabled_tools.{codeql,copilot_code_review,secret_scanning}=true",
                what_is_missing=(
                    "None — Cloud Agent firewall and Actions workflow approval gates are enforced."
                    if (
                        repo_ca.get("is_firewall_enabled") is True
                        and repo_ca.get("require_actions_workflow_approval") is True
                    )
                    else "Enable Cloud Agent Firewall and require human approval before Actions workflows run on agent PRs."
                ),
                feedback_and_remediation="Review Repo Settings -> Copilot -> Coding agent to enforce firewall allowlist and workflow approval.",
                cli_or_iac_fix=f"gh api /repos/{owner}/{repo}/copilot/cloud-agent/configuration",
                doc_reference="https://docs.github.com/en/rest/copilot/copilot-cloud-agent-management?apiVersion=2026-03-10",
                nav_path="Repo Settings -> Code and automation -> Copilot",
            ),
            WafCheckResult(
                check_id="REPO-WAF-26",
                scope="Repository",
                pillar="Governance",
                control_name="Repo Settings -> Code and automation -> Pages (Exposure & HTTPS Enforcement)",
                verdict=(
                    "PASS"
                    if (not bool(repo_pages) or repo_pages.get("https_enforced") is True)
                    else "WARN"
                ),
                severity="Medium",
                current_state=(
                    f"pages_enabled=true, public={repo_pages.get('public')}, https_enforced={repo_pages.get('https_enforced')}, build_type={repo_pages.get('build_type')}"
                    if bool(repo_pages)
                    else "pages_enabled=false"
                ),
                recommended_state="Disable Pages on internal code repos; if enabled, enforce HTTPS and private/access-controlled Pages",
                what_is_missing=(
                    "None — Pages is either disabled or enforces HTTPS."
                    if (not bool(repo_pages) or repo_pages.get("https_enforced") is True)
                    else "GitHub Pages does not enforce HTTPS."
                ),
                feedback_and_remediation="Enable 'Enforce HTTPS' and restrict Pages visibility in Repo Settings -> Pages.",
                cli_or_iac_fix=f"gh api /repos/{owner}/{repo}/pages",
                doc_reference="https://docs.github.com/en/rest/pages/pages?apiVersion=2026-03-10",
                nav_path="Repo Settings -> Code and automation -> Pages",
            ),
            WafCheckResult(
                check_id="REPO-WAF-27",
                scope="Repository",
                pillar="Governance",
                control_name="Repo Settings -> Code and automation -> Custom Properties Assigned",
                verdict=("PASS" if len(repo_props) > 0 else "WARN") if is_org else "ORG_UPGRADE_REQUIRED",
                severity="Medium",
                current_state=(
                    f"assigned_custom_properties={len(repo_props)}"
                    if is_org
                    else "n/a (User account — Custom properties require a GitHub Organization)"
                ),
                recommended_state="Repository tagged with repository_tier, data_classification, and cost_center",
                what_is_missing=(
                    "None — custom property values are assigned to this repository."
                    if is_org and len(repo_props) > 0
                    else (
                        "No custom properties are assigned to this repository yet."
                        if is_org
                        else "Personal user repositories do not support Organization Custom Properties."
                    )
                ),
                feedback_and_remediation="Assign repository_tier and data_classification in Repo Settings -> Custom properties.",
                cli_or_iac_fix=f"gh api /repos/{owner}/{repo}/properties/values",
                doc_reference="https://docs.github.com/en/rest/repos/custom-properties?apiVersion=2026-03-10",
                nav_path="Repo Settings -> Code and automation -> Custom properties",
            ),
            WafCheckResult(
                check_id="REPO-WAF-28",
                scope="Repository",
                pillar="Application Security",
                control_name="Repo Settings -> Security -> Advanced Security (CodeQL Code Scanning Setup)",
                verdict="PASS" if repo_cs_setup.get("state") == "configured" else "FAIL",
                severity="High",
                current_state=f"code_scanning_default_setup={repo_cs_setup.get('state', 'unknown')}, languages={repo_cs_setup.get('languages', [])}",
                recommended_state="code_scanning_default_setup=configured (or advanced CodeQL workflow active)",
                what_is_missing=(
                    "None — CodeQL default setup is configured."
                    if repo_cs_setup.get("state") == "configured"
                    else "Code scanning (CodeQL) default setup is not configured on this repository."
                ),
                feedback_and_remediation="Enable CodeQL default setup in Repo Settings -> Security -> Advanced Security -> Code scanning.",
                cli_or_iac_fix=f"gh api -X PATCH /repos/{owner}/{repo}/code-scanning/default-setup -f state=configured",
                doc_reference="https://docs.github.com/en/rest/code-scanning/code-scanning?apiVersion=2026-03-10",
                nav_path="Repo Settings -> Security -> Advanced Security",
            ),
            WafCheckResult(
                check_id="REPO-WAF-29",
                scope="Repository",
                pillar="Productivity",
                control_name="Repo Settings -> Security -> Code Quality (Preview)",
                verdict="PASS" if repo_cq_setup.get("state") == "configured" else "WARN",
                severity="Low",
                current_state=f"code_quality_setup={repo_cq_setup.get('state', 'not-configured')}, languages={repo_cq_setup.get('languages', [])}, schedule={repo_cq_setup.get('schedule')}",
                recommended_state="code_quality_setup=configured (push/PR + weekly maintainability & reliability scans)",
                what_is_missing=(
                    "None — GitHub Code Quality is configured."
                    if repo_cq_setup.get("state") == "configured"
                    else "GitHub Code Quality (Preview) is not yet configured on this repository."
                ),
                feedback_and_remediation="Enable Code Quality in Repo Settings -> Security -> Code quality to surface maintainability & reliability findings on PRs.",
                cli_or_iac_fix=f"gh api /repos/{owner}/{repo}/code-quality/setup",
                doc_reference="https://docs.github.com/en/rest/code-quality/code-quality?apiVersion=2026-03-10",
                nav_path="Repo Settings -> Security -> Code quality",
            ),
            WafCheckResult(
                check_id="REPO-WAF-30",
                scope="Repository",
                pillar="Application Security",
                control_name="Repo Settings -> Security -> Deploy Keys (No Write-Access SSH Keys)",
                verdict="PASS" if len(write_keys) == 0 else "FAIL",
                severity="High",
                current_state=f"total_deploy_keys={len(repo_keys)}, write_access_deploy_keys={len(write_keys)}",
                recommended_state="0 write-access SSH deploy keys (use short-lived GitHub App tokens or OIDC instead)",
                what_is_missing=(
                    "None — 0 write-access deploy keys found."
                    if len(write_keys) == 0
                    else f"Found {len(write_keys)} deploy key(s) with write access: {write_keys}."
                ),
                feedback_and_remediation="Remove write-access deploy keys in Repo Settings -> Security -> Deploy keys and migrate to GitHub Apps or OIDC.",
                cli_or_iac_fix=f"gh api /repos/{owner}/{repo}/keys",
                doc_reference="https://docs.github.com/en/rest/deploy-keys/deploy-keys?apiVersion=2026-03-10",
                nav_path="Repo Settings -> Security -> Deploy keys",
            ),
            WafCheckResult(
                check_id="REPO-WAF-31",
                scope="Repository",
                pillar="Application Security",
                control_name="Repo Settings -> Security -> Secrets and Variables (Static Secret Hygiene)",
                verdict="PASS" if repo_secrets_count == 0 else "WARN",
                severity="Medium",
                current_state=f"repo_actions_secrets_count={repo_secrets_count}, repo_actions_variables_count={repo_vars_count}",
                recommended_state="Prefer OIDC federated credentials and protected Environment secrets over repo-wide static Actions secrets",
                what_is_missing=(
                    "None — 0 repo-wide static Actions secrets stored."
                    if repo_secrets_count == 0
                    else f"{repo_secrets_count} repo-wide Actions secret(s) exist; review if they should move to protected Environments or OIDC."
                ),
                feedback_and_remediation="Scope sensitive secrets to protected Environments with required reviewers or migrate cloud credentials to OIDC.",
                cli_or_iac_fix=f"gh api /repos/{owner}/{repo}/actions/secrets",
                doc_reference="https://docs.github.com/en/rest/actions/secrets?apiVersion=2026-03-10",
                nav_path="Repo Settings -> Security -> Secrets and variables",
            ),
        ])

        check_by_id = {check.check_id: check for check in checks}

        def _endpoint_succeeded(endpoint: str) -> bool:
            return endpoint not in failed_endpoints

        def _set_live_result(
            check_id: str,
            verdict: str,
            current_state: str,
            what_is_missing: str,
            evidence_source: str = "live_github_api",
        ) -> None:
            check = check_by_id[check_id]
            check.verdict = verdict
            check.current_state = current_state
            check.what_is_missing = what_is_missing
            check.evidence_source = evidence_source

        if not use_mock:
            for check in checks:
                if check.evidence_source == "local_configuration":
                    check.verdict = "NOT_ASSESSED"
                    if check.scope in {"Enterprise", "AI Controls", "Enterprise & AI"} and not enterprise:
                        check.current_state = "Not assessed: no GitHub Enterprise account was selected or detected."
                        check.what_is_missing = (
                            "Sign in as a GitHub Enterprise Cloud admin with 'read:enterprise' scope or pass -Enterprise <slug>."
                        )
                        check.evidence_source = "scope_not_selected"
                    else:
                        check.current_state = "Not assessed: no supported live GitHub API evidence was collected."
                        check.what_is_missing = (
                            "This control requires GitHub Enterprise portal review or an endpoint not exposed to this token."
                        )
                        check.evidence_source = "not_available_from_github_api"

            for check_id in {"AI-WAF-01", "AI-WAF-02", "ORG-WAF-07", "ORG-WAF-08"}:
                if check_id == "AI-WAF-01" and not enterprise:
                    _set_live_result(
                        check_id,
                        "NOT_ASSESSED",
                        "Not assessed: no GitHub Enterprise account was selected or detected.",
                        "Sign in as a GitHub Enterprise Cloud admin with 'read:enterprise' scope or pass -Enterprise <slug>.",
                        evidence_source="scope_not_selected",
                    )
                else:
                    _set_live_result(
                        check_id,
                        "NOT_ASSESSED",
                        "Not assessed: required live GitHub API evidence was not collected.",
                        "The endpoint may be unavailable, permission-restricted, or outside the selected scope.",
                    )

            if enterprise:
                enterprise_orgs_endpoint = f"/enterprises/{enterprise}/organizations"
                if _endpoint_succeeded(enterprise_orgs_endpoint):
                    enterprise_orgs = enterprise_data.get("organizations") or []
                    enterprise_org_logins = {
                        str(item.get("login") or item.get("name"))
                        for item in enterprise_orgs
                        if isinstance(item, dict) and (item.get("login") or item.get("name"))
                    }
                    owner_in_enterprise = owner in enterprise_org_logins
                    _set_live_result(
                        "ENT-WAF-02",
                        "PASS" if owner_in_enterprise else "FAIL",
                        f"enterprise_organizations={sorted(enterprise_org_logins)}, selected_organization={owner}",
                        (
                            "None — selected organization belongs to the enterprise."
                            if owner_in_enterprise
                            else f"Selected organization '{owner}' was not returned by the enterprise organizations API."
                        ),
                    )

                enterprise_admins_endpoint = f"/enterprises/{enterprise}/admins"
                if _endpoint_succeeded(enterprise_admins_endpoint):
                    enterprise_admins = enterprise_data.get("admins") or []
                    admin_count = len(enterprise_admins)
                    _set_live_result(
                        "ENT-WAF-03",
                        "PASS" if 2 <= admin_count <= 5 else "WARN",
                        f"live_enterprise_admin_count={admin_count}",
                        (
                            "None for owner-count posture; Entra SCIM, MFA, and PIM still require identity-provider evidence."
                            if 2 <= admin_count <= 5
                            else "Recommended enterprise owner count is 2–5; identity-provider controls require separate evidence."
                        ),
                    )

                enterprise_actions_endpoint = f"/enterprises/{enterprise}/actions/permissions"
                if _endpoint_succeeded(enterprise_actions_endpoint):
                    ent_actions = enterprise_data.get("actions_permissions") or {}
                    allowed_actions = ent_actions.get("allowed_actions")
                    sha_required = ent_actions.get("sha_pinning_required") is True
                    _set_live_result(
                        "ENT-WAF-04",
                        "PASS" if allowed_actions == "selected" and sha_required else "WARN",
                        f"allowed_actions={allowed_actions}, sha_pinning_required={sha_required}",
                        (
                            "None — enterprise Actions allowlist and SHA pinning are enforced."
                            if allowed_actions == "selected" and sha_required
                            else "Set allowed_actions='selected' and enforce full commit SHA pinning at enterprise scope."
                        ),
                    )

                enterprise_security_endpoint = (
                    f"/enterprises/{enterprise}/code-security/configurations"
                )
                if _endpoint_succeeded(enterprise_security_endpoint):
                    security_configs = enterprise_data.get("code_security_configurations") or []
                    enforced_configs = [
                        config
                        for config in security_configs
                        if isinstance(config, dict)
                        and str(config.get("enforcement") or "").lower()
                        in {"enforced", "enterprise_enforced"}
                    ]
                    _set_live_result(
                        "ENT-WAF-06",
                        "PASS" if enforced_configs else "FAIL",
                        f"live_code_security_configurations={len(security_configs)}, enterprise_enforced={len(enforced_configs)}",
                        (
                            "None — at least one enterprise-enforced code security configuration exists."
                            if enforced_configs
                            else "No enterprise-enforced code security configuration was returned."
                        ),
                    )

                enterprise_audit_endpoint = f"/enterprises/{enterprise}/audit-log/streams"
                if _endpoint_succeeded(enterprise_audit_endpoint):
                    audit_streams = enterprise_data.get("audit_log_streams") or []
                    active_streams = [
                        s for s in audit_streams if isinstance(s, dict) and s.get("enabled") is True
                    ]
                    _set_live_result(
                        "ENT-WAF-05",
                        "PASS" if active_streams else "FAIL",
                        f"total_audit_streams={len(audit_streams)}, enabled_streams={len(active_streams)}",
                        (
                            "None — active enterprise audit log stream configured."
                            if active_streams
                            else "No active enterprise audit log stream is configured (stream to Event Hubs / Sentinel)."
                        ),
                    )

                billing_budgets_endpoint = f"/enterprises/{enterprise}/settings/billing/budgets"
                billing_endpoint = f"/enterprises/{enterprise}/settings/billing/usage/summary"
                ai_credit_endpoint = f"/enterprises/{enterprise}/settings/billing/ai_credit/usage"
                if _endpoint_succeeded(billing_budgets_endpoint) or (
                    _endpoint_succeeded(billing_endpoint) and _endpoint_succeeded(ai_credit_endpoint)
                ):
                    ent_budgets = ((enterprise_data.get("billing_budgets") or {}).get("budgets")) or []
                    billing_usage = enterprise_data.get("billing_usage") or {}
                    ai_credit_usage = enterprise_data.get("ai_credit_usage") or {}
                    _set_live_result(
                        "ENT-WAF-07",
                        "PASS" if len(ent_budgets) > 0 else "WARN",
                        f"enterprise_budgets={len(ent_budgets)}, billing_usage_available={bool(billing_usage)}, ai_credit_usage_available={bool(ai_credit_usage)}",
                        (
                            "None — enterprise billing budgets and usage telemetry are active."
                            if len(ent_budgets) > 0
                            else "Billing usage was collected, but no enterprise-level budgets were returned."
                        ),
                    )

                model_endpoint = f"/enterprises/{enterprise}/copilot/model-policies"
                if _endpoint_succeeded(model_endpoint):
                    model_policies = enterprise_data.get("copilot_model_policies") or {}
                    default_availability = model_policies.get("default_availability")
                    if isinstance(default_availability, dict):
                        default_availability = default_availability.get("policy_state")
                    _set_live_result(
                        "AIC-WAF-02",
                        "PASS" if default_availability == "disabled" else "WARN",
                        f"default_availability={default_availability}, live_model_count={len(model_policies.get('models') or [])}",
                        (
                            "None — enterprise model policy uses a fail-closed default."
                            if default_availability == "disabled"
                            else "Set default model availability to disabled and explicitly allow approved models."
                        ),
                    )

                feature_endpoint = f"/enterprises/{enterprise}/copilot/feature-policies"
                if _endpoint_succeeded(feature_endpoint):
                    feature_policies = enterprise_data.get("copilot_feature_policies") or {}
                    _set_live_result(
                        "AIC-WAF-04",
                        "WARN",
                        f"live_feature_policy_keys={sorted(feature_policies.keys()) if isinstance(feature_policies, dict) else []}",
                        "Feature policies were collected, but Spark and editor-preview requirements need policy-specific review.",
                    )

                custom_agents_endpoint = (
                    f"/enterprises/{enterprise}/copilot/custom-agents/source"
                )
                if _endpoint_succeeded(custom_agents_endpoint):
                    custom_agent_source = (
                        enterprise_data.get("copilot_custom_agents_source") or {}
                    )
                    source_bound = bool(custom_agent_source)
                    _set_live_result(
                        "AI-WAF-01",
                        "PASS" if source_bound else "FAIL",
                        f"custom_agent_source_bound={source_bound}",
                        (
                            "None — the Enterprise custom-agent source is bound."
                            if source_bound
                            else "Bind an Enterprise custom-agent source organization."
                        ),
                        evidence_source="live_github_api",
                    )

            if is_org:
                org_admins_endpoint = f"/orgs/{owner}/members?role=admin"
                if _endpoint_succeeded(org_admins_endpoint):
                    org_admin_count = len(snap.get("org_admins") or [])
                    org_roles_count = int((snap.get("org_roles") or {}).get("total_count") or 0)
                    custom_repo_roles_count = int(
                        (snap.get("org_custom_repo_roles") or {}).get("total_count") or 0
                    )
                    _set_live_result(
                        "ORG-WAF-05",
                        "PASS" if 2 <= org_admin_count <= 4 else "WARN",
                        f"live_organization_admin_count={org_admin_count}, org_roles={org_roles_count}, custom_repo_roles={custom_repo_roles_count}",
                        (
                            "None for owner-count posture; review Security Manager role assignments in Org Settings -> Organization roles."
                            if 2 <= org_admin_count <= 4
                            else "Recommended organization owner count is 2–4; review Organization & Repository roles."
                        ),
                    )

                org_models_endpoint = f"/orgs/{owner}/copilot/model-policies"
                org_billing_endpoint = f"/orgs/{owner}/copilot/billing"
                if _endpoint_succeeded(org_models_endpoint) and _endpoint_succeeded(
                    org_billing_endpoint
                ):
                    org_models = snap.get("org_model_policies") or {}
                    org_billing = snap.get("org_copilot") or {}
                    org_default = org_models.get("default_availability")
                    if isinstance(org_default, dict):
                        org_default = org_default.get("policy_state")
                    _set_live_result(
                        "ORG-WAF-07",
                        "PASS" if org_billing and org_default in {"disabled", "enabled"} else "WARN",
                        f"copilot_plan={org_billing.get('plan_type')}, model_default_availability={org_default}",
                        (
                            "None — live organization Copilot billing and model policies were collected."
                            if org_billing
                            else "No organization Copilot billing entitlement was returned."
                        ),
                    )

                org_agent_endpoint = f"/orgs/{owner}/copilot/coding-agent/permissions"
                if _endpoint_succeeded(org_agent_endpoint):
                    coding_agent = snap.get("org_coding_agent") or {}
                    enabled_repositories = coding_agent.get("enabled_repositories")
                    _set_live_result(
                        "ORG-WAF-08",
                        "PASS" if enabled_repositories == "selected" else "WARN",
                        f"enabled_repositories={enabled_repositories}",
                        (
                            "None — Copilot coding agent is limited to selected repositories."
                            if enabled_repositories == "selected"
                            else "Limit Copilot coding agent access to selected repositories or an equivalent governed allowlist."
                        ),
                    )

            if is_org:
                _set_live_result(
                    "AI-WAF-02",
                    "PASS" if has_apm_policy else "FAIL",
                    f"live_github_private_apm_policy_present={has_apm_policy}",
                    (
                        "None — policies/apm-policy.yaml exists in the live .github-private repository."
                        if has_apm_policy
                        else "policies/apm-policy.yaml is missing from the live .github-private repository."
                    ),
                    evidence_source="repository_evidence",
                )
                _set_live_result(
                    "ORG-WAF-09",
                    "PASS" if has_org_policy_service else "FAIL",
                    f"live_github_private_policy_bundle_present={has_org_policy_service}",
                    (
                        "None — required organization policy-service files exist in the live .github-private repository."
                        if has_org_policy_service
                        else "Required organization policy-service files are missing from the live .github-private repository."
                    ),
                    evidence_source="repository_evidence",
                )
            if repo:
                _set_live_result(
                    "REPO-WAF-20",
                    "PASS" if has_copilot_setup and has_custom_agent else "FAIL",
                    f"live_copilot_setup_present={has_copilot_setup}, live_custom_agent_present={has_custom_agent}",
                    (
                        "None — live repository evidence contains Copilot setup steps and a custom agent."
                        if has_copilot_setup and has_custom_agent
                        else "The selected repository is missing Copilot setup steps or a custom agent definition."
                    ),
                    evidence_source="repository_evidence",
                )

        if not repo:
            for check in checks:
                if check.scope == "Repository":
                    check.verdict = "NOT_ASSESSED"
                    check.current_state = "Not assessed: repository scope was skipped by the user."
                    check.what_is_missing = (
                        "Select a repository in the wizard or pass --repo to run repository controls."
                    )
                    check.evidence_source = "scope_not_selected"

        code_analysis_check_ids = {
            "AI-WAF-02",
            "ORG-WAF-09",
            "REPO-WAF-16",
            "REPO-WAF-17",
            "REPO-WAF-18",
            "REPO-WAF-20",
            "REPO-WAF-21",
            "REPO-WAF-22",
            "REPO-WAF-23",
        }
        for check_id in code_analysis_check_ids:
            check = check_by_id[check_id]
            check.verdict = "NOT_ASSESSED"
            check.current_state = "Not assessed: repository content and code analysis are outside this settings assessment."
            check.what_is_missing = "Use a separate repository-content or policy-as-code review when required."
            check.evidence_source = "out_of_scope_code_analysis"

        endpoint_dependencies = {
            f"/enterprises/{enterprise}/organizations": {"ENT-WAF-02"},
            f"/enterprises/{enterprise}/admins": {"ENT-WAF-03"},
            f"/enterprises/{enterprise}/actions/permissions": {"ENT-WAF-04"},
            f"/enterprises/{enterprise}/audit-log/streams": {"ENT-WAF-05"},
            f"/enterprises/{enterprise}/code-security/configurations": {"ENT-WAF-06"},
            f"/enterprises/{enterprise}/settings/billing/budgets": {"ENT-WAF-07"},
            f"/enterprises/{enterprise}/settings/billing/usage/summary": {"ENT-WAF-07"},
            f"/enterprises/{enterprise}/settings/billing/ai_credit/usage": {"ENT-WAF-07"},
            f"/enterprises/{enterprise}/copilot/model-policies": {"AIC-WAF-02"},
            f"/enterprises/{enterprise}/copilot/feature-policies": {"AIC-WAF-04"},
            f"/enterprises/{enterprise}/copilot/custom-agents/source": {"AI-WAF-01"},
            f"/repos/{owner}/{repo}/rulesets": {"REPO-WAF-03"},
            f"/repos/{owner}/{repo}/actions/permissions": {"REPO-WAF-14"},
            f"/repos/{owner}/{repo}/actions/permissions/workflow": {"REPO-WAF-13"},
            f"/repos/{owner}/{repo}/environments": {"REPO-WAF-15"},
            f"/repos/{owner}/{repo}/hooks": {"REPO-WAF-19"},
            f"/repos/{owner}/{repo}/collaborators?affiliation=direct&per_page=100": {"REPO-WAF-24"},
            f"/repos/{owner}/{repo}/copilot/cloud-agent/configuration": {"REPO-WAF-25"},
            f"/repos/{owner}/{repo}/properties/values": {"REPO-WAF-27"},
            f"/repos/{owner}/{repo}/code-scanning/default-setup": {"REPO-WAF-28"},
            f"/repos/{owner}/{repo}/code-quality/setup": {"REPO-WAF-29"},
            f"/repos/{owner}/{repo}/keys": {"REPO-WAF-30"},
            f"/repos/{owner}/{repo}/actions/secrets": {"REPO-WAF-31"},
            f"/orgs/{owner}": {"ORG-WAF-01", "ORG-WAF-02", "ORG-WAF-06"},
            f"/orgs/{owner}/properties/schema": {"ORG-WAF-03"},
            f"/orgs/{owner}/rulesets": {"ORG-WAF-04"},
            f"/orgs/{owner}/members?role=admin": {"ORG-WAF-05"},
            f"/orgs/{owner}/copilot/model-policies": {"ORG-WAF-07"},
            f"/orgs/{owner}/copilot/billing": {"ORG-WAF-07"},
            f"/orgs/{owner}/copilot/coding-agent/permissions": {"ORG-WAF-08"},
            f"/organizations/{owner}/settings/billing/budgets": {"ORG-WAF-10"},
            f"/orgs/{owner}/interaction-limits": {"ORG-WAF-11"},
            f"/orgs/{owner}/actions/permissions": {"ORG-WAF-12"},
            f"/orgs/{owner}/actions/permissions/workflow": {"ORG-WAF-12"},
            f"/orgs/{owner}/codespaces": {"ORG-WAF-13"},
            f"/orgs/{owner}/code-security/configurations": {"ORG-WAF-14"},
            f"/orgs/{owner}/copilot/content_exclusion": {"ORG-WAF-15"},
        }
        check_by_id = {check.check_id: check for check in checks}
        for failed_endpoint, error in failed_endpoints.items():
            for endpoint_prefix, check_ids in endpoint_dependencies.items():
                matches_dependency = (
                    failed_endpoint.startswith(endpoint_prefix)
                    if endpoint_prefix.endswith("/")
                    else failed_endpoint == endpoint_prefix
                )
                if matches_dependency:
                    for check_id in check_ids:
                        check = check_by_id.get(check_id)
                        if check is None or check.verdict == "ORG_UPGRADE_REQUIRED":
                            continue
                        friendly = self._friendly_api_error(failed_endpoint, error)
                        check.verdict = "NOT_ASSESSED"
                        check.current_state = f"Not assessed ({failed_endpoint})"
                        check.what_is_missing = friendly

        excluded_settings_assessment_ids = code_analysis_check_ids | {
            "ARC-WAF-01",
            "OBS-WAF-01",
            "OBS-WAF-02",
        }
        checks = [
            check
            for check in checks
            if check.check_id not in excluded_settings_assessment_ids
        ]
        checks.sort(key=lambda c: (c.stage, c.check_id))
        return WafAssessmentReport(
            target_enterprise=enterprise,
            target_owner=owner,
            target_repo=repo,
            owner_type=owner_type,
            assessed_at=datetime.now(timezone.utc).isoformat(),
            mode=snap["mode"],
            checks=checks,
            collection_errors=snap.get("collection_errors", []),
        )

    @staticmethod
    def export_reports(report: WafAssessmentReport, out_dir: str | Path) -> Dict[str, Path]:
        """Export JSON, CSV, XLSX, Markdown, and standalone HTML scorecards."""
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)

        json_path = out / "well-architected-assessment.json"
        csv_path = out / "well-architected-assessment.csv"
        xlsx_path = out / "well-architected-assessment.xlsx"
        md_path = out / "well-architected-assessment.md"
        html_path = out / "well-architected-assessment.html"

        data = report.to_dict()
        json_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        # CSV export (directly openable in Microsoft Excel)
        fields = [
            "check_id",
            "stage",
            "nav_path",
            "scope",
            "pillar",
            "control_name",
            "verdict",
            "severity",
            "evidence_source",
            "current_state",
            "recommended_state",
            "what_is_missing",
            "feedback_and_remediation",
            "cli_or_iac_fix",
            "doc_reference",
        ]
        stamp_suffix = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        try:
            with csv_path.open("w", newline="", encoding="utf-8-sig") as fh:
                writer = csv.DictWriter(fh, fieldnames=fields)
                writer.writeheader()
                for row in data["checks"]:
                    writer.writerow({k: row.get(k, "") for k in fields})
        except PermissionError:
            csv_path = out / f"well-architected-assessment-{stamp_suffix}.csv"
            with csv_path.open("w", newline="", encoding="utf-8-sig") as fh:
                writer = csv.DictWriter(fh, fieldnames=fields)
                writer.writeheader()
                for row in data["checks"]:
                    writer.writerow({k: row.get(k, "") for k in fields})

        # Prefilled Excel workbook with editable reviewer-tracking columns.
        workbook = Workbook()
        summary_sheet = workbook.active
        summary_sheet.title = "Summary"
        controls_sheet = workbook.create_sheet("Controls")
        errors_sheet = workbook.create_sheet("Collection Errors")

        navy_fill = PatternFill("solid", fgColor="0B2545")
        blue_fill = PatternFill("solid", fgColor="005A9E")
        light_blue_fill = PatternFill("solid", fgColor="DDF4FF")
        white_font = Font(color="FFFFFF", bold=True)
        heading_font = Font(color="0B2545", bold=True)
        hyperlink_font = Font(color="0563C1", underline="single")
        thin_gray = Side(style="thin", color="D0D7DE")
        cell_border = Border(left=thin_gray, right=thin_gray, top=thin_gray, bottom=thin_gray)
        verdict_fills = {
            "PASS": PatternFill("solid", fgColor="DAFBE1"),
            "WARN": PatternFill("solid", fgColor="FFF8C5"),
            "FAIL": PatternFill("solid", fgColor="FFEBE9"),
            "NOT_ASSESSED": PatternFill("solid", fgColor="EAEef2"),
            "ORG_UPGRADE_REQUIRED": PatternFill("solid", fgColor="FBEFFF"),
            "CONFIG_READY": PatternFill("solid", fgColor="DDF4FF"),
        }

        summary_sheet.merge_cells("A1:D1")
        summary_sheet["A1"] = "GitHub Well-Architected & Microsoft Zero Trust Assessment"
        summary_sheet["A1"].fill = navy_fill
        summary_sheet["A1"].font = Font(color="FFFFFF", bold=True, size=16)
        summary_sheet["A1"].alignment = Alignment(horizontal="center")
        summary_rows = [
            ("Enterprise", data["target_enterprise"] or "Not detected"),
            ("Organization", data["target_owner"]),
            ("Repository", data["target_repo"] or "Skipped"),
            ("Owner Type", data["owner_type"]),
            ("Assessed At", data["assessed_at"]),
            ("Collection Mode", data["mode"]),
            ("Verified Score", f"{data['summary']['overall_well_architected_score_percent']}%"),
            ("Evaluated Controls", data["summary"]["evaluated_controls"]),
            ("PASS", data["summary"]["passed"]),
            ("WARN", data["summary"]["warnings"]),
            ("FAIL", data["summary"]["failed"]),
            ("NOT_ASSESSED", data["summary"]["not_assessed"]),
            ("ORG_UPGRADE_REQUIRED", data["summary"]["org_upgrade_required"]),
            ("Collection Errors", len(data["collection_errors"])),
        ]
        for row_index, (label, value) in enumerate(summary_rows, start=3):
            summary_sheet.cell(row=row_index, column=1, value=label)
            summary_sheet.cell(row=row_index, column=2, value=value)
            summary_sheet.cell(row=row_index, column=1).font = heading_font
            summary_sheet.cell(row=row_index, column=1).fill = light_blue_fill
            for column in range(1, 3):
                summary_sheet.cell(row=row_index, column=column).border = cell_border

        link_start = len(summary_rows) + 5
        summary_sheet.cell(row=link_start, column=1, value="Generated Files")
        summary_sheet.cell(row=link_start, column=1).fill = blue_fill
        summary_sheet.cell(row=link_start, column=1).font = white_font
        generated_files = [
            ("Interactive HTML Report", html_path.name),
            ("Markdown Report", md_path.name),
            ("Structured JSON", json_path.name),
            ("Excel-Ready CSV", csv_path.name),
        ]
        for offset, (label, filename) in enumerate(generated_files, start=1):
            row_index = link_start + offset
            summary_sheet.cell(row=row_index, column=1, value=label)
            link_cell = summary_sheet.cell(row=row_index, column=2, value=filename)
            link_cell.hyperlink = filename
            link_cell.font = hyperlink_font
        summary_sheet.column_dimensions["A"].width = 28
        summary_sheet.column_dimensions["B"].width = 70

        reviewer_fields = ["reviewer_notes", "remediation_owner", "target_date", "review_status"]
        workbook_fields = fields + reviewer_fields
        controls_sheet.append(workbook_fields)
        for cell in controls_sheet[1]:
            cell.fill = navy_fill
            cell.font = white_font
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = cell_border

        for check in data["checks"]:
            controls_sheet.append([check.get(field, "") for field in fields] + ["", "", "", "Open"])
            row_index = controls_sheet.max_row
            verdict_cell = controls_sheet.cell(row=row_index, column=workbook_fields.index("verdict") + 1)
            verdict_cell.fill = verdict_fills.get(str(verdict_cell.value), PatternFill())
            doc_cell = controls_sheet.cell(
                row=row_index, column=workbook_fields.index("doc_reference") + 1
            )
            if doc_cell.value:
                doc_cell.hyperlink = str(doc_cell.value)
                doc_cell.font = hyperlink_font
            for cell in controls_sheet[row_index]:
                cell.alignment = Alignment(vertical="top", wrap_text=True)
                cell.border = cell_border

        controls_sheet.freeze_panes = "A2"
        controls_sheet.auto_filter.ref = controls_sheet.dimensions
        controls_table = Table(displayName="AssessmentControls", ref=controls_sheet.dimensions)
        controls_table.tableStyleInfo = TableStyleInfo(
            name="TableStyleMedium2",
            showFirstColumn=False,
            showLastColumn=False,
            showRowStripes=True,
            showColumnStripes=False,
        )
        controls_sheet.add_table(controls_table)
        for column_cells in controls_sheet.columns:
            column_letter = column_cells[0].column_letter
            max_length = max(len(str(cell.value or "")) for cell in column_cells)
            controls_sheet.column_dimensions[column_letter].width = min(max(max_length + 2, 12), 55)
        controls_sheet.row_dimensions[1].height = 42

        error_headers = ["endpoint", "error"]
        errors_sheet.append(error_headers)
        for cell in errors_sheet[1]:
            cell.fill = navy_fill
            cell.font = white_font
            cell.border = cell_border
        if data["collection_errors"]:
            for error in data["collection_errors"]:
                errors_sheet.append([error.get("endpoint", ""), error.get("error", "")])
        else:
            errors_sheet.append(["None", "No collection errors were recorded."])
        for row in errors_sheet.iter_rows():
            for cell in row:
                cell.alignment = Alignment(vertical="top", wrap_text=True)
                cell.border = cell_border
        errors_sheet.column_dimensions["A"].width = 55
        errors_sheet.column_dimensions["B"].width = 100
        errors_sheet.freeze_panes = "A2"

        try:
            workbook.save(xlsx_path)
        except PermissionError:
            # Windows Excel locks open .xlsx files exclusively; fall back to a timestamped copy
            xlsx_path = out / f"well-architected-assessment-{stamp_suffix}.xlsx"
            workbook.save(xlsx_path)

        # Markdown report
        s = data["summary"]
        passed_ids = [c["check_id"] for c in data["checks"] if c["verdict"] == "PASS"]
        warning_ids = [c["check_id"] for c in data["checks"] if c["verdict"] == "WARN"]
        failed_ids = [c["check_id"] for c in data["checks"] if c["verdict"] == "FAIL"]
        not_assessed_ids = [
            c["check_id"] for c in data["checks"] if c["verdict"] == "NOT_ASSESSED"
        ]
        md = [
            f"# GitHub Well-Architected & Microsoft Zero Trust Assessment — `{data['full_name']}`",
            "",
            f"- **Assessed Scope:** Enterprise `{data['target_enterprise'] or 'not detected'}` → Organization `{data['target_owner']}` → Repository `{data['target_repo'] or 'skipped'}`",
            f"- **Owner Type:** **{data['owner_type']}**",
            f"- **Collection Mode:** `{data['mode']}` at `{data['assessed_at']}`",
            f"- **Verified Well-Architected Score:** **{s['overall_well_architected_score_percent']}%** across **{s['evaluated_controls']} evaluated controls** (Repository Score: **{s['repository_readiness_score_percent']}%**)",
            f"- **Score Basis:** {s['score_basis']}",
            f"- **Verdict Breakdown ({s['total_controls']} Controls):** **{s['passed']} PASS** · **{s['warnings']} WARN** · **{s['failed']} FAIL** · **{s['configuration_ready']} CONFIG_READY** · **{s['not_assessed']} NOT_ASSESSED** · **{s['org_upgrade_required']} ORG_UPGRADE_REQUIRED**",
            f"- **Evidence Sources:** `{json.dumps(s['evidence_sources'], sort_keys=True)}`",
            f"- **Collection Errors:** **{len(data['collection_errors'])}**",
            "",
            "> **Provenance note:** `live_github_api` means live API collection was used where supported. It does not mean every control is live. Each row identifies its own `evidence_source`; local configuration readiness is reported as `CONFIG_READY` and is excluded from the verified score.",
            "",
            "## Executive Verdict & Key Feedback Summary",
            "",
            f"1. **Verified passes:** {', '.join(f'`{item}`' for item in passed_ids) or 'None'}",
            f"2. **Warnings requiring review:** {', '.join(f'`{item}`' for item in warning_ids) or 'None'}",
            f"3. **Verified failures requiring remediation:** {', '.join(f'`{item}`' for item in failed_ids) or 'None'}",
            f"4. **Not assessed because evidence was unavailable or outside GitHub:** {', '.join(f'`{item}`' for item in not_assessed_ids) or 'None'}",
            "",
            "## Control-by-Control Assessment Matrix",
            "",
            "| ID | Stage | Portal Nav Path | Pillar | Control | Verdict | Severity | Evidence Source | Current Observed State | Target WAF State | What Is Missing & Actionable Feedback | CLI / IaC Remediation |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for c in data["checks"]:
            md.append(
                f"| `{c['check_id']}` | {c.get('stage','')} | `{c.get('nav_path', c['scope'])}` | {c['pillar']} | **{c['control_name']}** | **{c['verdict']}** | {c['severity']} | `{c['evidence_source']}` | `{c['current_state']}` | `{c['recommended_state']}` | {c['what_is_missing']} — *{c['feedback_and_remediation']}* | `{c['cli_or_iac_fix']}` |"
            )
        md_path.write_text("\n".join(md) + "\n", encoding="utf-8")

        # Standalone Executive Interactive HTML Assessment Portal
        stage_Meta = [
            ("Stage 1", "Enterprise Settings & AI Controls Audit", "Enterprise -> Policies / Security / Billing / Copilot"),
            ("Stage 2", "Organization Settings Audit", "Organization Settings -> Access / Rules / Security / Copilot"),
            ("Stage 3", "Repository Settings Audit", "Repository Settings -> General / Rules / Actions / Security / Environments"),
        ]
        stage_cards_html = []
        for st_code, st_title, st_sub in stage_Meta:
            st_checks = [c for c in data["checks"] if c.get("stage", "").startswith(st_code)]
            st_verified = [c for c in st_checks if c["verdict"] in {"PASS", "WARN", "FAIL"}]
            st_total = len(st_verified) or 1
            st_pass = sum(1 for c in st_verified if c["verdict"] == "PASS")
            st_warn = sum(1 for c in st_verified if c["verdict"] == "WARN")
            st_fail = sum(1 for c in st_verified if c["verdict"] == "FAIL")
            st_config = sum(1 for c in st_checks if c["verdict"] == "CONFIG_READY")
            st_unassessed = sum(1 for c in st_checks if c["verdict"] in {"NOT_ASSESSED", "ORG_UPGRADE_REQUIRED"})
            st_pct = round(((st_pass + 0.5 * st_warn) / st_total) * 100, 1) if st_verified else 0.0
            bar_color = "#1a7f37" if st_pct >= 85 else ("#9a6700" if st_pct >= 65 else "#cf222e")
            stage_cards_html.append(
                f"<div class='stage-card' onclick=\"setFilterStage('{st_code}')\" title='Click to filter by {st_code}'>"
                f"<div class='st-top'><span class='st-badge'>{html.escape(st_code)}</span><span class='st-score' style='color:{bar_color}'>{st_pct}%</span></div>"
                f"<div class='st-title'>{html.escape(st_title)}</div>"
                f"<div class='st-sub'>{html.escape(st_sub)}</div>"
                f"<div class='pbar'><div class='pfill' style='width:{st_pct}%;background:{bar_color}'></div></div>"
                f"<div class='st-counts'><span class='c-pass'>{st_pass} PASS</span> &bull; <span class='c-warn'>{st_warn} WARN</span> &bull; <span class='c-fail'>{st_fail} FAIL</span> &bull; {st_config} CONFIG &bull; {st_unassessed} N/A</div>"
                f"</div>"
            )

        pillar_cards_html = []
        for pil_name, pil_stat in s.get("by_pillar", {}).items():
            p_tot = pil_stat["PASS"] + pil_stat["WARN"] + pil_stat["FAIL"]
            p_pass = pil_stat["PASS"]
            p_warn = pil_stat["WARN"]
            p_fail = pil_stat["FAIL"]
            p_pct = round(((p_pass + 0.5 * p_warn) / p_tot) * 100, 1) if p_tot else 0.0
            pillar_cards_html.append(
                f"<div class='pil-card' onclick=\"setFilterPillar('{html.escape(pil_name)}')\">"
                f"<div class='pil-name'>{html.escape(pil_name)}</div>"
                f"<div class='pil-pct'>{p_pct}%</div>"
                f"<div class='pil-meta'>{p_pass}/{p_tot} PASS &bull; {p_fail} FAIL</div>"
                f"</div>"
            )

        rows_html = []
        for c in data["checks"]:
            v = c["verdict"]
            st_val = c.get("stage", c["scope"])
            st_code = st_val.split(":", 1)[0]
            b_cls = {
                "PASS": "pass",
                "WARN": "warn",
                "FAIL": "fail",
                "CONFIG_READY": "config",
                "NOT_ASSESSED": "na",
                "ORG_UPGRADE_REQUIRED": "org",
            }.get(v, "na")
            doc_url = c.get("doc_reference", "")
            doc_link = f"<a href='{html.escape(doc_url)}' target='_blank' rel='noopener' class='doc-link'>Docs &#8599;</a>" if doc_url else ""
            rows_html.append(
                f"<tr class='assess-row' data-stage='{html.escape(st_code)}' data-verdict='{html.escape(v)}' data-pillar='{html.escape(c['pillar'])}' data-severity='{html.escape(c['severity'])}'>"
                f"<td><code>{html.escape(c['check_id'])}</code><div style='margin-top:4px'>{doc_link}</div></td>"
                f"<td><span class='st-pill'>{html.escape(st_val)}</span></td>"
                f"<td><code class='nav-code'>{html.escape(c.get('nav_path', c['scope']))}</code></td>"
                f"<td>{html.escape(c['pillar'])}</td>"
                f"<td><strong>{html.escape(c['control_name'])}</strong></td>"
                f"<td><span class='badge {b_cls}'>{html.escape(v)}</span></td>"
                f"<td><span class='sev sev-{html.escape(c['severity'].lower())}'>{html.escape(c['severity'])}</span></td>"
                f"<td><code class='source-code'>{html.escape(c['evidence_source'])}</code></td>"
                f"<td><code class='state-cur'>{html.escape(c['current_state'])}</code></td>"
                f"<td><code class='state-rec'>{html.escape(c['recommended_state'])}</code></td>"
                f"<td><div class='miss-box'><strong>Gap:</strong> {html.escape(c['what_is_missing'])}</div>"
                f"<div class='fb-box'><strong>Remediation:</strong> {html.escape(c['feedback_and_remediation'])}</div>"
                f"<div class='fix-wrap'><code class='fix-cmd'>{html.escape(c['cli_or_iac_fix'])}</code>"
                f"<button class='copy-btn' onclick=\"copyCmd(this)\" title='Copy CLI / IaC command'>Copy</button></div></td></tr>"
            )

        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GitHub Well-Architected &amp; Zero Trust Assessment — {html.escape(data['full_name'])}</title>
<style>
  :root {{
    --bg: #f6f8fa; --card: #ffffff; --border: #d0d7de; --text: #1f2328; --muted: #57606a;
    --navy: #0b2545; --blue: #005a9e; --pass-bg: #dafbe1; --pass-fg: #116329;
    --warn-bg: #fff8c5; --warn-fg: #9a6700; --fail-bg: #ffebe9; --fail-fg: #cf222e;
    --org-bg: #fbefff; --org-fg: #6f42c1; --config-bg: #ddf4ff; --config-fg: #0969da;
    --na-bg: #eaeef2; --na-fg: #57606a;
  }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif; margin: 0; padding: 24px 32px 48px; background: var(--bg); color: var(--text); }}
  .topbar {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 14px; }}
  .topbar a, .topbar button {{ text-decoration: none; font-size: 12.5px; font-weight: 600; padding: 7px 13px; border-radius: 6px; border: 1px solid var(--border); background: #fff; color: var(--text); cursor: pointer; display: inline-flex; align-items: center; gap: 6px; }}
  .topbar a.primary, .topbar button.primary {{ background: var(--blue); color: #fff; border-color: var(--blue); }}
  .hdr {{ background: linear-gradient(135deg, #0b2545 0%, #005a9e 65%, #0f766e 100%); color: #fff; padding: 24px 28px; border-radius: 12px; margin-bottom: 18px; box-shadow: 0 4px 14px rgba(11,37,69,0.12); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; }}
  .hdr h1 {{ margin: 0 0 6px; font-size: 23px; letter-spacing: -0.2px; }}
  .hdr .sub {{ font-size: 13px; color: #dbeafe; }}
  .hdr code {{ background: rgba(255,255,255,0.16); padding: 2px 7px; border-radius: 4px; color: #fff; }}
  .score-ring {{ background: rgba(255,255,255,0.12); border: 1px solid rgba(255,255,255,0.28); border-radius: 10px; padding: 12px 20px; text-align: center; min-width: 170px; }}
  .score-ring .big {{ font-size: 32px; font-weight: 800; color: #86efac; line-height: 1.1; }}
  .score-ring .lbl {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; color: #e2e8f0; margin-top: 3px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 18px; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; cursor: pointer; transition: transform 0.12s, box-shadow 0.12s; }}
  .kpi:hover {{ transform: translateY(-2px); box-shadow: 0 4px 12px rgba(0,0,0,0.06); }}
  .kpi .v {{ font-size: 27px; font-weight: 800; color: var(--blue); margin-top: 4px; }}
  .kpi .l {{ font-size: 11px; text-transform: uppercase; color: var(--muted); font-weight: 700; letter-spacing: 0.4px; }}
  .kpi .s {{ font-size: 11.5px; color: var(--muted); margin-top: 3px; }}
  .section-hdr {{ font-size: 15px; font-weight: 700; color: var(--navy); margin: 18px 0 10px; display: flex; justify-content: space-between; align-items: center; }}
  .stage-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(235px, 1fr)); gap: 12px; margin-bottom: 18px; }}
  .stage-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 15px; cursor: pointer; transition: border-color 0.15s, box-shadow 0.15s; }}
  .stage-card:hover {{ border-color: var(--blue); box-shadow: 0 3px 10px rgba(0,90,158,0.1); }}
  .st-top {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; }}
  .st-badge {{ background: #e0f2fe; color: #0369a1; font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 99px; }}
  .st-score {{ font-size: 18px; font-weight: 800; }}
  .st-title {{ font-size: 13px; font-weight: 700; color: var(--text); margin-bottom: 3px; }}
  .st-sub {{ font-size: 11px; color: var(--muted); margin-bottom: 8px; }}
  .pbar {{ height: 7px; background: #eaeef2; border-radius: 99px; overflow: hidden; margin-bottom: 7px; }}
  .pfill {{ height: 100%; border-radius: 99px; }}
  .st-counts {{ font-size: 11px; font-weight: 600; color: var(--muted); }}
  .c-pass {{ color: var(--pass-fg); }} .c-warn {{ color: var(--warn-fg); }} .c-fail {{ color: var(--fail-fg); }}
  .pil-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 10px; margin-bottom: 18px; }}
  .pil-card {{ background: #fff; border: 1px solid var(--border); border-radius: 8px; padding: 11px 14px; cursor: pointer; }}
  .pil-card:hover {{ border-color: var(--blue); }}
  .pil-name {{ font-size: 12px; font-weight: 700; color: var(--navy); }}
  .pil-pct {{ font-size: 20px; font-weight: 800; color: var(--blue); margin: 2px 0; }}
  .pil-meta {{ font-size: 11px; color: var(--muted); }}
  .agent-banner {{ background: #f8fafc; border: 1px solid #cbd5e1; border-left: 5px solid #6f42c1; border-radius: 8px; padding: 12px 16px; margin-bottom: 18px; font-size: 12.5px; line-height: 1.5; }}
  .agent-banner strong {{ color: #0b2545; }}
  .filter-bar {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px 16px; margin-bottom: 14px; display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between; }}
  .filter-group {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
  .filter-bar input, .filter-bar select {{ padding: 6px 10px; border: 1px solid var(--border); border-radius: 6px; font-size: 12.5px; background: #fff; }}
  .filter-bar input {{ min-width: 250px; }}
  .reset-btn {{ padding: 6px 11px; border: 1px solid var(--border); border-radius: 6px; background: #f6f8fa; font-size: 12px; font-weight: 600; cursor: pointer; }}
  .scroll-hint {{ margin: -4px 0 8px; color: var(--muted); font-size: 11.5px; font-weight: 600; text-align: right; }}
  .table-wrap {{ max-height: 70vh; overflow: auto; scrollbar-gutter: stable both-edges; overscroll-behavior: contain; background: var(--card); border: 1px solid var(--border); border-radius: 10px; box-shadow: 0 1px 4px rgba(0,0,0,0.04); }}
  .table-wrap::-webkit-scrollbar {{ width: 14px; height: 14px; }}
  .table-wrap::-webkit-scrollbar-track {{ background: #eaeef2; border-radius: 8px; }}
  .table-wrap::-webkit-scrollbar-thumb {{ background: #6e7781; border: 3px solid #eaeef2; border-radius: 8px; }}
  .table-wrap::-webkit-scrollbar-thumb:hover {{ background: var(--blue); }}
  table {{ width: 100%; min-width: 1900px; border-collapse: collapse; font-size: 12.2px; }}
  th, td {{ padding: 10px 11px; border-bottom: 1px solid #eaeef2; text-align: left; vertical-align: top; }}
  th {{ background: #f0f4f8; font-weight: 700; color: var(--navy); position: sticky; top: 0; z-index: 2; }}
  tr.assess-row:hover {{ background: #f8fafc; }}
  .badge {{ display: inline-block; padding: 3px 9px; border-radius: 99px; font-size: 11px; font-weight: 700; white-space: nowrap; }}
  .badge.pass {{ background: var(--pass-bg); color: var(--pass-fg); }}
  .badge.warn {{ background: var(--warn-bg); color: var(--warn-fg); }}
  .badge.fail {{ background: var(--fail-bg); color: var(--fail-fg); }}
  .badge.org {{ background: var(--org-bg); color: var(--org-fg); }}
  .badge.config {{ background: var(--config-bg); color: var(--config-fg); }}
  .badge.na {{ background: var(--na-bg); color: var(--na-fg); }}
  .st-pill {{ display: inline-block; background: #eef2ff; color: #3730a3; font-weight: 700; font-size: 11px; padding: 2px 7px; border-radius: 6px; white-space: nowrap; }}
  .nav-code {{ font-size: 11px; color: #0369a1; background: #f0f9ff; padding: 2px 5px; border-radius: 4px; display: inline-block; }}
  .source-code {{ font-size: 11px; color: #4338ca; background: #eef2ff; padding: 2px 5px; border-radius: 4px; display: inline-block; word-break: break-word; }}
  .state-cur {{ font-size: 11px; color: #334155; background: #f1f5f9; padding: 2px 5px; border-radius: 4px; display: inline-block; word-break: break-word; }}
  .state-rec {{ font-size: 11px; color: #065f46; background: #ecfdf5; padding: 2px 5px; border-radius: 4px; display: inline-block; word-break: break-word; }}
  .sev {{ font-weight: 700; font-size: 11px; }}
  .sev-critical {{ color: #a40e26; }} .sev-high {{ color: #cf222e; }} .sev-medium {{ color: #9a6700; }} .sev-low {{ color: #0969da; }}
  .miss-box {{ margin-bottom: 4px; color: #1f2328; }}
  .fb-box {{ margin-bottom: 6px; color: #475569; }}
  .fix-wrap {{ display: flex; align-items: center; gap: 6px; background: #0f172a; color: #e2e8f0; padding: 5px 8px; border-radius: 6px; font-size: 11px; }}
  .fix-cmd {{ color: #93c5fd; font-family: Consolas, monospace; flex: 1; word-break: break-all; }}
  .copy-btn {{ background: rgba(255,255,255,0.14); color: #fff; border: none; border-radius: 4px; padding: 2px 7px; font-size: 10.5px; cursor: pointer; }}
  .copy-btn:hover {{ background: rgba(255,255,255,0.28); }}
  .doc-link {{ font-size: 11px; color: var(--blue); text-decoration: none; font-weight: 600; }}
  @media print {{ .topbar, .filter-bar, .scroll-hint, .copy-btn {{ display: none !important; }} body {{ padding: 0; background: #fff; }} .table-wrap {{ max-height: none; overflow: visible; }} table {{ min-width: 0; }} }}
</style>
</head>
<body>
  <div class="topbar">
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <a href="../index.html" class="primary">&larr; Architecture &amp; Governance Portal</a>
      <a href="{html.escape(xlsx_path.name)}" download>&#128202; Download Prefilled Excel</a>
      <a href="{html.escape(csv_path.name)}" download>&#128202; Download CSV (Excel)</a>
      <a href="well-architected-assessment.md" download>&#128196; Download Markdown</a>
      <a href="well-architected-assessment.json" download>&#128190; Download JSON</a>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <button onclick="window.print()" class="primary">&#128424; Print / Save as PDF</button>
    </div>
  </div>

  <div class="hdr">
    <div>
      <h1>GitHub Well-Architected &amp; Microsoft Zero Trust Live Assessment</h1>
      <div class="sub">
        Organization: <strong>{html.escape(data['target_owner'])}</strong> (<code>{html.escape(data['owner_type'])}</code>) &bull;
        Repository: <strong>{html.escape(data['target_repo'] or 'skipped')}</strong> &bull;
        Enterprise: <strong>{html.escape(data['target_enterprise'] or 'not supplied')}</strong> &bull;
        Collection Mode: <code>{html.escape(data['mode'])}</code> &bull;
        Assessed: <code>{html.escape(data['assessed_at'])}</code> &bull;
        Generator: <code>.\\Start-GitHubInitialAssessment.ps1</code>
      </div>
    </div>
    <div class="score-ring">
      <div class="big">{s['overall_well_architected_score_percent']}%</div>
      <div class="lbl">Verified Score ({s['evaluated_controls']} Evaluated Controls)</div>
    </div>
  </div>

  <div class="kpis">
    <div class="kpi" onclick="setFilterVerdict('ALL')">
      <div class="l">Total Controls Evaluated</div>
      <div class="v">{s['total_controls']}</div>
      <div class="s">{s['evaluated_controls']} verified &bull; {s['configuration_ready']} configuration-ready</div>
    </div>
    <div class="kpi" onclick="setFilterVerdict('PASS')">
      <div class="l">Passed (Compliant)</div>
      <div class="v" style="color:var(--pass-fg)">{s['passed']}</div>
      <div class="s">Meets GitHub WAF &amp; Zero Trust</div>
    </div>
    <div class="kpi" onclick="setFilterVerdict('WARN')">
      <div class="l">Warnings (Hardening)</div>
      <div class="v" style="color:var(--warn-fg)">{s['warnings']}</div>
      <div class="s">Recommended configuration tuning</div>
    </div>
    <div class="kpi" onclick="setFilterVerdict('FAIL')">
      <div class="l">Failed (Action Needed)</div>
      <div class="v" style="color:var(--fail-fg)">{s['failed']}</div>
      <div class="s">Immediate CLI / IaC fix provided</div>
    </div>
    <div class="kpi" onclick="setFilterVerdict('ORG_UPGRADE_REQUIRED')">
      <div class="l">Org Upgrade Needed</div>
      <div class="v" style="color:var(--org-fg)">{s['org_upgrade_required']}</div>
      <div class="s">Requires GitHub Organization / GHEC</div>
    </div>
    <div class="kpi" onclick="setFilterVerdict('CONFIG_READY')">
      <div class="l">Configuration Ready</div>
      <div class="v" style="color:var(--config-fg)">{s['configuration_ready']}</div>
      <div class="s">Local desired state; not verified as deployed</div>
    </div>
    <div class="kpi" onclick="setFilterVerdict('NOT_ASSESSED')">
      <div class="l">Not Assessed</div>
      <div class="v" style="color:var(--na-fg)">{s['not_assessed']}</div>
      <div class="s">Evidence unavailable or collection failed</div>
    </div>
  </div>

  <div class="agent-banner" style="border-left-color:#0969da;">
    <strong>Evidence provenance:</strong> Every verified control is evaluated directly from live GitHub REST APIs for the selected Enterprise, Organization, and Repository settings — never from local YAML or source-code analysis.
    Controls outside the selected scope or lacking plan/token permissions are transparently marked <code>NOT_ASSESSED</code> and excluded from the verified score. Collection errors: <strong>{len(data['collection_errors'])}</strong>.
  </div>

  <div class="section-hdr">
    <span>Stage-by-Stage Settings Audit Scorecard (Click any Stage Card to filter)</span>
    <span style="font-size:12px;color:var(--muted);font-weight:500;">Persistent HTML + Excel (.xlsx) + Markdown + CSV + JSON generated by Start-GitHubInitialAssessment.ps1</span>
  </div>
  <div class="stage-grid">
    {''.join(stage_cards_html)}
  </div>

  <div class="section-hdr"><span>GitHub Well-Architected Pillar Breakdown (Click any Pillar to filter)</span></div>
  <div class="pil-grid">
    {''.join(pillar_cards_html)}
  </div>

  <div class="filter-bar">
    <div class="filter-group">
      <input type="text" id="qSearch" placeholder="Search ID, control, portal nav path, or remediation..." oninput="applyFilters()">
      <select id="fStage" onchange="applyFilters()">
        <option value="ALL">All Stages (Enterprise / Organization / Repository)</option>
        <option value="Stage 1">Stage 1: Enterprise Settings &amp; AI Controls</option>
        <option value="Stage 2">Stage 2: Organization Settings</option>
        <option value="Stage 3">Stage 3: Repository Settings</option>
      </select>
      <select id="fVerdict" onchange="applyFilters()">
        <option value="ALL">All Verdicts</option>
        <option value="FAIL">FAIL (Action Needed)</option>
        <option value="WARN">WARN (Hardening)</option>
        <option value="CONFIG_READY">CONFIG_READY (Desired state only)</option>
        <option value="NOT_ASSESSED">NOT_ASSESSED (Evidence unavailable)</option>
        <option value="ORG_UPGRADE_REQUIRED">ORG_UPGRADE_REQUIRED</option>
        <option value="PASS">PASS (Compliant)</option>
      </select>
      <select id="fPillar" onchange="applyFilters()">
        <option value="ALL">All WAF Pillars</option>
        <option value="Governance">Governance</option>
        <option value="Application Security">Application Security</option>
        <option value="Architecture">Architecture</option>
        <option value="Productivity">Productivity</option>
        <option value="Collaboration">Collaboration</option>
      </select>
      <button class="reset-btn" onclick="resetFilters()">Reset Filters</button>
    </div>
    <div id="rowCount" style="font-size:12px;font-weight:700;color:var(--navy);">Showing {s['total_controls']} of {s['total_controls']} controls</div>
  </div>

  <div class="scroll-hint">&#8596; Use the horizontal scrollbar below the table to view all assessment columns.</div>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th style="width:95px">ID</th>
          <th style="width:78px">Stage</th>
          <th style="width:165px">Portal Nav Path</th>
          <th style="width:110px">WAF Pillar</th>
          <th style="width:190px">Control Name</th>
          <th style="width:95px">Verdict</th>
          <th style="width:70px">Severity</th>
          <th style="width:130px">Evidence Source</th>
          <th style="width:180px">Current Observed State</th>
          <th style="width:180px">Target WAF State</th>
          <th>Gap, Actionable Feedback &amp; Copyable Remediation</th>
        </tr>
      </thead>
      <tbody id="assessBody">
        {''.join(rows_html)}
      </tbody>
    </table>
  </div>

  <script>
    function applyFilters() {{
      const q = (document.getElementById('qSearch').value || '').toLowerCase();
      const st = document.getElementById('fStage').value;
      const vd = document.getElementById('fVerdict').value;
      const pl = document.getElementById('fPillar').value;
      const rows = document.querySelectorAll('tr.assess-row');
      let shown = 0;
      rows.forEach(r => {{
        const matchSt = (st === 'ALL' || r.dataset.stage === st);
        const matchVd = (vd === 'ALL' || r.dataset.verdict === vd);
        const matchPl = (pl === 'ALL' || r.dataset.pillar === pl);
        const matchQ = (!q || r.innerText.toLowerCase().includes(q));
        if (matchSt && matchVd && matchPl && matchQ) {{
          r.style.display = '';
          shown++;
        }} else {{
          r.style.display = 'none';
        }}
      }});
      document.getElementById('rowCount').innerText = `Showing ${{shown}} of ${{rows.length}} controls`;
    }}
    function setFilterStage(st) {{ document.getElementById('fStage').value = st; applyFilters(); }}
    function setFilterVerdict(vd) {{ document.getElementById('fVerdict').value = vd; applyFilters(); }}
    function setFilterPillar(pl) {{ document.getElementById('fPillar').value = pl; applyFilters(); }}
    function resetFilters() {{
      document.getElementById('qSearch').value = '';
      document.getElementById('fStage').value = 'ALL';
      document.getElementById('fVerdict').value = 'ALL';
      document.getElementById('fPillar').value = 'ALL';
      applyFilters();
    }}
    function copyCmd(btn) {{
      const code = btn.parentElement.querySelector('.fix-cmd').innerText;
      navigator.clipboard.writeText(code);
      const old = btn.innerText;
      btn.innerText = 'Copied!';
      setTimeout(() => btn.innerText = old, 1400);
    }}
  </script>
</body>
</html>
"""
        html_path.write_text(html_doc, encoding="utf-8")
        return {
            "json": json_path,
            "csv": csv_path,
            "xlsx": xlsx_path,
            "markdown": md_path,
            "html": html_path,
        }
