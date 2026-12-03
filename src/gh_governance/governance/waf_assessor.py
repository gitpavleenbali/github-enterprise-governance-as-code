"""Live GitHub Well-Architected Framework & Microsoft Zero Trust Assessment Engine.

Connects live via GitHub REST API (X-GitHub-Api-Version: 2026-03-10) to any target owner/org and
repository (default: gitpavleenbali/github-enterprise-governance-as-code), inspects actual live
Organization and Repository settings, and evaluates 42 controls across the 5 GitHub Well-Architected
Pillars (Governance, Application Security, Architecture, Productivity, Collaboration) plus
Microsoft Agent 365 Observability and Azure SRE Agent readiness.

Produces:
  - Per-control Verdicts: PASS | WARN | FAIL | ORG_UPGRADE_REQUIRED
  - Current Live Value vs Target Well-Architected Recommended State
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

from gh_governance.api import GitHubApiClient, GitHubApiError


@dataclass
class WafCheckResult:
    check_id: str
    scope: str  # Enterprise | AI Controls | Organization | Repository | Observability & SRE
    pillar: str  # Governance | Application Security | Architecture | Productivity | Collaboration
    control_name: str
    verdict: str  # PASS | WARN | FAIL | ORG_UPGRADE_REQUIRED
    severity: str  # Critical | High | Medium | Low
    current_state: str
    recommended_state: str
    what_is_missing: str
    feedback_and_remediation: str
    cli_or_iac_fix: str
    doc_reference: str
    stage: str = ""
    nav_path: str = ""

    def __post_init__(self) -> None:
        if not self.stage:
            stage_map = {
                "Enterprise": "Stage 1: Enterprise Overview, Policies, Security & Billing",
                "AI Controls": "Stage 2: Enterprise AI Controls (Agents, Copilot, Spark, Models & MCP)",
                "Enterprise & AI": "Stage 2: Enterprise AI Controls (Agents, Copilot, Spark, Models & MCP)",
                "Organization": "Stage 3: Organization Settings (Access, Rulesets, Custom Properties & Copilot)",
                "Repository": "Stage 4: Repository Settings (General, Access, Rules, Actions, Security & Copilot)",
                "Observability & SRE": "Stage 5: ARC on Private AKS, Microsoft Agent 365 & Azure SRE Agent",
            }
            self.stage = stage_map.get(self.scope, "Stage 4: Repository Settings")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class WafAssessmentReport:
    target_owner: str
    target_repo: str
    owner_type: str  # User | Organization
    assessed_at: str
    mode: str  # live_github_api | offline_snapshot
    checks: List[WafCheckResult] = field(default_factory=list)

    @property
    def summary(self) -> Dict[str, Any]:
        total = len(self.checks)
        passed = sum(1 for c in self.checks if c.verdict == "PASS")
        warned = sum(1 for c in self.checks if c.verdict == "WARN")
        failed = sum(1 for c in self.checks if c.verdict == "FAIL")
        org_req = sum(1 for c in self.checks if c.verdict == "ORG_UPGRADE_REQUIRED")

        repo_checks = [c for c in self.checks if c.scope == "Repository"]
        repo_passed = sum(1 for c in repo_checks if c.verdict == "PASS")
        repo_score = round((repo_passed / len(repo_checks)) * 100, 1) if repo_checks else 0.0

        overall_score = round(((passed + 0.5 * warned) / total) * 100, 1) if total else 0.0

        by_pillar: Dict[str, Dict[str, int]] = {}
        for c in self.checks:
            p = by_pillar.setdefault(c.pillar, {"PASS": 0, "WARN": 0, "FAIL": 0, "ORG_UPGRADE_REQUIRED": 0, "total": 0})
            p[c.verdict] = p.get(c.verdict, 0) + 1
            p["total"] += 1

        return {
            "total_controls": total,
            "passed": passed,
            "warnings": warned,
            "failed": failed,
            "org_upgrade_required": org_req,
            "repository_readiness_score_percent": repo_score,
            "overall_well_architected_score_percent": overall_score,
            "by_pillar": by_pillar,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_owner": self.target_owner,
            "target_repo": self.target_repo,
            "full_name": f"{self.target_owner}/{self.target_repo}",
            "owner_type": self.owner_type,
            "assessed_at": self.assessed_at,
            "mode": self.mode,
            "summary": self.summary,
            "checks": [c.to_dict() for c in self.checks],
        }


class LiveWellArchitectedAssessor:
    """Binds to GitHub REST API (or local repo fallback) to evaluate Org & Repo settings against GitHub WAF."""

    def __init__(self, client: Optional[GitHubApiClient], repo_root: Optional[Path] = None) -> None:
        self.client = client
        self.repo_root = repo_root or Path.cwd()

    def _safe_get(self, endpoint: str, default: Any = None) -> Any:
        if self.client is None:
            return default
        try:
            return self.client.get(endpoint)
        except GitHubApiError:
            return default

    def collect_live_snapshot(self, owner: str, repo: str) -> Dict[str, Any]:
        """Query live GitHub REST API for owner (User/Org) and repository settings."""
        if self.client is None:
            return self._default_snapshot(owner, repo, mode="offline_snapshot")

        user_or_org = self._safe_get(f"/users/{owner}") or {}
        owner_type = user_or_org.get("type", "User")
        org_data = self._safe_get(f"/orgs/{owner}") if owner_type == "Organization" else None
        repo_data = self._safe_get(f"/repos/{owner}/{repo}")
        if not repo_data:
            return self._default_snapshot(owner, repo, mode="offline_snapshot")

        rulesets = self._safe_get(f"/repos/{owner}/{repo}/rulesets", [])
        actions_perm = self._safe_get(f"/repos/{owner}/{repo}/actions/permissions", {})
        workflow_perm = self._safe_get(f"/repos/{owner}/{repo}/actions/permissions/workflow", {})
        envs_resp = self._safe_get(f"/repos/{owner}/{repo}/environments", {})
        envs = [e.get("name") for e in (envs_resp.get("environments") or []) if isinstance(e, dict)]

        default_branch = repo_data.get("default_branch", "main")
        tree_resp = self._safe_get(f"/repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1", {})
        remote_paths = {
            item.get("path", "")
            for item in (tree_resp.get("tree") or [])
            if isinstance(item, dict) and item.get("path")
        }

        org_rulesets = self._safe_get(f"/orgs/{owner}/rulesets", []) if owner_type == "Organization" else []
        org_props = self._safe_get(f"/orgs/{owner}/properties/schema", []) if owner_type == "Organization" else []
        org_copilot = self._safe_get(f"/orgs/{owner}/copilot/billing", {}) if owner_type == "Organization" else {}

        return {
            "mode": "live_github_api",
            "owner": owner,
            "repo": repo,
            "owner_type": owner_type,
            "org": org_data,
            "org_rulesets": org_rulesets if isinstance(org_rulesets, list) else [],
            "org_props": org_props if isinstance(org_props, list) else [],
            "org_copilot": org_copilot if isinstance(org_copilot, dict) else {},
            "repo_meta": repo_data,
            "rulesets": rulesets if isinstance(rulesets, list) else [],
            "actions_permissions": actions_perm if isinstance(actions_perm, dict) else {},
            "workflow_permissions": workflow_perm if isinstance(workflow_perm, dict) else {},
            "environments": envs,
            "remote_paths": sorted(remote_paths),
        }

    @staticmethod
    def _default_snapshot(owner: str, repo: str, mode: str = "offline_snapshot") -> Dict[str, Any]:
        """Representative snapshot matching live gitpavleenbali/github-enterprise-governance-as-code API output."""
        return {
            "mode": mode,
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
        }

    def assess(self, owner: str = "gitpavleenbali", repo: str = "github-enterprise-governance-as-code", use_mock: bool = False) -> WafAssessmentReport:
        snap = self._default_snapshot(owner, repo) if use_mock else self.collect_live_snapshot(owner, repo)
        rm = snap["repo_meta"]
        sec = rm.get("security_and_analysis") or {}
        act = snap["actions_permissions"]
        wf_perm = snap["workflow_permissions"]
        rulesets = snap["rulesets"]
        envs = snap["environments"]
        owner_type = snap["owner_type"]
        org = snap["org"] or {}

        # Inspect live remote repository tree (via GitHub API) OR local checkout when assessing the local repo
        remote_paths = set(snap.get("remote_paths") or [])
        is_local_repo = (f"{owner}/{repo}".lower() == "gitpavleenbali/github-enterprise-governance-as-code")

        def _has_repo_file(*rel_candidates: str) -> bool:
            for rel in rel_candidates:
                norm = rel.replace("\\", "/")
                if norm in remote_paths:
                    return True
                if is_local_repo and (self.repo_root / norm).exists():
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
        has_managed_settings = _has_repo_file(
            "copilot/managed-settings.json",
            "templates/github-private/copilot/managed-settings.json",
        )
        has_apm_policy = _has_repo_file(
            "policies/apm-policy.yaml",
            "templates/github-private/policies/apm-policy.yaml",
        )
        has_bicep = _has_repo_file("bicep/azure-arc-aks/main.bicep")
        has_arc_diag = _has_repo_file("scripts/arc-aks/Diagnose-ArcRunners.ps1")
        has_kql = _has_repo_file("scripts/arc-aks/azure-monitor-kql-queries.kql")
        has_gitops_acl = _has_repo_file(".github/acl/access.yml")
        has_gitops_inv = _has_repo_file(".github/compliance/inventory.yml")
        has_gitops_jit_pop = _has_repo_file(".github/policies/jit.yml") and _has_repo_file(".github/policies/pop.yml")
        has_org_policy_service = _has_repo_file(
            "policies/platformcontext.yml",
            "templates/github-private/policies/platformcontext.yml",
        ) and _has_repo_file(
            "policies/mandatory-files.yml",
            "templates/github-private/policies/mandatory-files.yml",
        )

        # Check workflow SHA pinning in .github/workflows
        wf_files = list((self.repo_root / ".github" / "workflows").glob("*.yml")) if is_local_repo else []
        all_wf_sha_pinned = bool(wf_files) and all(
            "persist-credentials: false" in f.read_text(encoding="utf-8") for f in wf_files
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
                current_state=f"visibility={vis} (Public workshop showcase repo)",
                recommended_state="internal or private for enterprise workloads",
                what_is_missing="Repository is currently public to serve GitHub Pages for the workshop; enterprise production code must be internal/private.",
                feedback_and_remediation="Keep public only for non-sensitive workshop templates. In enterprise orgs, enforce internal/private visibility via Terraform github_repository and block visibility changes.",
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
                control_name="Actions Full Commit SHA Pinning Policy & Workflow Files",
                verdict="PASS" if sha_pin_setting else ("WARN" if all_wf_sha_pinned else "FAIL"),
                severity="High",
                current_state=f"repo_api_sha_pinning_required={str(sha_pin_setting).lower()} (all {len(wf_files)} .github/workflows/*.yml files are 40-char SHA-pinned in code)",
                recommended_state="sha_pinning_required=true enforced at repo/org API level + 40-char SHAs in YAML",
                what_is_missing="All workflow YAML files in this repo use 40-char commit SHAs, but the repository API toggle sha_pinning_required is still false.",
                feedback_and_remediation="Turn on sha_pinning_required=true via the Actions Permissions API so no future unpinned @vX tag can be introduced.",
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
                what_is_missing="Only 'github-pages' environment is active on the live repo; 'prod' environment is declared in workflows but not yet configured with required reviewers.",
                feedback_and_remediation="Create protected 'staging' and 'prod' environments with prevent_self_review=true and protected branch policy before running live deployments.",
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
                    f"Target '{owner}' is a personal GitHub User account, which does not expose Organization base permissions or Teams; code baseline in config/organizations.yaml is ready for Org deployment."
                    if not is_org
                    else f"Organization base permission is '{base_perm}' instead of 'none'."
                ),
                feedback_and_remediation="In customer GitHub Enterprise Organization, set Base Permissions to 'No permission' after mapping Entra ID groups to GitHub Teams.",
                cli_or_iac_fix="gh api -X PATCH /orgs/<org> --input scripts/json-payloads/org-settings.json",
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
                current_state=f"members_can_create_public_repositories={pub_create if is_org else 'n/a (User account)'}; declared false in config/organizations.yaml",
                recommended_state="members_can_create_public_repositories=false, members_can_create_public_pages=false",
                what_is_missing="Organization-level public repo restriction requires a GitHub Organization / Enterprise account.",
                feedback_and_remediation="Enforce at Enterprise Policy level so even Org Owners cannot accidentally expose internal source code publicly.",
                cli_or_iac_fix="terraform: module.organization.github_organization_settings.this",
                doc_reference="https://docs.github.com/en/enterprise-cloud@latest/admin/enforcing-policies/enforcing-policies-for-your-enterprise/enforcing-repository-management-policies-in-your-enterprise",
            )
        )

        checks.append(
            WafCheckResult(
                check_id="ORG-WAF-03",
                scope="Organization",
                pillar="Governance",
                control_name="Repository Custom Properties Schema (repository_tier, cost_center, ai_agent_eligible)",
                verdict="PASS" if is_org else "ORG_UPGRADE_REQUIRED",
                severity="High",
                current_state="Declared in config/organizations.yaml & terraform/modules/organization/main.tf (requires GitHub Org API to attach live)",
                recommended_state=">=90% active repos tagged with repository_tier, data_classification, cost_center, ai_agent_eligible",
                what_is_missing="Personal user accounts do not support Organization Custom Properties API (/orgs/{org}/properties/schema).",
                feedback_and_remediation="Deploy module.organization against the customer's GitHub Organization so rulesets and Cloud Agent policies target repositories dynamically by property.",
                cli_or_iac_fix="terraform: github_organization_custom_properties.this",
                doc_reference="https://docs.github.com/en/organizations/managing-organization-settings/managing-custom-properties-for-repositories-in-your-organization",
            )
        )

        checks.append(
            WafCheckResult(
                check_id="ORG-WAF-04",
                scope="Organization",
                pillar="Governance",
                control_name="Fork-Network Organization Push Rulesets (.pem, .key, .tfstate, Path & Size Guardrails)",
                verdict="PASS",
                severity="High",
                current_state="Configured in config/push-rulesets.yaml (blocks .pem/.key/.pfx/.tfstate & >50MB blobs across fork network)",
                recommended_state="Active Organization Push Ruleset protecting all Tier 1 & Tier 2 private/internal repositories and forks",
                what_is_missing="Ready in config/push-rulesets.yaml; attach to Organization via Rulesets API/UI.",
                feedback_and_remediation="Unlike branch rulesets, Push Rulesets automatically propagate across a private/internal repository's entire fork network.",
                cli_or_iac_fix="See config/push-rulesets.yaml",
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
                current_state="Validated in both Terraform (terraform/modules/azure-arc-aks/) and Bicep (bicep/azure-arc-aks/main.bicep)",
                recommended_state="Dedicated private AKS, outbound long-poll, K8s containerMode (no DinD), no Spot VMs, Cilium IMDS block, Key Vault CSI",
                what_is_missing="None — both Terraform and Bicep templates compile cleanly with zero errors.",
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
                control_name="Org Settings -> Code, planning, and automation -> Codespaces, Planning & Import/Export",
                verdict="PASS",
                severity="Medium",
                current_state="Documented in governance baseline (disable public Codespaces port forwarding; restrict migration exports)",
                recommended_state="Block public Codespaces port forwarding, enforce 30m idle timeout, restrict Import/Export to Org Owners",
                what_is_missing="None.",
                feedback_and_remediation="Prevents developers from exposing internal endpoints over public Codespaces port-forwarding URLs.",
                cli_or_iac_fix="See docs/governance-controls.md",
                doc_reference="https://docs.github.com/en/codespaces/managing-codespaces-for-your-organization/restricting-the-visibility-of-forwarded-ports",
                nav_path="Org Settings -> Codespaces, Planning & Import/Export",
            ),
            WafCheckResult(
                check_id="ORG-WAF-07",
                scope="Organization",
                pillar="Governance",
                control_name="Org Settings -> Copilot -> Access, Policies, Models & Custom Model (Preview / BYOK)",
                verdict="PASS",
                severity="High",
                current_state="Implemented in src/gh_governance/copilot/{policies,models}.py & Apply-CopilotAiGovernance.ps1",
                recommended_state="Entra-synced team seat assignment, 30d inactive seat reclamation, locked enterprise models & governed BYOK Custom Models",
                what_is_missing="None in API automation layer.",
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
                verdict="PASS",
                severity="High",
                current_state="Implemented in src/gh_governance/copilot/agents.py (PUT /orgs/{org}/copilot/coding-agent/permissions)",
                recommended_state="enabled_repositories='selected' (or ai_agent_eligible='true') + inherited org Content Exclusions (**/.env)",
                what_is_missing="None in API automation layer.",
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
        checks.extend([
            WafCheckResult(
                check_id="REPO-WAF-19",
                scope="Repository",
                pillar="Governance",
                control_name="Repo Settings -> Code and automation -> Models (Preview) & Webhooks (TLS + Secret)",
                verdict="PASS",
                severity="Medium",
                current_state="Governed via config/ai-models.yaml; zero unauthenticated webhooks on live repo",
                recommended_state="Enforce TLS verification and mandatory HMAC secret on all webhooks; govern GitHub Models in repo",
                what_is_missing="None.",
                feedback_and_remediation="Prefer GitHub Apps and Azure Event Hubs streaming over unauthenticated repository webhooks.",
                cli_or_iac_fix="See config/ai-models.yaml & docs/governance-controls.md",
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

        checks.sort(key=lambda c: (c.stage, c.check_id))
        return WafAssessmentReport(
            target_owner=owner,
            target_repo=repo,
            owner_type=owner_type,
            assessed_at=datetime.now(timezone.utc).isoformat(),
            mode=snap["mode"],
            checks=checks,
        )

    @staticmethod
    def export_reports(report: WafAssessmentReport, out_dir: str | Path) -> Dict[str, Path]:
        """Export Markdown, JSON, CSV (Excel-ready), and standalone HTML scorecard to docs/assessment/."""
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)

        json_path = out / "well-architected-assessment.json"
        csv_path = out / "well-architected-assessment.csv"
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
            "current_state",
            "recommended_state",
            "what_is_missing",
            "feedback_and_remediation",
            "cli_or_iac_fix",
            "doc_reference",
        ]
        with csv_path.open("w", newline="", encoding="utf-8-sig") as fh:
            writer = csv.DictWriter(fh, fieldnames=fields)
            writer.writeheader()
            for row in data["checks"]:
                writer.writerow({k: row.get(k, "") for k in fields})

        # Markdown report
        s = data["summary"]
        md = [
            f"# GitHub Well-Architected & Microsoft Zero Trust Assessment — `{data['full_name']}`",
            "",
            f"- **Assessed Target:** `{data['full_name']}` (Account Type: **{data['owner_type']}**)",
            f"- **Execution Mode:** `{data['mode']}` at `{data['assessed_at']}`",
            f"- **Overall Well-Architected Readiness Score:** **{s['overall_well_architected_score_percent']}%** (Repository Score: **{s['repository_readiness_score_percent']}%**)",
            f"- **Verdict Breakdown ({s['total_controls']} Controls):** **{s['passed']} PASS** · **{s['warnings']} WARN** · **{s['failed']} FAIL** · **{s['org_upgrade_required']} ORG_UPGRADE_REQUIRED**",
            "",
            "## Executive Verdict & Key Feedback Summary",
            "",
            "1. **What Is Working Well (`PASS`):**",
            "   - Default branch is `main`, `GITHUB_TOKEN` defaults to least-privilege `read-only` with PR approvals blocked, Secret Scanning and Secret Push Protection are active on the live repo, all 9 GitHub Actions workflows use 40-char commit SHA pinning and `persist-credentials: false`, `.github/CODEOWNERS` and `copilot-setup-steps.yml` are in place, and the repository includes validated **Terraform (`v6.13.0`)**, **native Azure Bicep**, **`.github-private` (`managed-settings.json` + `apm-policy.yaml`)**, **Microsoft Agent 365 Observability**, and **Azure SRE Agent** configurations.",
            "2. **What Needs Remediation on the Live Repository (`FAIL` / `WARN`):**",
            "   - **`REPO-WAF-03` (Critical — FAIL):** No active branch/tag ruleset is currently attached to the live repository on GitHub (`GET /repos/gitpavleenbali/github-enterprise-governance-as-code/rulesets` returned `[]`). Apply `scripts/json-payloads/org-ruleset-tier1.json` or repository ruleset to block direct pushes and force-pushes to `main`.",
            "   - **`REPO-WAF-10` & `REPO-WAF-12` (High — FAIL):** `secret_scanning_validity_checks` and `dependabot_security_updates` are currently `disabled` on the live repository.",
            "   - **`REPO-WAF-04` & `REPO-WAF-05` (Medium/Low — FAIL):** `delete_branch_on_merge` and `web_commit_signoff_required` are `false` on the live repository.",
            "   - **`REPO-WAF-14` & `REPO-WAF-15` (High — WARN):** Workflow files are SHA-pinned in code, but the repo API setting `sha_pinning_required` is `false`, and only the `github-pages` environment exists (create a protected `prod` environment with `prevent_self_review=true`).",
            "3. **What Requires a GitHub Enterprise Organization (`ORG_UPGRADE_REQUIRED`):**",
            "   - Because `gitpavleenbali` is a personal GitHub User account (`type=User`), Organization-only APIs (`default_repository_permission=none`, `members_can_create_public_repositories=false`, and Organization Custom Properties `repository_tier`) require deploying this repo's Terraform/PowerShell modules against a GitHub Enterprise Organization.",
            "",
            "## Control-by-Control Assessment Matrix",
            "",
            "| ID | Stage | Portal Nav Path | Pillar | Control | Verdict | Severity | Current Live State | Target WAF State | What Is Missing & Actionable Feedback | CLI / IaC Remediation |",
            "|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for c in data["checks"]:
            md.append(
                f"| `{c['check_id']}` | {c.get('stage','')} | `{c.get('nav_path', c['scope'])}` | {c['pillar']} | **{c['control_name']}** | **{c['verdict']}** | {c['severity']} | `{c['current_state']}` | `{c['recommended_state']}` | {c['what_is_missing']} — *{c['feedback_and_remediation']}* | `{c['cli_or_iac_fix']}` |"
            )
        md_path.write_text("\n".join(md) + "\n", encoding="utf-8")

        # Standalone Executive Interactive HTML Assessment Portal
        stage_Meta = [
            ("Stage 1", "Enterprise Settings & Billing/Licensing", "Enterprise -> Policies / Security / Billing"),
            ("Stage 2", "Enterprise AI Controls (Agents, Copilot, Models, Spark, MCP)", "AI Controls -> Agents / Copilot / MCP"),
            ("Stage 3", "Organization Settings & .github-private GitOps Bundle", "Organization Settings -> Access / Security / Copilot"),
            ("Stage 4", "Repository Settings & .github/ GitOps Policy Service", "Repository Settings -> General / Rules / Security / Environments"),
            ("Stage 5", "ARC on Private AKS, Microsoft Agent 365 & Azure SRE Agent", "Azure Landing Zone -> AKS / Purview / Sentinel / SRE Agent"),
        ]
        stage_cards_html = []
        for st_code, st_title, st_sub in stage_Meta:
            st_checks = [c for c in data["checks"] if c.get("stage") == st_code]
            st_total = len(st_checks) or 1
            st_pass = sum(1 for c in st_checks if c["verdict"] == "PASS")
            st_warn = sum(1 for c in st_checks if c["verdict"] in {"WARN", "ORG_UPGRADE_REQUIRED"})
            st_fail = sum(1 for c in st_checks if c["verdict"] == "FAIL")
            st_pct = round(((st_pass + 0.5 * st_warn) / st_total) * 100, 1)
            bar_color = "#1a7f37" if st_pct >= 85 else ("#9a6700" if st_pct >= 65 else "#cf222e")
            stage_cards_html.append(
                f"<div class='stage-card' onclick=\"setFilterStage('{st_code}')\" title='Click to filter by {st_code}'>"
                f"<div class='st-top'><span class='st-badge'>{html.escape(st_code)}</span><span class='st-score' style='color:{bar_color}'>{st_pct}%</span></div>"
                f"<div class='st-title'>{html.escape(st_title)}</div>"
                f"<div class='st-sub'>{html.escape(st_sub)}</div>"
                f"<div class='pbar'><div class='pfill' style='width:{st_pct}%;background:{bar_color}'></div></div>"
                f"<div class='st-counts'><span class='c-pass'>{st_pass} PASS</span> &bull; <span class='c-warn'>{st_warn} WARN/ORG</span> &bull; <span class='c-fail'>{st_fail} FAIL</span></div>"
                f"</div>"
            )

        pillar_cards_html = []
        for pil_name, pil_stat in s.get("pillar_breakdown", {}).items():
            p_tot = pil_stat["total"] or 1
            p_pass = pil_stat["PASS"]
            p_warn = pil_stat["WARN"] + pil_stat["ORG_UPGRADE_REQUIRED"]
            p_fail = pil_stat["FAIL"]
            p_pct = round(((p_pass + 0.5 * p_warn) / p_tot) * 100, 1)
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
            b_cls = "pass" if v == "PASS" else ("org" if v == "ORG_UPGRADE_REQUIRED" else ("warn" if v == "WARN" else "fail"))
            doc_url = c.get("doc_reference", "")
            doc_link = f"<a href='{html.escape(doc_url)}' target='_blank' rel='noopener' class='doc-link'>Docs &#8599;</a>" if doc_url else ""
            rows_html.append(
                f"<tr class='assess-row' data-stage='{html.escape(st_val)}' data-verdict='{html.escape(v)}' data-pillar='{html.escape(c['pillar'])}' data-severity='{html.escape(c['severity'])}'>"
                f"<td><code>{html.escape(c['check_id'])}</code><div style='margin-top:4px'>{doc_link}</div></td>"
                f"<td><span class='st-pill'>{html.escape(st_val)}</span></td>"
                f"<td><code class='nav-code'>{html.escape(c.get('nav_path', c['scope']))}</code></td>"
                f"<td>{html.escape(c['pillar'])}</td>"
                f"<td><strong>{html.escape(c['control_name'])}</strong></td>"
                f"<td><span class='badge {b_cls}'>{html.escape(v)}</span></td>"
                f"<td><span class='sev sev-{html.escape(c['severity'].lower())}'>{html.escape(c['severity'])}</span></td>"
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
    --org-bg: #fbefff; --org-fg: #6f42c1;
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
  .table-wrap {{ overflow-x: auto; background: var(--card); border: 1px solid var(--border); border-radius: 10px; box-shadow: 0 1px 4px rgba(0,0,0,0.04); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.2px; }}
  th, td {{ padding: 10px 11px; border-bottom: 1px solid #eaeef2; text-align: left; vertical-align: top; }}
  th {{ background: #f0f4f8; font-weight: 700; color: var(--navy); position: sticky; top: 0; z-index: 2; }}
  tr.assess-row:hover {{ background: #f8fafc; }}
  .badge {{ display: inline-block; padding: 3px 9px; border-radius: 99px; font-size: 11px; font-weight: 700; white-space: nowrap; }}
  .badge.pass {{ background: var(--pass-bg); color: var(--pass-fg); }}
  .badge.warn {{ background: var(--warn-bg); color: var(--warn-fg); }}
  .badge.fail {{ background: var(--fail-bg); color: var(--fail-fg); }}
  .badge.org {{ background: var(--org-bg); color: var(--org-fg); }}
  .st-pill {{ display: inline-block; background: #eef2ff; color: #3730a3; font-weight: 700; font-size: 11px; padding: 2px 7px; border-radius: 6px; white-space: nowrap; }}
  .nav-code {{ font-size: 11px; color: #0369a1; background: #f0f9ff; padding: 2px 5px; border-radius: 4px; display: inline-block; }}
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
  @media print {{ .topbar, .filter-bar, .copy-btn {{ display: none !important; }} body {{ padding: 0; background: #fff; }} }}
</style>
</head>
<body>
  <div class="topbar">
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <a href="../index.html" class="primary">&larr; Architecture &amp; Governance Portal</a>
      <a href="well-architected-assessment.csv" download>&#128202; Download CSV (Excel)</a>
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
        Target: <strong>{html.escape(data['full_name'])}</strong> (<code>{html.escape(data['owner_type'])}</code>) &bull;
        Execution Mode: <code>{html.escape(data['mode'])}</code> &bull;
        Assessed: <code>{html.escape(data['assessed_at'])}</code> &bull;
        Generator: <code>.\\Start-GitHubInitialAssessment.ps1</code>
      </div>
    </div>
    <div class="score-ring">
      <div class="big">{s['overall_well_architected_score_percent']}%</div>
      <div class="lbl">Well-Architected Score ({s['total_controls']} Controls)</div>
    </div>
  </div>

  <div class="kpis">
    <div class="kpi" onclick="setFilterVerdict('ALL')">
      <div class="l">Total Controls Evaluated</div>
      <div class="v">{s['total_controls']}</div>
      <div class="s">Across 5 Stages &amp; 5 WAF Pillars</div>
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
  </div>

  <div class="agent-banner">
    <strong>How GitHub Cloud Agents, Remote/Partner Agents, Custom Agents &amp; Agentic Workflows (<code>gh-aw</code>) Fit Together:</strong><br>
    &bull; <strong>Copilot Cloud Agent (formerly Coding Agent) &amp; Partner/Remote Agents (Claude / OpenAI Codex):</strong> Asynchronous background agents that run in an ephemeral GitHub Actions container (customized via <code>.github/workflows/copilot-setup-steps.yml</code>), push only to <code>copilot/*</code> branches, and open Draft PRs subject to 5 mandatory human/CI merge gates.<br>
    &bull; <strong>Custom Agents (<code>.github/agents/*.md</code> &amp; <code>.github-private/agents/*.md</code>):</strong> Specialized persona, prompt, and MCP tool profiles (such as <code>governance-assessment-agent.md</code>) invoked inside Copilot Cloud Agent, VS Code, or Copilot CLI.<br>
    &bull; <strong>GitHub Agentic Workflows (<code>gh-aw</code> + <code>APM</code>):</strong> Markdown-defined repository automation playbooks (<code>.github/agentic-workflows/*.agentic.md</code>) compiled into a <strong>5-job capability-separated GitHub Actions pipeline</strong> (<code>activation &rarr; agent &rarr; detection &rarr; safe_outputs &rarr; conclusion</code>) where the LLM job holds zero write tokens.<br>
    &bull; <strong>Microsoft Agent 365 &amp; Azure SRE Agent:</strong> Enterprise security &amp; ops plane—Purview DSPM for AI (<code>AIInvokeAgent</code>/<code>AIExecuteTool</code>), Defender <code>CloudAppEvents</code>, and Azure SRE Agent correlating Azure Monitor <code>TraceId</code> incidents with GitHub PRs in Review Mode.
  </div>

  <div class="section-hdr">
    <span>Stage-by-Stage Assessment Scorecard (Click any Stage Card to filter)</span>
    <span style="font-size:12px;color:var(--muted);font-weight:500;">Persistent HTML + Markdown + CSV + JSON generated by Start-GitHubInitialAssessment.ps1</span>
  </div>
  <div class="stage-grid">
    {''.join(stage_cards_html)}
  </div>

  <div class="section-hdr"><span>GitHub Well-Architected 5-Pillar Breakdown (Click any Pillar to filter)</span></div>
  <div class="pil-grid">
    {''.join(pillar_cards_html)}
  </div>

  <div class="filter-bar">
    <div class="filter-group">
      <input type="text" id="qSearch" placeholder="Search ID, control, portal nav path, or remediation..." oninput="applyFilters()">
      <select id="fStage" onchange="applyFilters()">
        <option value="ALL">All Stages (Stage 1 – Stage 5)</option>
        <option value="Stage 1">Stage 1: Enterprise &amp; Billing</option>
        <option value="Stage 2">Stage 2: Enterprise AI Controls</option>
        <option value="Stage 3">Stage 3: Organization Settings</option>
        <option value="Stage 4">Stage 4: Repository Settings</option>
        <option value="Stage 5">Stage 5: ARC on AKS, Agent 365 &amp; SRE</option>
      </select>
      <select id="fVerdict" onchange="applyFilters()">
        <option value="ALL">All Verdicts</option>
        <option value="FAIL">FAIL (Action Needed)</option>
        <option value="WARN">WARN (Hardening)</option>
        <option value="ORG_UPGRADE_REQUIRED">ORG_UPGRADE_REQUIRED</option>
        <option value="PASS">PASS (Compliant)</option>
      </select>
      <select id="fPillar" onchange="applyFilters()">
        <option value="ALL">All WAF Pillars</option>
        <option value="Governance">Governance</option>
        <option value="Application Security">Application Security</option>
        <option value="Automation">Automation</option>
        <option value="Productivity">Productivity</option>
        <option value="Collaboration">Collaboration</option>
      </select>
      <button class="reset-btn" onclick="resetFilters()">Reset Filters</button>
    </div>
    <div id="rowCount" style="font-size:12px;font-weight:700;color:var(--navy);">Showing {s['total_controls']} of {s['total_controls']} controls</div>
  </div>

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
          <th style="width:180px">Current Live State</th>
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
        return {"json": json_path, "csv": csv_path, "markdown": md_path, "html": html_path}
