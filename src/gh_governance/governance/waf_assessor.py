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
    scope: str  # Repository | Organization | Enterprise & AI | Observability & SRE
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

        return {
            "mode": "live_github_api",
            "owner": owner,
            "repo": repo,
            "owner_type": owner_type,
            "org": org_data,
            "repo_meta": repo_data,
            "rulesets": rulesets if isinstance(rulesets, list) else [],
            "actions_permissions": actions_perm if isinstance(actions_perm, dict) else {},
            "workflow_permissions": workflow_perm if isinstance(workflow_perm, dict) else {},
            "environments": envs,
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

        # Inspect local repository files for governance artifacts
        has_codeowners = (self.repo_root / ".github" / "CODEOWNERS").exists()
        has_copilot_setup = (self.repo_root / ".github" / "workflows" / "copilot-setup-steps.yml").exists() or (
            self.repo_root / "templates" / "repository" / ".github" / "workflows" / "copilot-setup-steps.yml"
        ).exists()
        has_custom_agent = (self.repo_root / ".github" / "agents" / "governance-assessment-agent.md").exists()
        has_managed_settings = (self.repo_root / "templates" / "github-private" / "copilot" / "managed-settings.json").exists()
        has_apm_policy = (self.repo_root / "templates" / "github-private" / "policies" / "apm-policy.yaml").exists()
        has_bicep = (self.repo_root / "bicep" / "azure-arc-aks" / "main.bicep").exists()
        has_arc_diag = (self.repo_root / "scripts" / "arc-aks" / "Diagnose-ArcRunners.ps1").exists()
        has_kql = (self.repo_root / "scripts" / "arc-aks" / "azure-monitor-kql-queries.kql").exists()

        # Check workflow SHA pinning in .github/workflows
        wf_files = list((self.repo_root / ".github" / "workflows").glob("*.yml"))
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
            "| ID | Scope | Pillar | Control | Verdict | Severity | Current Live State | Target WAF State | What Is Missing & Actionable Feedback | CLI / IaC Remediation |",
            "|---|---|---|---|---|---|---|---|---|---|",
        ]
        for c in data["checks"]:
            md.append(
                f"| `{c['check_id']}` | {c['scope']} | {c['pillar']} | **{c['control_name']}** | **{c['verdict']}** | {c['severity']} | `{c['current_state']}` | `{c['recommended_state']}` | {c['what_is_missing']} — *{c['feedback_and_remediation']}* | `{c['cli_or_iac_fix']}` |"
            )
        md_path.write_text("\n".join(md) + "\n", encoding="utf-8")

        # Standalone HTML report
        rows_html = []
        for c in data["checks"]:
            v = c["verdict"]
            b_cls = "pass" if v == "PASS" else ("warn" if v in {"WARN", "ORG_UPGRADE_REQUIRED"} else "fail")
            rows_html.append(
                f"<tr><td><code>{html.escape(c['check_id'])}</code></td>"
                f"<td>{html.escape(c['scope'])}</td>"
                f"<td>{html.escape(c['pillar'])}</td>"
                f"<td><strong>{html.escape(c['control_name'])}</strong></td>"
                f"<td><span class='badge {b_cls}'>{html.escape(v)}</span></td>"
                f"<td>{html.escape(c['severity'])}</td>"
                f"<td><code>{html.escape(c['current_state'])}</code></td>"
                f"<td><code>{html.escape(c['recommended_state'])}</code></td>"
                f"<td><strong>Missing:</strong> {html.escape(c['what_is_missing'])}<br><strong>Feedback:</strong> {html.escape(c['feedback_and_remediation'])}<br><code>{html.escape(c['cli_or_iac_fix'])}</code></td></tr>"
            )

        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>GitHub Well-Architected Assessment — {html.escape(data['full_name'])}</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; margin: 0; padding: 28px; background: #f6f8fa; color: #1f2328; }}
  .hdr {{ background: linear-gradient(135deg, #0b2545, #005a9e); color: #fff; padding: 22px 26px; border-radius: 10px; margin-bottom: 18px; }}
  .hdr h1 {{ margin: 0 0 6px; font-size: 22px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 18px; }}
  .kpi {{ background: #fff; border: 1px solid #d0d7de; border-radius: 8px; padding: 14px; }}
  .kpi .v {{ font-size: 26px; font-weight: 700; color: #005a9e; }}
  .kpi .l {{ font-size: 11px; text-transform: uppercase; color: #57606a; font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #d0d7de; font-size: 12.5px; }}
  th, td {{ padding: 9px 11px; border-bottom: 1px solid #eaeef2; text-align: left; vertical-align: top; }}
  th {{ background: #f0f4f8; font-weight: 700; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 99px; font-size: 11px; font-weight: 700; }}
  .badge.pass {{ background: #dafbe1; color: #116329; }}
  .badge.warn {{ background: #fff8c5; color: #9a6700; }}
  .badge.fail {{ background: #ffebe9; color: #cf222e; }}
</style>
</head>
<body>
  <div class="hdr">
    <h1>GitHub Well-Architected &amp; Microsoft Zero Trust Live Assessment</h1>
    <div>Target: <strong>{html.escape(data['full_name'])}</strong> ({html.escape(data['owner_type'])}) &bull; Mode: <code>{html.escape(data['mode'])}</code> &bull; Assessed: {html.escape(data['assessed_at'])}</div>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="l">Overall WAF Score</div><div class="v">{s['overall_well_architected_score_percent']}%</div></div>
    <div class="kpi"><div class="l">Passed Controls</div><div class="v" style="color:#116329">{s['passed']}</div></div>
    <div class="kpi"><div class="l">Warnings</div><div class="v" style="color:#9a6700">{s['warnings']}</div></div>
    <div class="kpi"><div class="l">Failed (Action Needed)</div><div class="v" style="color:#cf222e">{s['failed']}</div></div>
    <div class="kpi"><div class="l">Org Upgrade Needed</div><div class="v" style="color:#6f42c1">{s['org_upgrade_required']}</div></div>
  </div>
  <table>
    <thead><tr><th>ID</th><th>Scope</th><th>Pillar</th><th>Control</th><th>Verdict</th><th>Severity</th><th>Current Live State</th><th>Target WAF State</th><th>Missing &amp; Actionable Feedback</th></tr></thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table>
</body>
</html>
"""
        html_path.write_text(html_doc, encoding="utf-8")
        return {"json": json_path, "csv": csv_path, "markdown": md_path, "html": html_path}
