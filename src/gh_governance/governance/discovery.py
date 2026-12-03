"""Read-only GitHub Enterprise & Organization Discovery Engine.

Never mutates any resource. Collects enterprise settings, organizations, teams, repositories,
rulesets, GitHub Actions policies, Code Security Configurations, Copilot licensing/models/agents,
and audit log stream status into JSON and CSV inventories.
"""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from gh_governance.api import GitHubApiClient, GitHubApiError
from gh_governance.configuration import GovernanceConfig


def build_sample_inventory(config: GovernanceConfig) -> Dict[str, Any]:
    """Generate a realistic brownfield enterprise snapshot for offline demos, dry-runs, and tests."""
    ent = config.enterprise_slug
    return {
        "discovered_at": datetime.now(timezone.utc).isoformat(),
        "mode": "mock_snapshot",
        "enterprise": {
            "slug": ent,
            "deployment_model": "GHEC_EMU",
            "data_residency": "eu",
            "enterprise_owners_count": 3,
            "actions_default_workflow_permissions": "write",  # Intentional drift to showcase findings
            "actions_sha_pinning_required": False,
            "audit_log_streams": [
                {
                    "id": 101,
                    "stream_type": "Azure Event Hubs",
                    "enabled": True,
                    "stream_details": "evhns-gh-arc-audit-prod/github-enterprise-audit-logs",
                }
            ],
            "copilot_model_policies": {
                "default_availability": {"policy_state": "enabled"},  # Drift vs fail-closed 'disabled'
                "models": [
                    {"model_name": "gpt-4.1", "display_name": "GPT-4.1", "policy_state": "enabled"},
                    {"model_name": "gpt-5.3-codex", "display_name": "GPT-5.3-Codex", "policy_state": "enabled"},
                    {"model_name": "claude-sonnet-4", "display_name": "Claude Sonnet 4", "policy_state": "enabled"},
                    {"model_name": "claude-opus-4", "display_name": "Claude Opus 4", "policy_state": "enabled"},
                    {
                        "model_name": "legacy-preview-unvetted",
                        "display_name": "Legacy Preview Unvetted",
                        "policy_state": "enabled",
                    },
                ],
            },
            "copilot_feature_policies": {
                "default_availability": {"policy_state": "enabled"},  # Drift vs 'disabled'
            },
            "copilot_custom_agents_source": {
                "organization": {"id": 42001, "login": "enterprise-core"},
                "repository": {"id": 99001, "name": ".github-private", "full_name": "enterprise-core/.github-private"},
            },
            "code_security_configurations": [
                {
                    "id": 501,
                    "name": "enterprise-standard-default",
                    "enforcement": "enforced",
                    "secret_scanning": "enabled",
                    "secret_scanning_push_protection": "enabled",
                }
            ],
        },
        "organizations": [
            {
                "slug": "enterprise-core",
                "id": 42001,
                "default_repository_permission": "read",  # Drift vs 'none'
                "two_factor_requirement_enabled": True,
                "members_can_create_public_repositories": True,  # Critical drift!
                "outside_collaborators_count": 2,  # High drift!
                "actions_permissions": {
                    "allowed_actions": "all",  # High drift vs 'selected'
                    "sha_pinning_required": False,
                    "default_workflow_permissions": "write",
                    "can_approve_pull_request_reviews": False,
                },
                "rulesets": [
                    {
                        "id": 8801,
                        "name": "org-baseline-tier1-main-protection",
                        "target": "branch",
                        "enforcement": "active",
                    }
                ],
                "teams": [
                    {"slug": "platform-governance", "members_count": 6},
                    {"slug": "security-engineering", "members_count": 8},
                    {"slug": "app-engineering", "members_count": 85},
                ],
                "copilot_billing": {
                    "plan_type": "enterprise",
                    "seat_breakdown": {
                        "total": 120,
                        "active_this_cycle": 88,
                        "inactive_this_cycle": 32,
                        "pending_cancellation": 4,
                    },
                    "public_code_suggestions": "block",
                },
                "copilot_coding_agent": {"enabled_repositories": "selected"},
                "repositories": [
                    {
                        "name": "platform-payments-service",
                        "full_name": "enterprise-core/platform-payments-service",
                        "visibility": "internal",
                        "default_branch": "main",
                        "archived": False,
                        "tier": "tier-1-critical",
                        "secret_scanning": "enabled",
                        "push_protection": "enabled",
                        "dependabot_alerts": "enabled",
                        "signed_commits_required": True,
                        "codeowners_present": True,
                        "production_env_protected": True,
                    },
                    {
                        "name": "platform-shared-libraries",
                        "full_name": "enterprise-core/platform-shared-libraries",
                        "visibility": "internal",
                        "default_branch": "main",
                        "archived": False,
                        "tier": "tier-2-standard",
                        "secret_scanning": "enabled",
                        "push_protection": "disabled",  # Drift!
                        "dependabot_alerts": "enabled",
                        "signed_commits_required": False,
                        "codeowners_present": True,
                        "production_env_protected": True,
                    },
                    {
                        "name": "legacy-billing-exporter",
                        "full_name": "enterprise-core/legacy-billing-exporter",
                        "visibility": "public",  # Critical drift on internal org!
                        "default_branch": "master",
                        "archived": False,
                        "tier": "tier-2-standard",
                        "secret_scanning": "enabled",
                        "push_protection": "disabled",
                        "dependabot_alerts": "disabled",
                        "signed_commits_required": False,
                        "codeowners_present": False,
                        "production_env_protected": False,
                    },
                ],
            },
            {
                "slug": "enterprise-sandbox",
                "id": 42002,
                "default_repository_permission": "none",
                "two_factor_requirement_enabled": True,
                "members_can_create_public_repositories": False,
                "outside_collaborators_count": 0,
                "actions_permissions": {
                    "allowed_actions": "selected",
                    "sha_pinning_required": True,
                    "default_workflow_permissions": "read",
                    "can_approve_pull_request_reviews": False,
                },
                "rulesets": [],
                "teams": [{"slug": "sandbox-builders", "members_count": 24}],
                "copilot_billing": {
                    "plan_type": "enterprise",
                    "seat_breakdown": {
                        "total": 24,
                        "active_this_cycle": 21,
                        "inactive_this_cycle": 3,
                        "pending_cancellation": 0,
                    },
                    "public_code_suggestions": "block",
                },
                "copilot_coding_agent": {"enabled_repositories": "all"},
                "repositories": [
                    {
                        "name": "ai-governance-sandbox",
                        "full_name": "enterprise-sandbox/ai-governance-sandbox",
                        "visibility": "private",
                        "default_branch": "main",
                        "archived": False,
                        "tier": "tier-3-sandbox",
                        "secret_scanning": "enabled",
                        "push_protection": "enabled",
                        "dependabot_alerts": "enabled",
                        "signed_commits_required": False,
                        "codeowners_present": False,
                        "production_env_protected": False,
                    }
                ],
            },
        ],
    }


class DiscoveryEngine:
    """Read-only enterprise & organization discovery collector."""

    def __init__(self, client: Optional[GitHubApiClient], config: GovernanceConfig) -> None:
        self.client = client
        self.config = config

    def _safe_get(self, endpoint: str, default: Any = None) -> Any:
        if self.client is None:
            return default
        try:
            return self.client.get(endpoint)
        except GitHubApiError as exc:
            return {"_error": exc.message, "_status_code": exc.status_code}

    def discover(self, use_mock: bool = False) -> Dict[str, Any]:
        """Collect current GitHub Enterprise & Organization governance posture (strictly read-only)."""
        if use_mock or self.client is None:
            return build_sample_inventory(self.config)

        ent = self.config.enterprise_slug
        ent_data: Dict[str, Any] = {
            "slug": ent,
            "audit_log_streams": self._safe_get(f"/enterprises/{ent}/audit-log/streams", []),
            "copilot_model_policies": self._safe_get(f"/enterprises/{ent}/copilot/model-policies", {}),
            "copilot_feature_policies": self._safe_get(f"/enterprises/{ent}/copilot/feature-policies", {}),
            "copilot_custom_agents_source": self._safe_get(f"/enterprises/{ent}/copilot/custom-agents/source", {}),
            "code_security_configurations": self._safe_get(f"/enterprises/{ent}/code-security/configurations", []),
        }

        orgs_inventory: List[Dict[str, Any]] = []
        for org in self.config.organization_slugs:
            org_meta = self._safe_get(f"/orgs/{org}", {})
            actions_perm = self._safe_get(f"/orgs/{org}/actions/permissions", {})
            workflow_perm = self._safe_get(f"/orgs/{org}/actions/permissions/workflow", {})
            rulesets = self._safe_get(f"/orgs/{org}/rulesets", [])
            copilot_billing = self._safe_get(f"/orgs/{org}/copilot/billing", {})
            coding_agent = self._safe_get(f"/orgs/{org}/copilot/coding-agent/permissions", {})
            repos_raw = self.client.get_paginated(f"/orgs/{org}/repos") if self.client else []

            repos = []
            for r in repos_raw:
                sec = r.get("security_and_analysis") or {}
                props = r.get("custom_properties") or {}
                repos.append(
                    {
                        "name": r.get("name"),
                        "full_name": r.get("full_name"),
                        "visibility": r.get("visibility", "private" if r.get("private") else "public"),
                        "default_branch": r.get("default_branch", "main"),
                        "archived": bool(r.get("archived", False)),
                        "tier": props.get("repository_tier", "tier-2-standard"),
                        "secret_scanning": (sec.get("secret_scanning") or {}).get("status", "disabled"),
                        "push_protection": (sec.get("secret_scanning_push_protection") or {}).get("status", "disabled"),
                        "dependabot_alerts": (sec.get("dependabot_security_updates") or {}).get("status", "disabled"),
                    }
                )

            orgs_inventory.append(
                {
                    "slug": org,
                    "id": org_meta.get("id"),
                    "default_repository_permission": org_meta.get("default_repository_permission"),
                    "two_factor_requirement_enabled": org_meta.get("two_factor_requirement_enabled"),
                    "members_can_create_public_repositories": org_meta.get("members_can_create_public_repositories"),
                    "actions_permissions": {
                        "allowed_actions": actions_perm.get("allowed_actions"),
                        "sha_pinning_required": actions_perm.get("sha_pinning_required"),
                        "default_workflow_permissions": workflow_perm.get("default_workflow_permissions"),
                        "can_approve_pull_request_reviews": workflow_perm.get("can_approve_pull_request_reviews"),
                    },
                    "rulesets": rulesets if isinstance(rulesets, list) else [],
                    "copilot_billing": copilot_billing if isinstance(copilot_billing, dict) else {},
                    "copilot_coding_agent": coding_agent if isinstance(coding_agent, dict) else {},
                    "repositories": repos,
                }
            )

        return {
            "discovered_at": datetime.now(timezone.utc).isoformat(),
            "mode": "live_readonly",
            "enterprise": ent_data,
            "organizations": orgs_inventory,
        }

    @staticmethod
    def export_inventory(inventory: Dict[str, Any], out_dir: str | Path) -> Dict[str, Path]:
        """Export baseline inventory to both JSON and flattened repository CSV."""
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        json_path = out / "discovery-inventory.json"
        csv_path = out / "discovery-repositories.csv"

        json_path.write_text(json.dumps(inventory, indent=2), encoding="utf-8")

        rows: List[Dict[str, Any]] = []
        for org in inventory.get("organizations", []):
            for repo in org.get("repositories", []):
                rows.append(
                    {
                        "organization": org.get("slug"),
                        "repository": repo.get("name"),
                        "tier": repo.get("tier"),
                        "visibility": repo.get("visibility"),
                        "default_branch": repo.get("default_branch"),
                        "archived": repo.get("archived"),
                        "secret_scanning": repo.get("secret_scanning"),
                        "push_protection": repo.get("push_protection"),
                        "dependabot_alerts": repo.get("dependabot_alerts"),
                    }
                )

        fieldnames = [
            "organization",
            "repository",
            "tier",
            "visibility",
            "default_branch",
            "archived",
            "secret_scanning",
            "push_protection",
            "dependabot_alerts",
        ]
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)

        return {"json": json_path, "csv": csv_path}
