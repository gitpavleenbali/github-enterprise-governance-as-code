"""GitHub Copilot Cloud Agent & Custom Agents Enterprise Governance Manager.

Verified REST endpoints (X-GitHub-Api-Version: 2026-03-10):
  - PUT  /enterprises/{enterprise}/copilot/policies/coding_agent
  - POST /enterprises/{enterprise}/copilot/policies/coding_agent/organizations
  - GET/PUT /orgs/{org}/copilot/coding-agent/permissions  (Public Preview - feature flagged)
  - GET/PUT /enterprises/{enterprise}/copilot/custom-agents/source
  - GET     /enterprises/{enterprise}/copilot/custom-agents
"""

from __future__ import annotations

from typing import Any, Dict, List

from gh_governance.api import GitHubApiClient
from gh_governance.configuration import GovernanceConfig


class CopilotAgentGovernanceManager:
    """Governs Copilot Cloud Agent boundaries and enterprise `.github-private` custom agents."""

    def __init__(self, client: GitHubApiClient, config: GovernanceConfig) -> None:
        self.client = client
        self.config = config

    def reconcile_enterprise_cloud_agent(self) -> Dict[str, Any]:
        ent = self.config.enterprise_slug
        cloud_cfg = self.config.agents.get("cloud_agent", {})
        state = cloud_cfg.get("enterprise_policy_state", "enabled_for_selected_orgs")
        selected_orgs = cloud_cfg.get("enabled_organizations", [])

        actions: List[Dict[str, Any]] = []
        res_policy = self.client.request(
            "PUT",
            f"/enterprises/{ent}/copilot/policies/coding_agent",
            json_body={"policy_state": state},
            reason=f"Set enterprise Copilot Cloud Agent policy to '{state}'",
        )
        actions.append({"step": "enterprise_coding_agent_policy", "result": res_policy})

        if state == "enabled_for_selected_orgs" and selected_orgs:
            res_orgs = self.client.request(
                "POST",
                f"/enterprises/{ent}/copilot/policies/coding_agent/organizations",
                json_body={"organizations": selected_orgs},
                reason="Bind selected organizations to enterprise Copilot Cloud Agent policy",
            )
            actions.append({"step": "selected_organizations", "organizations": selected_orgs, "result": res_orgs})

        return {"enterprise": ent, "policy_state": state, "actions": actions}

    def reconcile_org_cloud_agent_permissions(self, org: str) -> Dict[str, Any]:
        """Apply org-level Cloud Agent repo scoping (Public Preview API; requires feature flag)."""
        flags = self.config.copilot.get("feature_flags", {})
        if not flags.get("enable_coding_agent_org_permissions_preview_api", False):
            return {
                "organization": org,
                "status": "skipped_feature_flag_disabled",
                "preview_api": "/orgs/{org}/copilot/coding-agent/permissions",
            }

        org_specs = self.config.agents.get("cloud_agent", {}).get("organization_repository_policies", [])
        match = next((s for s in org_specs if s.get("organization") == org), None)
        if not match:
            return {"organization": org, "status": "no_policy_configured"}

        desired_scope = match.get("enabled_repositories", "selected")
        current = self.client.get(f"/orgs/{org}/copilot/coding-agent/permissions") or {}
        if current.get("enabled_repositories") == desired_scope:
            return {"organization": org, "status": "in_sync", "enabled_repositories": desired_scope}

        res = self.client.request(
            "PUT",
            f"/orgs/{org}/copilot/coding-agent/permissions",
            json_body={"enabled_repositories": desired_scope},
            reason=f"Set Cloud Agent repo policy for org '{org}' to '{desired_scope}'",
        )
        return {
            "organization": org,
            "status": "applied" if not self.client.dry_run else "planned",
            "enabled_repositories": desired_scope,
            "response": res,
        }

    def reconcile_custom_agents_source(self, organization_id: int) -> Dict[str, Any]:
        """Configure enterprise `.github-private` repository as source for custom agents & managed settings."""
        ent = self.config.enterprise_slug
        custom_cfg = self.config.agents.get("custom_agents", {})
        create_ruleset = bool(custom_cfg.get("auto_create_protection_ruleset", True))

        current = self.client.get(f"/enterprises/{ent}/copilot/custom-agents/source") or {}
        current_org_id = (current.get("organization") or {}).get("id")
        if current_org_id == organization_id:
            return {
                "enterprise": ent,
                "status": "in_sync",
                "source_repository": (current.get("repository") or {}).get("full_name"),
            }

        res = self.client.request(
            "PUT",
            f"/enterprises/{ent}/copilot/custom-agents/source",
            json_body={
                "organization_id": organization_id,
                "create_ruleset": create_ruleset,
            },
            reason="Bind enterprise .github-private source org and protection ruleset",
        )
        return {
            "enterprise": ent,
            "status": "applied" if not self.client.dry_run else "planned",
            "organization_id": organization_id,
            "create_ruleset": create_ruleset,
            "response": res,
        }
