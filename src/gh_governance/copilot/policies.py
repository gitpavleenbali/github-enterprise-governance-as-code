"""Enterprise Copilot Feature Policies, Managed Settings Validation, MCP Governance & Seat Lifecycle."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from gh_governance.api import GitHubApiClient
from gh_governance.configuration import GovernanceConfig

# Verified supported keys from https://docs.github.com/en/copilot/reference/enterprise-administrators/enterprise-managed-settings
KNOWN_MANAGED_SETTINGS_KEYS = {
    "permissions",
    "features",
    "model",
    "fusionTier",
    "autoTier",
    "communication",
    "enabledPlugins",
    "extraKnownMarketplaces",
    "strictKnownMarketplaces",
    "strictPluginOnlyCustomization",
    "telemetry",
    "remoteControl",
    "forceRemoteSettingsRefresh",
    "allowedMcpServers",
    "deniedMcpServers",
    "sandbox",
}


def validate_managed_settings(settings: Dict[str, Any]) -> List[str]:
    """Validate copilot/managed-settings.json against official GitHub schema & Zero Trust guardrails."""
    issues: List[str] = []
    if not isinstance(settings, dict):
        return ["managed-settings.json root must be a JSON object"]

    unknown = set(settings.keys()) - KNOWN_MANAGED_SETTINGS_KEYS
    if unknown:
        issues.append(f"Unsupported managed-settings.json top-level keys: {sorted(unknown)}")

    perms = settings.get("permissions", {})
    if not isinstance(perms, dict):
        issues.append("'permissions' must be an object")
    else:
        if perms.get("disableBypassPermissionsMode") is not True:
            issues.append(
                "Zero Trust violation: permissions.disableBypassPermissionsMode must be true to block YOLO/bypass mode"
            )
        if perms.get("defaultMode") not in {None, "ask", "plan"}:
            issues.append(
                f"Risky permissions.defaultMode='{perms.get('defaultMode')}': recommend 'ask' or 'plan'"
            )

    if settings.get("forceRemoteSettingsRefresh") is not True:
        issues.append("Recommend forceRemoteSettingsRefresh=true to prevent stale local client policy")

    allowed = {s.get("name") for s in settings.get("allowedMcpServers", []) if isinstance(s, dict)}
    denied = {s.get("name") for s in settings.get("deniedMcpServers", []) if isinstance(s, dict)}
    overlap = allowed & denied
    if overlap:
        issues.append(f"Conflicting MCP entries present in both allowedMcpServers and deniedMcpServers: {sorted(overlap)}")

    return issues


class CopilotPolicyAndSeatManager:
    """Manages enterprise feature policies (preview-flagged), MCP posture, and Copilot seat hygiene."""

    def __init__(self, client: GitHubApiClient, config: GovernanceConfig) -> None:
        self.client = client
        self.config = config

    def reconcile_enterprise_feature_policies(self) -> Dict[str, Any]:
        """Reconcile GET/PATCH /enterprises/{enterprise}/copilot/feature-policies (Public Preview)."""
        flags = self.config.copilot.get("feature_flags", {})
        if not flags.get("enable_enterprise_feature_policies_preview_api", False):
            return {
                "status": "skipped_feature_flag_disabled",
                "endpoint": "/enterprises/{enterprise}/copilot/feature-policies",
            }

        ent = self.config.enterprise_slug
        desired_state = (
            self.config.copilot.get("enterprise_copilot", {})
            .get("feature_policies", {})
            .get("default_availability", "disabled")
        )
        endpoint = f"/enterprises/{ent}/copilot/feature-policies"
        current = self.client.get(endpoint) or {}
        current_state = (current.get("default_availability") or {}).get("policy_state")
        if current_state == desired_state:
            return {"status": "in_sync", "default_availability": desired_state}

        res = self.client.request(
            "PATCH",
            endpoint,
            json_body={"default_availability": {"policy_state": desired_state}},
            reason=f"Set enterprise Copilot default feature availability to '{desired_state}'",
        )
        return {
            "status": "applied" if not self.client.dry_run else "planned",
            "current": current_state,
            "desired": desired_state,
            "response": res,
        }

    def analyze_seat_utilization(
        self,
        org: str,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Identify active, inactive (>threshold days), and never-used Copilot seats for license optimization."""
        threshold_days = int(
            self.config.copilot.get("enterprise_copilot", {})
            .get("seat_management", {})
            .get("inactive_seat_reclamation_days", 30)
        )
        cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=threshold_days)

        billing = self.client.get(f"/orgs/{org}/copilot/billing") or {}
        seats = self.client.get_paginated(
            f"/orgs/{org}/copilot/billing/seats", items_key="seats"
        )

        inactive_users: List[Dict[str, Any]] = []
        never_used_users: List[str] = []
        active_count = 0

        for seat in seats:
            login = (seat.get("assignee") or {}).get("login", "unknown")
            last_act = seat.get("last_activity_at")
            if not last_act:
                never_used_users.append(login)
                inactive_users.append(
                    {"login": login, "last_activity_at": None, "reason": "never_used"}
                )
                continue
            dt = datetime.fromisoformat(last_act.replace("Z", "+00:00"))
            if dt < cutoff:
                inactive_users.append(
                    {
                        "login": login,
                        "last_activity_at": last_act,
                        "last_activity_editor": seat.get("last_activity_editor"),
                        "reason": f"inactive_over_{threshold_days}_days",
                    }
                )
            else:
                active_count += 1

        total = len(seats)
        utilization_pct = round((active_count / total) * 100, 1) if total else 0.0
        return {
            "organization": org,
            "plan_type": billing.get("plan_type", "enterprise"),
            "total_seats": total,
            "active_seats": active_count,
            "inactive_seats_count": len(inactive_users),
            "never_used_count": len(never_used_users),
            "utilization_percent": utilization_pct,
            "threshold_days": threshold_days,
            "reclamation_candidates": inactive_users,
        }
