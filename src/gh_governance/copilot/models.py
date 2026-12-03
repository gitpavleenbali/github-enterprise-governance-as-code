"""Dynamic GitHub Copilot Model Governance Manager.

Queries live available models from GitHub Enterprise AI Controls APIs before planning or
applying updates. Never assumes a static hardcoded model list is valid in the target enterprise.

Verified REST endpoints (X-GitHub-Api-Version: 2026-03-10):
  - GET/PATCH /enterprises/{enterprise}/copilot/model-policies
  - GET/PATCH /enterprises/{enterprise}/copilot/apps/model-policies
  - GET/PATCH /enterprises/{enterprise}/copilot/fusion/model-policies
  - GET/PATCH /orgs/{org}/copilot/model-policies
"""

from __future__ import annotations

from typing import Any, Dict, List

from gh_governance.api import GitHubApiClient
from gh_governance.configuration import GovernanceConfig


class CopilotModelPolicyManager:
    """Discovers, validates, plans, and converges Enterprise/Org/App/Fusion model policies."""

    def __init__(self, client: GitHubApiClient, config: GovernanceConfig) -> None:
        self.client = client
        self.config = config

    def discover_enterprise_models(self) -> Dict[str, Any]:
        ent = self.config.enterprise_slug
        return self.client.get(f"/enterprises/{ent}/copilot/model-policies") or {
            "default_availability": {"policy_state": "disabled"},
            "models": [],
        }

    def discover_apps_models(self) -> Dict[str, Any]:
        ent = self.config.enterprise_slug
        return self.client.get(f"/enterprises/{ent}/copilot/apps/model-policies") or {"models": []}

    def discover_fusion_models(self) -> Dict[str, Any]:
        ent = self.config.enterprise_slug
        return self.client.get(f"/enterprises/{ent}/copilot/fusion/model-policies") or {"models": []}

    def discover_org_models(self, org: str) -> Dict[str, Any]:
        return self.client.get(f"/orgs/{org}/copilot/model-policies") or {
            "default_availability": {"policy_state": "disabled", "editable": False},
            "models": [],
        }

    def plan_enterprise_models(self) -> Dict[str, Any]:
        """Compare declared config/ai-models.yaml against live enterprise catalog."""
        live = self.discover_enterprise_models()
        live_by_name = {m["model_name"]: m for m in live.get("models", [])}
        desired_cfg = self.config.ai_models.get("enterprise_model_policy", {})
        desired_default = desired_cfg.get("default_availability", "disabled")
        live_default = (live.get("default_availability") or {}).get("policy_state")

        desired_states: Dict[str, str] = {}
        for bucket in ("approved_models", "delegated_models", "prohibited_models"):
            for entry in desired_cfg.get(bucket, []):
                desired_states[entry["model_name"]] = entry["policy_state"]

        changes: List[Dict[str, Any]] = []
        unknown_models: List[str] = []
        preview_models: List[str] = []

        for name, live_entry in live_by_name.items():
            if "preview" in name.lower() or "preview" in live_entry.get("display_name", "").lower():
                preview_models.append(name)

        for model_name, target_state in desired_states.items():
            if model_name not in live_by_name:
                unknown_models.append(model_name)
                continue
            current_state = live_by_name[model_name].get("policy_state")
            if current_state != target_state:
                changes.append(
                    {
                        "model_name": model_name,
                        "current_state": current_state,
                        "desired_state": target_state,
                    }
                )

        default_changed = live_default != desired_default
        return {
            "enterprise": self.config.enterprise_slug,
            "live_model_count": len(live_by_name),
            "default_availability": {
                "current": live_default,
                "desired": desired_default,
                "changed": default_changed,
            },
            "model_changes": changes,
            "unknown_declared_models": unknown_models,
            "preview_models_detected": preview_models,
            "has_changes": default_changed or bool(changes),
        }

    def apply_enterprise_models(self) -> Dict[str, Any]:
        """Apply validated model policy changes (respects client.dry_run)."""
        plan = self.plan_enterprise_models()
        desired_cfg = self.config.ai_models.get("enterprise_model_policy", {})

        if plan["unknown_declared_models"] and desired_cfg.get("reject_unknown_models", True):
            # Only apply validated known models and surface unknown models explicitly
            plan["warning"] = (
                f"Skipped unverified models not returned by enterprise catalog: "
                f"{plan['unknown_declared_models']}"
            )

        if not plan["has_changes"]:
            return {"status": "in_sync", "plan": plan}

        payload: Dict[str, Any] = {}
        if plan["default_availability"]["changed"]:
            payload["default_availability"] = {
                "policy_state": plan["default_availability"]["desired"]
            }
        if plan["model_changes"]:
            payload["models"] = [
                {"model_name": c["model_name"], "policy_state": c["desired_state"]}
                for c in plan["model_changes"]
            ]

        ent = self.config.enterprise_slug
        response = self.client.request(
            "PATCH",
            f"/enterprises/{ent}/copilot/model-policies",
            json_body=payload,
            reason="Converge enterprise Copilot model policies",
        )
        return {"status": "applied" if not self.client.dry_run else "planned", "plan": plan, "response": response}

    def reconcile_org_models(self, org: str) -> Dict[str, Any]:
        """Reconcile organization-level model overrides without touching enterprise-locked models."""
        overrides = [
            o for o in self.config.ai_models.get("organization_overrides", []) if o.get("organization") == org
        ]
        if not overrides:
            return {"organization": org, "status": "no_overrides_configured"}

        live = self.discover_org_models(org)
        live_by_name = {m["model_name"]: m for m in live.get("models", [])}
        override_cfg = overrides[0]
        updates: List[Dict[str, str]] = []
        skipped_locked: List[str] = []

        for model_spec in override_cfg.get("models", []):
            name = model_spec["model_name"]
            desired = model_spec["policy_state"]
            current = live_by_name.get(name)
            if not current:
                continue
            if current.get("editable") is False:
                skipped_locked.append(name)
                continue
            if current.get("policy_state") != desired:
                updates.append({"model_name": name, "policy_state": desired})

        if not updates:
            return {"organization": org, "status": "in_sync", "skipped_locked": skipped_locked}

        res = self.client.request(
            "PATCH",
            f"/orgs/{org}/copilot/model-policies",
            json_body={"models": updates},
            reason=f"Reconcile org '{org}' Copilot model policy overrides",
        )
        return {
            "organization": org,
            "status": "applied" if not self.client.dry_run else "planned",
            "updates": updates,
            "skipped_locked": skipped_locked,
            "response": res,
        }
