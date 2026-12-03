"""Enterprise and Organization Code Security Configurations automation.

Uses official GitHub REST API endpoints (X-GitHub-Api-Version: 2026-03-10):
  - GET/POST /enterprises/{enterprise}/code-security/configurations
  - GET/POST /orgs/{org}/code-security/configurations
  - PATCH    /orgs/{org}/code-security/configurations/{configuration_id}
  - POST     /orgs/{org}/code-security/configurations/{configuration_id}/attach

Explicitly checks GHAS Code Security and Secret Protection license flags before attempting
to enable licensed features so deployments do not fail silently or assume universal licensing.
"""

from __future__ import annotations

from typing import Any, Dict, List

from gh_governance.api import GitHubApiClient
from gh_governance.configuration import GovernanceConfig


class CodeSecurityManager:
    """Idempotently reconciles Enterprise and Organization Code Security Configurations."""

    def __init__(self, client: GitHubApiClient, config: GovernanceConfig) -> None:
        self.client = client
        self.config = config

    def _build_payload(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        licensing = self.config.security.get("licensing", {})
        ghas_code = bool(licensing.get("ghas_code_security_licensed", False))
        ghas_secret = bool(licensing.get("ghas_secret_protection_licensed", False))
        reachability_ok = bool(licensing.get("dependabot_reachability_licensed", False))

        settings = dict(spec.get("settings", {}))
        if licensing.get("enforce_license_check_before_apply", True):
            if not ghas_code:
                settings["code_security"] = "disabled"
                settings["code_scanning_default_setup"] = "disabled"
            if not ghas_secret:
                settings["secret_protection"] = "disabled"
                settings["secret_scanning"] = "disabled"
                settings["secret_scanning_push_protection"] = "disabled"
            if not reachability_ok and "dependabot_reachability" in settings:
                settings["dependabot_reachability"] = "not_set"

        payload: Dict[str, Any] = {
            "name": spec["name"],
            "description": spec.get("description", ""),
            "enforcement": spec.get("enforcement", "enforced"),
        }
        payload.update(settings)
        return payload

    def list_enterprise_configurations(self) -> List[Dict[str, Any]]:
        ent = self.config.enterprise_slug
        result = self.client.get(f"/enterprises/{ent}/code-security/configurations")
        return result if isinstance(result, list) else []

    def list_org_configurations(self, org: str) -> List[Dict[str, Any]]:
        result = self.client.get(f"/orgs/{org}/code-security/configurations")
        return result if isinstance(result, list) else []

    def plan_and_apply(self, org: str | None = None) -> List[Dict[str, Any]]:
        """Reconcile all configured security configurations idempotently (dry-run aware)."""
        results: List[Dict[str, Any]] = []
        ent = self.config.enterprise_slug
        existing_ent = {c["name"]: c for c in self.list_enterprise_configurations()}
        existing_org = {c["name"]: c for c in (self.list_org_configurations(org) if org else [])}

        for spec in self.config.security.get("security_configurations", []):
            scope = spec.get("scope", "enterprise")
            payload = self._build_payload(spec)
            name = spec["name"]

            if scope == "enterprise":
                existing = existing_ent.get(name)
                if existing:
                    endpoint = f"/enterprises/{ent}/code-security/configurations/{existing['id']}"
                    res = self.client.request(
                        "PATCH",
                        endpoint,
                        json_body=payload,
                        reason=f"Reconcile enterprise code security configuration '{name}'",
                    )
                    results.append({"name": name, "scope": scope, "action": "update", "result": res})
                else:
                    endpoint = f"/enterprises/{ent}/code-security/configurations"
                    res = self.client.request(
                        "POST",
                        endpoint,
                        json_body=payload,
                        reason=f"Create enterprise code security configuration '{name}'",
                    )
                    results.append({"name": name, "scope": scope, "action": "create", "result": res})
            elif scope == "organization" and org:
                existing = existing_org.get(name)
                if existing:
                    endpoint = f"/orgs/{org}/code-security/configurations/{existing['id']}"
                    res = self.client.request(
                        "PATCH",
                        endpoint,
                        json_body=payload,
                        reason=f"Reconcile org code security configuration '{name}'",
                    )
                    results.append({"name": name, "scope": scope, "action": "update", "result": res})
                else:
                    endpoint = f"/orgs/{org}/code-security/configurations"
                    res = self.client.request(
                        "POST",
                        endpoint,
                        json_body=payload,
                        reason=f"Create org code security configuration '{name}'",
                    )
                    results.append({"name": name, "scope": scope, "action": "create", "result": res})

        return results
