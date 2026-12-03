"""Loads, validates, and resolves all declarative YAML governance policy files."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional

import jsonschema
import yaml

from gh_governance.authentication import AuthProvider


class ConfigValidationError(ValueError):
    """Raised when one or more governance YAML files fail schema or policy integrity checks."""

    def __init__(self, errors: List[str]) -> None:
        self.errors = errors
        super().__init__("Governance configuration validation failed:\n- " + "\n- ".join(errors))


REQUIRED_CONFIG_FILES = [
    "enterprise.yaml",
    "organizations.yaml",
    "identity.yaml",
    "repositories.yaml",
    "rulesets.yaml",
    "security.yaml",
    "actions.yaml",
    "copilot.yaml",
    "ai-models.yaml",
    "agents.yaml",
    "mcp.yaml",
    "billing-reporting.yaml",
    "arc-aks.yaml",
    "exceptions.yaml",
]


@dataclass
class GovernanceConfig:
    config_dir: Path
    enterprise: Dict[str, Any]
    organizations: Dict[str, Any]
    identity: Dict[str, Any]
    repositories: Dict[str, Any]
    rulesets: Dict[str, Any]
    security: Dict[str, Any]
    actions: Dict[str, Any]
    copilot: Dict[str, Any]
    ai_models: Dict[str, Any]
    agents: Dict[str, Any]
    mcp: Dict[str, Any]
    billing_reporting: Dict[str, Any]
    arc_aks: Dict[str, Any]
    exceptions: Dict[str, Any]

    @property
    def enterprise_slug(self) -> str:
        return str(self.enterprise["enterprise"]["slug"])

    @property
    def organization_slugs(self) -> List[str]:
        return [o["slug"] for o in self.organizations.get("organizations", [])]

    def resolve_repository_baseline(self, tier_name: str) -> Dict[str, Any]:
        tiers = self.repositories.get("tiers", {})
        if tier_name not in tiers:
            raise KeyError(f"Unknown repository tier '{tier_name}'. Valid: {sorted(tiers.keys())}")
        return dict(tiers[tier_name])

    def active_exceptions(self, as_of: Optional[date] = None) -> List[Dict[str, Any]]:
        today = as_of or date.today()
        active: List[Dict[str, Any]] = []
        for exc in self.exceptions.get("exceptions", []):
            expires = date.fromisoformat(str(exc["expires_on"]))
            if exc.get("status") == "active" and expires >= today:
                active.append(exc)
        return active

    def expired_exceptions(self, as_of: Optional[date] = None) -> List[Dict[str, Any]]:
        today = as_of or date.today()
        expired: List[Dict[str, Any]] = []
        for exc in self.exceptions.get("exceptions", []):
            expires = date.fromisoformat(str(exc["expires_on"]))
            if exc.get("status") == "active" and expires < today:
                expired.append(exc)
        return expired


def load_governance_config(config_dir: str | Path) -> GovernanceConfig:
    """Load and validate all governance YAML files against schema and security invariants."""
    base = Path(config_dir)
    if not base.exists():
        raise ConfigValidationError([f"Configuration directory does not exist: {base}"])

    schema_path = base / "schemas" / "governance-policy.schema.json"
    schema: Optional[Dict[str, Any]] = None
    if schema_path.exists():
        schema = json.loads(schema_path.read_text(encoding="utf-8"))

    errors: List[str] = []
    loaded: Dict[str, Dict[str, Any]] = {}

    for filename in REQUIRED_CONFIG_FILES:
        fpath = base / filename
        if not fpath.exists():
            errors.append(f"Missing required policy file: {filename}")
            continue
        raw_text = fpath.read_text(encoding="utf-8")
        secret_hits = AuthProvider.validate_no_hardcoded_secrets(raw_text)
        for hit in secret_hits:
            errors.append(f"{filename}: {hit}")

        try:
            data = yaml.safe_load(raw_text)
        except yaml.YAMLError as exc:
            errors.append(f"{filename}: YAML parse error: {exc}")
            continue

        if not isinstance(data, dict):
            errors.append(f"{filename}: root document must be a YAML mapping")
            continue

        if schema is not None:
            try:
                jsonschema.validate(instance=data, schema=schema)
            except jsonschema.ValidationError as exc:
                errors.append(f"{filename}: schema validation failed: {exc.message}")

        loaded[filename] = data

    # Semantic cross-file guardrails
    if "enterprise.yaml" in loaded:
        ent = loaded["enterprise.yaml"].get("enterprise", {})
        if not ent.get("slug"):
            errors.append("enterprise.yaml: enterprise.slug is required")
        if ent.get("administration", {}).get("automation_identities_as_enterprise_owner") is True:
            errors.append(
                "enterprise.yaml: automation_identities_as_enterprise_owner must be false (Zero Trust)"
            )

    if "repositories.yaml" in loaded:
        tiers = loaded["repositories.yaml"].get("tiers", {})
        for repo in loaded["repositories.yaml"].get("managed_repositories", []):
            if repo.get("tier") not in tiers:
                errors.append(
                    f"repositories.yaml: repository '{repo.get('name')}' references unknown tier '{repo.get('tier')}'"
                )

    if "exceptions.yaml" in loaded:
        for exc in loaded["exceptions.yaml"].get("exceptions", []):
            for req in ("id", "control_id", "owner", "approver", "ticket", "expires_on"):
                if not exc.get(req):
                    errors.append(f"exceptions.yaml: exception missing required field '{req}'")
            try:
                date.fromisoformat(str(exc.get("expires_on", "")))
            except ValueError:
                errors.append(
                    f"exceptions.yaml: exception '{exc.get('id')}' has invalid ISO expires_on date"
                )

    if errors:
        raise ConfigValidationError(errors)

    return GovernanceConfig(
        config_dir=base,
        enterprise=loaded["enterprise.yaml"],
        organizations=loaded["organizations.yaml"],
        identity=loaded["identity.yaml"],
        repositories=loaded["repositories.yaml"],
        rulesets=loaded["rulesets.yaml"],
        security=loaded["security.yaml"],
        actions=loaded["actions.yaml"],
        copilot=loaded["copilot.yaml"],
        ai_models=loaded["ai-models.yaml"],
        agents=loaded["agents.yaml"],
        mcp=loaded["mcp.yaml"],
        billing_reporting=loaded["billing-reporting.yaml"],
        arc_aks=loaded["arc-aks.yaml"],
        exceptions=loaded["exceptions.yaml"],
    )
