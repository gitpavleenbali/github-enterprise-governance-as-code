"""Authentication priority resolver, secret redaction, and API permission matrix.

Priority order (Zero Trust / Least Privilege):
  1. GitHub App installation token (GITHUB_APP_INSTALLATION_TOKEN)
  2. GitHub App user access token  (GITHUB_APP_USER_TOKEN)
  3. Fine-grained PAT fallback     (GITHUB_FINE_GRAINED_TOKEN)
  4. Classic PAT legacy fallback   (GITHUB_CLASSIC_TOKEN / GITHUB_TOKEN)
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional


class TokenType(str, Enum):
    GITHUB_APP_INSTALLATION = "github_app_installation"
    GITHUB_APP_USER = "github_app_user"
    FINE_GRAINED_PAT = "fine_grained_pat"
    CLASSIC_PAT = "classic_pat"
    MOCK = "mock"


@dataclass(frozen=True)
class PermissionRequirement:
    operation: str
    endpoint: str
    scope_level: str  # enterprise | organization | repository
    preferred_auth: TokenType
    min_app_permission: str
    classic_pat_scope: str
    preview_status: str  # GA | Public Preview
    notes: str


# Verified against GitHub REST API docs (X-GitHub-Api-Version: 2026-03-10)
PERMISSIONS_MATRIX: List[PermissionRequirement] = [
    PermissionRequirement(
        operation="Read Enterprise Copilot Model Policies",
        endpoint="GET /enterprises/{enterprise}/copilot/model-policies",
        scope_level="enterprise",
        preferred_auth=TokenType.GITHUB_APP_USER,
        min_app_permission="read_enterprise_ai_controls (Enterprise Custom Role)",
        classic_pat_scope="read:enterprise",
        preview_status="GA",
        notes="Also covers /apps/model-policies and /fusion/model-policies.",
    ),
    PermissionRequirement(
        operation="Update Enterprise Copilot Model Policies",
        endpoint="PATCH /enterprises/{enterprise}/copilot/model-policies",
        scope_level="enterprise",
        preferred_auth=TokenType.GITHUB_APP_USER,
        min_app_permission="write_enterprise_ai_controls (Enterprise Custom Role)",
        classic_pat_scope="admin:enterprise",
        preview_status="GA",
        notes="Avoid granting full Enterprise Owner; delegate via AI Controls custom role.",
    ),
    PermissionRequirement(
        operation="Manage Enterprise Copilot Feature Policies",
        endpoint="GET/PATCH /enterprises/{enterprise}/copilot/feature-policies",
        scope_level="enterprise",
        preferred_auth=TokenType.GITHUB_APP_USER,
        min_app_permission="read/write_enterprise_ai_controls",
        classic_pat_scope="read:enterprise / admin:enterprise",
        preview_status="Public Preview",
        notes="Isolated behind config/copilot.yaml feature flag.",
    ),
    PermissionRequirement(
        operation="Manage Organization Copilot Model Policies",
        endpoint="GET/PATCH /orgs/{org}/copilot/model-policies",
        scope_level="organization",
        preferred_auth=TokenType.GITHUB_APP_INSTALLATION,
        min_app_permission="Organization administration: write",
        classic_pat_scope="admin:org or repo",
        preview_status="GA",
        notes="Locked enterprise models cannot be overridden at org level.",
    ),
    PermissionRequirement(
        operation="Manage Enterprise Copilot Cloud Agent Policy",
        endpoint="PUT /enterprises/{enterprise}/copilot/policies/coding_agent",
        scope_level="enterprise",
        preferred_auth=TokenType.GITHUB_APP_USER,
        min_app_permission="Enterprise Owner",
        classic_pat_scope="manage_billing:copilot or admin:enterprise",
        preview_status="GA",
        notes="Supports enabled_for_all_orgs, disabled_for_all_orgs, enabled_for_selected_orgs, configured_by_org_admins.",
    ),
    PermissionRequirement(
        operation="Manage Org Copilot Cloud Agent Repo Permissions",
        endpoint="GET/PUT /orgs/{org}/copilot/coding-agent/permissions",
        scope_level="organization",
        preferred_auth=TokenType.GITHUB_APP_INSTALLATION,
        min_app_permission="Organization Copilot cloud agent settings: write",
        classic_pat_scope="read:org / admin:org",
        preview_status="Public Preview",
        notes="Isolated behind explicit preview feature flag.",
    ),
    PermissionRequirement(
        operation="Configure Enterprise Custom Agents Source (.github-private)",
        endpoint="GET/PUT/DELETE /enterprises/{enterprise}/copilot/custom-agents/source",
        scope_level="enterprise",
        preferred_auth=TokenType.GITHUB_APP_USER,
        min_app_permission="Enterprise Owner with AI Controls write",
        classic_pat_scope="admin:enterprise",
        preview_status="GA",
        notes="Auto-creates enterprise ruleset protecting agents/*.md when create_ruleset=true.",
    ),
    PermissionRequirement(
        operation="Manage Organization Copilot Seats",
        endpoint="GET /orgs/{org}/copilot/billing/seats; POST/DELETE .../selected_teams",
        scope_level="organization",
        preferred_auth=TokenType.GITHUB_APP_INSTALLATION,
        min_app_permission="Organization Copilot Business: write",
        classic_pat_scope="manage_billing:copilot or admin:org",
        preview_status="Public Preview",
        notes="Use team-based IdP synced assignment rather than individual user assignments.",
    ),
    PermissionRequirement(
        operation="Export Enterprise/Org Copilot Usage Metrics (NDJSON)",
        endpoint="GET /enterprises/{enterprise}/copilot/metrics/reports/enterprise-28-day/latest",
        scope_level="enterprise",
        preferred_auth=TokenType.GITHUB_APP_INSTALLATION,
        min_app_permission="View Enterprise Copilot Metrics",
        classic_pat_scope="manage_billing:copilot or read:enterprise",
        preview_status="GA",
        notes="Requires Copilot usage metrics policy = Enabled everywhere. 1-year daily history.",
    ),
    PermissionRequirement(
        operation="Query Enterprise AI Credits & Billing Usage",
        endpoint="GET /enterprises/{enterprise}/settings/billing/ai_credit/usage",
        scope_level="enterprise",
        preferred_auth=TokenType.GITHUB_APP_INSTALLATION,
        min_app_permission="Enterprise billing: read",
        classic_pat_scope="read:enterprise or manage_billing:enterprise",
        preview_status="GA",
        notes="Supports cost_center_id, model, product, organization, and user filters.",
    ),
    PermissionRequirement(
        operation="Manage Code Security Configurations",
        endpoint="GET/POST/PATCH /enterprises/{enterprise}/code-security/configurations",
        scope_level="enterprise",
        preferred_auth=TokenType.GITHUB_APP_INSTALLATION,
        min_app_permission="Enterprise/Org code security configurations: write",
        classic_pat_scope="admin:enterprise / admin:org",
        preview_status="GA",
        notes="Requires GHAS Code Security / Secret Protection license for advanced features.",
    ),
    PermissionRequirement(
        operation="Query Enterprise Audit Log & Manage Streams",
        endpoint="GET /enterprises/{enterprise}/audit-log; POST .../audit-log/streams",
        scope_level="enterprise",
        preferred_auth=TokenType.CLASSIC_PAT,
        min_app_permission="Classic PAT only (documented GitHub limitation)",
        classic_pat_scope="read:audit_log / admin:enterprise",
        preview_status="GA",
        notes="Prefer Azure Event Hubs streaming over polling; rotate short-lived Key Vault token.",
    ),
]


_SECRET_PATTERNS = [
    re.compile(r"(gh[pousr]_[A-Za-z0-9_]{12,})"),
    re.compile(r"(github_pat_[A-Za-z0-9_]{20,})"),
    re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"(token\s*[=:]\s*['\"]?)[A-Za-z0-9\-._~+/]{10,}", re.IGNORECASE),
]


def redact_secrets(text: str) -> str:
    """Scrub GitHub tokens and bearer credentials from any log or diagnostic string."""
    redacted = text
    for pattern in _SECRET_PATTERNS:
        if pattern.groups == 1 and "gh" in pattern.pattern:
            redacted = pattern.sub("[REDACTED_GITHUB_TOKEN]", redacted)
        else:
            redacted = pattern.sub(r"\1[REDACTED]", redacted)
    return redacted


@dataclass
class AuthContext:
    token: str
    token_type: TokenType
    source_env_var: str

    def authorization_header(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    def __repr__(self) -> str:
        return (
            f"AuthContext(token_type={self.token_type.value!r}, "
            f"source_env_var={self.source_env_var!r}, token='[REDACTED]')"
        )


class AuthProvider:
    """Resolves GitHub credentials strictly following enterprise least-privilege priority."""

    ENV_PRIORITY = [
        ("GITHUB_APP_INSTALLATION_TOKEN", TokenType.GITHUB_APP_INSTALLATION),
        ("GITHUB_APP_USER_TOKEN", TokenType.GITHUB_APP_USER),
        ("GITHUB_FINE_GRAINED_TOKEN", TokenType.FINE_GRAINED_PAT),
        ("GITHUB_CLASSIC_TOKEN", TokenType.CLASSIC_PAT),
        ("GITHUB_TOKEN", TokenType.CLASSIC_PAT),
    ]

    def __init__(self, env: Optional[Dict[str, str]] = None, allow_mock: bool = False) -> None:
        self._env = env if env is not None else dict(os.environ)
        self._allow_mock = allow_mock

    def resolve(self, required_type: Optional[TokenType] = None) -> AuthContext:
        for env_var, token_type in self.ENV_PRIORITY:
            val = self._env.get(env_var, "").strip()
            if not val:
                continue
            if required_type and token_type != required_type:
                continue
            return AuthContext(token=val, token_type=token_type, source_env_var=env_var)

        if self._allow_mock:
            return AuthContext(
                token="mock-offline-token",
                token_type=TokenType.MOCK,
                source_env_var="MOCK_MODE",
            )

        expected = required_type.value if required_type else "any configured GitHub token"
        raise PermissionError(
            f"No GitHub credential found for {expected}. Set GITHUB_APP_INSTALLATION_TOKEN "
            "(preferred), GITHUB_APP_USER_TOKEN, GITHUB_FINE_GRAINED_TOKEN, or pass --mock for offline mode."
        )

    @staticmethod
    def validate_no_hardcoded_secrets(payload: str) -> List[str]:
        """Scan configuration or template text for accidental embedded GitHub tokens."""
        findings: List[str] = []
        for pattern in _SECRET_PATTERNS[:2]:
            if pattern.search(payload):
                findings.append("Potential hardcoded GitHub token detected")
        return findings
