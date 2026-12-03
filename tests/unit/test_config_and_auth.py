from __future__ import annotations

import json
from datetime import date

import pytest

from gh_governance.authentication import AuthProvider, TokenType, redact_secrets
from gh_governance.configuration import ConfigValidationError, load_governance_config
from gh_governance.copilot import validate_managed_settings


def test_load_governance_config_succeeds(governance_config):
    assert governance_config.enterprise_slug == "enterprise-platform"
    assert "enterprise-core" in governance_config.organization_slugs
    tier1 = governance_config.resolve_repository_baseline("tier-1-critical")
    assert tier1["pull_requests"]["minimum_approvals"] == 2
    assert tier1["branches"]["require_signed_commits"] is True


def test_auth_provider_prefers_github_app_over_pat():
    env = {
        "GITHUB_TOKEN": "ghp_classic_123456789012345",
        "GITHUB_FINE_GRAINED_TOKEN": "github_pat_fine_grained_12345678901234567890",
        "GITHUB_APP_INSTALLATION_TOKEN": "ghs_app_install_123456789012345",
    }
    ctx = AuthProvider(env=env).resolve()
    assert ctx.token_type == TokenType.GITHUB_APP_INSTALLATION
    assert ctx.source_env_var == "GITHUB_APP_INSTALLATION_TOKEN"
    assert "[REDACTED]" in repr(ctx)
    assert "ghs_app_install" not in repr(ctx)


def test_secret_redaction_scrubs_tokens_and_bearer():
    raw = "Authorization: Bearer secret_abc123456789 and ghp_SuperSecretToken987654321"
    scrubbed = redact_secrets(raw)
    assert "secret_abc123456789" not in scrubbed
    assert "ghp_SuperSecretToken987654321" not in scrubbed


def test_managed_settings_template_passes_zero_trust_checks(repo_root):
    ms_path = repo_root / "templates" / "github-private" / "copilot" / "managed-settings.json"
    data = json.loads(ms_path.read_text(encoding="utf-8"))
    assert validate_managed_settings(data) == []


def test_managed_settings_rejects_bypass_mode_and_mcp_conflicts():
    bad = {
        "permissions": {"disableBypassPermissionsMode": False, "defaultMode": "bypass"},
        "forceRemoteSettingsRefresh": False,
        "allowedMcpServers": [{"name": "srv-a"}],
        "deniedMcpServers": [{"name": "srv-a"}],
    }
    issues = validate_managed_settings(bad)
    assert len(issues) >= 4
    assert any("disableBypassPermissionsMode" in i for i in issues)
    assert any("Conflicting MCP" in i for i in issues)


def test_exception_waiver_expiry_detection(governance_config):
    active_today = governance_config.active_exceptions(as_of=date(2026, 12, 3))
    assert len(active_today) == 2
    expired_future = governance_config.expired_exceptions(as_of=date(2027, 4, 1))
    assert len(expired_future) == 2


def test_missing_config_dir_raises_validation_error(tmp_path):
    with pytest.raises(ConfigValidationError):
        load_governance_config(tmp_path / "does-not-exist")
