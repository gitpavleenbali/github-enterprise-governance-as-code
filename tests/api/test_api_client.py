from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from gh_governance import GITHUB_API_VERSION
from gh_governance.api import GitHubApiClient, RateLimitExceededError
from gh_governance.copilot import (
    CopilotAgentGovernanceManager,
    CopilotModelPolicyManager,
    CopilotPolicyAndSeatManager,
)
from gh_governance.security import CodeSecurityManager
from tests.conftest import make_http_response


def test_api_client_dry_run_blocks_mutations_and_records_plan(mock_auth):
    session = MagicMock()
    client = GitHubApiClient(auth=mock_auth, dry_run=True, session=session)

    res = client.request("PATCH", "/enterprises/demo/copilot/model-policies", json_body={"models": []})
    assert res["dry_run"] is True
    assert len(client.recorded_dry_run_actions) == 1
    session.request.assert_not_called()


def test_api_client_pagination_and_version_header(mock_auth):
    session = MagicMock()
    session.request.side_effect = [
        make_http_response(
            200,
            json_data=[{"id": 1}, {"id": 2}],
            headers={"Link": '<https://api.github.com/orgs/demo/repos?page=2>; rel="next"'},
        ),
        make_http_response(200, json_data=[{"id": 3}], headers={}),
    ]
    client = GitHubApiClient(auth=mock_auth, dry_run=True, session=session)
    items = client.get_paginated("/orgs/demo/repos")
    assert [i["id"] for i in items] == [1, 2, 3]
    sent_headers = session.request.call_args_list[0].kwargs["headers"]
    assert sent_headers["X-GitHub-Api-Version"] == GITHUB_API_VERSION


def test_api_client_retries_429_with_exponential_backoff(mock_auth):
    session = MagicMock()
    session.request.side_effect = [
        make_http_response(429, headers={"X-RateLimit-Remaining": "0"}, text="rate limited"),
        make_http_response(200, json_data={"ok": True}),
    ]
    sleeps = []
    client = GitHubApiClient(
        auth=mock_auth, dry_run=False, max_retries=2, backoff_base_seconds=0.1, session=session, sleep_fn=sleeps.append
    )
    assert client.get("/orgs/demo") == {"ok": True}
    assert sleeps == [0.1]


def test_api_client_raises_rate_limit_after_exhaustion(mock_auth):
    session = MagicMock()
    session.request.return_value = make_http_response(429, headers={"X-RateLimit-Remaining": "0"}, text="limit")
    client = GitHubApiClient(
        auth=mock_auth, dry_run=False, max_retries=1, backoff_base_seconds=0.01, session=session, sleep_fn=lambda _: None
    )
    with pytest.raises(RateLimitExceededError):
        client.get("/orgs/demo")


def test_reconcile_patch_is_idempotent_when_in_sync(mock_auth):
    session = MagicMock()
    session.request.return_value = make_http_response(200, json_data={"default_workflow_permissions": "read"})
    client = GitHubApiClient(auth=mock_auth, dry_run=False, session=session)
    out = client.reconcile_patch(
        "/orgs/demo/actions/permissions/workflow",
        "/orgs/demo/actions/permissions/workflow",
        {"default_workflow_permissions": "read"},
    )
    assert out["changed"] is False
    assert session.request.call_count == 1  # GET only, zero PATCH


def test_copilot_model_policy_discovers_live_models_and_plans_delta(mock_auth, governance_config):
    session = MagicMock()
    session.request.return_value = make_http_response(
        200,
        json_data={
            "default_availability": {"policy_state": "enabled"},
            "models": [
                {"model_name": "gpt-4.1", "display_name": "GPT-4.1", "policy_state": "enabled"},
                {"model_name": "gpt-5.3-codex", "display_name": "GPT-5.3-Codex", "policy_state": "disabled"},
                {"model_name": "claude-sonnet-4", "display_name": "Claude Sonnet 4", "policy_state": "enabled"},
                {"model_name": "claude-opus-4", "display_name": "Claude Opus 4", "policy_state": "enabled"},
                {"model_name": "legacy-preview-unvetted", "display_name": "Legacy Preview", "policy_state": "enabled"},
            ],
        },
    )
    client = GitHubApiClient(auth=mock_auth, dry_run=True, session=session)
    mgr = CopilotModelPolicyManager(client, governance_config)
    result = mgr.apply_enterprise_models()
    assert result["status"] == "planned"
    assert result["plan"]["default_availability"]["changed"] is True
    assert any(c["model_name"] == "legacy-preview-unvetted" and c["desired_state"] == "disabled" for c in result["plan"]["model_changes"])
    assert "legacy-preview-unvetted" in result["plan"]["preview_models_detected"]


def test_preview_feature_flag_isolates_org_coding_agent_api(mock_auth, governance_config):
    governance_config.copilot["feature_flags"]["enable_coding_agent_org_permissions_preview_api"] = False
    client = GitHubApiClient(auth=mock_auth, dry_run=True, session=MagicMock())
    mgr = CopilotAgentGovernanceManager(client, governance_config)
    out = mgr.reconcile_org_cloud_agent_permissions("enterprise-core")
    assert out["status"] == "skipped_feature_flag_disabled"


def test_seat_utilization_identifies_inactive_and_never_used_seats(mock_auth, governance_config):
    session = MagicMock()
    session.request.side_effect = [
        make_http_response(200, json_data={"plan_type": "enterprise"}),
        make_http_response(
            200,
            json_data={
                "seats": [
                    {"assignee": {"login": "alice"}, "last_activity_at": "2026-12-01T10:00:00Z", "last_activity_editor": "vscode"},
                    {"assignee": {"login": "bob"}, "last_activity_at": "2026-09-15T10:00:00Z", "last_activity_editor": "vscode"},
                    {"assignee": {"login": "carol"}, "last_activity_at": None},
                ]
            },
        ),
    ]
    client = GitHubApiClient(auth=mock_auth, dry_run=True, session=session)
    mgr = CopilotPolicyAndSeatManager(client, governance_config)
    summary = mgr.analyze_seat_utilization("enterprise-core", now=datetime(2026, 12, 3, tzinfo=timezone.utc))
    assert summary["total_seats"] == 3
    assert summary["active_seats"] == 1
    assert summary["inactive_seats_count"] == 2
    assert summary["never_used_count"] == 1


def test_code_security_manager_respects_ghas_license_flags(mock_auth, governance_config):
    governance_config.security["licensing"]["ghas_code_security_licensed"] = False
    session = MagicMock()
    session.request.return_value = make_http_response(200, json_data=[])
    client = GitHubApiClient(auth=mock_auth, dry_run=True, session=session)
    mgr = CodeSecurityManager(client, governance_config)
    results = mgr.plan_and_apply()
    first_payload = results[0]["result"]["payload"]
    assert first_payload["code_security"] == "disabled"
    assert first_payload["code_scanning_default_setup"] == "disabled"
