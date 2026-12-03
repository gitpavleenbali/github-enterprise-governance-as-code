from __future__ import annotations

import base64
import json

import pytest
from openpyxl import load_workbook

from gh_governance.api import GitHubApiError
from gh_governance.governance import LiveWellArchitectedAssessor, WafAssessmentReport, WafCheckResult


def _check(check_id: str, scope: str, verdict: str) -> WafCheckResult:
    return WafCheckResult(
        check_id=check_id,
        scope=scope,
        pillar="Governance",
        control_name=f"Control {check_id}",
        verdict=verdict,
        severity="High",
        current_state="Observed state",
        recommended_state="Recommended state",
        what_is_missing="Nothing",
        feedback_and_remediation="No action",
        cli_or_iac_fix="none",
        doc_reference="https://docs.github.com/",
    )


def test_local_configuration_is_not_counted_as_live_compliance() -> None:
    live = _check("REPO-WAF-01", "Repository", "PASS")
    configured = _check("ENT-WAF-01", "Enterprise", "PASS")
    warning = _check("REPO-WAF-02", "Repository", "WARN")

    report = WafAssessmentReport(
        target_enterprise="octo-enterprise",
        target_owner="octo",
        target_repo="governance",
        owner_type="Organization",
        assessed_at="2026-12-03T00:00:00+00:00",
        mode="live_github_api",
        checks=[live, configured, warning],
    )

    assert configured.verdict == "CONFIG_READY"
    assert configured.evidence_source == "local_configuration"
    assert report.summary["evaluated_controls"] == 2
    assert report.summary["configuration_ready"] == 1
    assert report.summary["overall_well_architected_score_percent"] == 75.0


def test_exported_reports_expose_provenance_and_stage_scores(tmp_path) -> None:
    report = WafAssessmentReport(
        target_enterprise="octo-enterprise",
        target_owner="octo",
        target_repo="governance",
        owner_type="Organization",
        assessed_at="2026-12-03T00:00:00+00:00",
        mode="live_github_api",
        checks=[
            _check("REPO-WAF-01", "Repository", "PASS"),
            _check("ENT-WAF-01", "Enterprise", "PASS"),
        ],
    )

    paths = LiveWellArchitectedAssessor.export_reports(report, tmp_path)
    payload = json.loads(paths["json"].read_text(encoding="utf-8"))
    html = paths["html"].read_text(encoding="utf-8")
    markdown = paths["markdown"].read_text(encoding="utf-8")
    workbook = load_workbook(paths["xlsx"])

    assert payload["checks"][0]["evidence_source"] == "live_github_api"
    assert payload["summary"]["evidence_sources"] == {
        "live_github_api": 1,
        "local_configuration": 1,
    }
    assert "Evidence provenance" in html
    assert "CONFIG_READY" in html
    assert "Stage 1" in html and "Stage 3" in html
    assert "Stage 4" not in html
    assert "Provenance note" in markdown
    assert workbook.sheetnames == ["Summary", "Controls", "Collection Errors"]
    controls = workbook["Controls"]
    headers = [cell.value for cell in controls[1]]
    assert controls.max_row == 3
    assert "reviewer_notes" in headers
    assert "remediation_owner" in headers
    assert "target_date" in headers
    assert "review_status" in headers
    assert workbook["Summary"]["B20"].hyperlink is not None


def test_live_repository_failure_does_not_fall_back_to_reference_snapshot(tmp_path) -> None:
    class FailingClient:
        def get(self, endpoint: str):
            raise GitHubApiError(403, "GET", endpoint, "forbidden")

    assessor = LiveWellArchitectedAssessor(client=FailingClient(), repo_root=tmp_path)

    with pytest.raises(RuntimeError, match="will not substitute"):
        assessor.collect_live_snapshot("octo-enterprise", "octo", "governance")

    assert assessor.collection_errors
    assert assessor.collection_errors[0]["endpoint"] == "/users/octo"


def test_live_assessment_uses_customer_api_evidence_only(tmp_path) -> None:
    workflow = """
steps:
  - uses: actions/checkout@0123456789012345678901234567890123456789
    with:
      persist-credentials: false
"""

    class CustomerClient:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def get(self, endpoint: str):
            self.calls.append(endpoint)
            if endpoint == "/users/octo":
                return {"type": "Organization"}
            if endpoint == "/orgs/octo":
                return {
                    "login": "octo",
                    "default_repository_permission": "none",
                    "members_can_create_public_repositories": False,
                    "two_factor_requirement_enabled": True,
                }
            if endpoint == "/repos/octo/governance":
                return {
                    "full_name": "octo/governance",
                    "visibility": "private",
                    "default_branch": "main",
                    "allow_merge_commit": False,
                    "allow_squash_merge": True,
                    "allow_rebase_merge": False,
                    "delete_branch_on_merge": True,
                    "web_commit_signoff_required": True,
                    "has_wiki": False,
                    "security_and_analysis": {
                        "secret_scanning": {"status": "enabled"},
                        "secret_scanning_push_protection": {"status": "enabled"},
                        "secret_scanning_validity_checks": {"status": "enabled"},
                        "secret_scanning_non_provider_patterns": {"status": "enabled"},
                        "dependabot_security_updates": {"status": "enabled"},
                    },
                }
            if endpoint == "/repos/octo/governance/git/trees/main?recursive=1":
                return {
                    "tree": [
                        {
                            "path": ".github/workflows/ci.yml",
                            "sha": "workflow-sha",
                        },
                        {"path": ".github/CODEOWNERS"},
                        {"path": ".github/agents/governance.md"},
                        {"path": ".github/workflows/copilot-setup-steps.yml"},
                    ]
                }
            if endpoint == "/repos/octo/governance/git/blobs/workflow-sha":
                return {
                    "content": base64.b64encode(workflow.encode("utf-8")).decode("ascii")
                }
            if endpoint == "/repos/octo/.github-private/git/trees/main?recursive=1":
                return {
                    "tree": [
                        {"path": "copilot/managed-settings.json"},
                        {"path": "policies/apm-policy.yaml"},
                        {"path": "policies/platformcontext.yml"},
                        {"path": "policies/mandatory-files.yml"},
                    ]
                }
            if endpoint.endswith("/actions/permissions/workflow"):
                return {
                    "default_workflow_permissions": "read",
                    "can_approve_pull_request_reviews": False,
                }
            if endpoint.endswith("/actions/permissions"):
                return {"allowed_actions": "selected", "sha_pinning_required": True}
            if endpoint.endswith("/environments"):
                return {"environments": [{"name": "production"}]}
            if endpoint.endswith("/rulesets"):
                return [{"enforcement": "active", "target": "branch"}]
            if endpoint.endswith("/actions/runners"):
                return {"runners": []}
            if endpoint.endswith("/hooks"):
                return []
            if endpoint.endswith("/properties/schema"):
                return [
                    {"property_name": name}
                    for name in (
                        "repository_tier",
                        "data_classification",
                        "cost_center",
                        "ai_agent_eligible",
                    )
                ]
            if endpoint.endswith("/copilot/billing"):
                return {"plan_type": "enterprise"}
            if endpoint.endswith("/copilot/model-policies"):
                return {
                    "default_availability": {"policy_state": "disabled"},
                    "models": [],
                }
            if endpoint.endswith("/copilot/coding-agent/permissions"):
                return {"enabled_repositories": "selected"}
            if endpoint.endswith("/copilot/feature-policies"):
                return {"default_availability": {"policy_state": "disabled"}}
            if endpoint.endswith("/copilot/custom-agents/source"):
                return {"organization": {"login": "octo"}}
            if endpoint.endswith("/code-security/configurations"):
                return [{"name": "baseline", "enforcement": "enterprise_enforced"}]
            if endpoint.endswith("/settings/billing/usage/summary"):
                return {"total": 1}
            if endpoint.endswith("/settings/billing/ai_credit/usage"):
                return {"total": 1}
            if endpoint.endswith("/audit-log/streams"):
                return [{"id": 1, "enabled": True}]
            if endpoint.endswith("/settings/billing/budgets"):
                return {"budgets": [{"id": "b1", "budget_product_sku": "ai_credits"}]}
            if endpoint.endswith("/interaction-limits"):
                return {}
            if endpoint.endswith("/codespaces"):
                return {"total_count": 0, "codespaces": []}
            if endpoint.endswith("/code-scanning/ai-scan"):
                return {"pr_scan": "enabled", "repository_scan": "disabled"}
            if endpoint.endswith("/copilot/content_exclusion"):
                return {"governance": ["/.env"]}
            if endpoint.endswith("/organization-roles"):
                return {"total_count": 1, "roles": []}
            if endpoint.endswith("/custom-repository-roles"):
                return {"total_count": 1, "custom_roles": []}
            if endpoint.endswith("/collaborators?affiliation=direct&per_page=100"):
                return []
            if endpoint.endswith("/teams?per_page=100"):
                return [{"slug": "platform"}]
            if endpoint.endswith("/copilot/cloud-agent/configuration"):
                return {
                    "is_firewall_enabled": True,
                    "require_actions_workflow_approval": True,
                    "enabled_tools": {"codeql": True, "copilot_code_review": True},
                }
            if endpoint.endswith("/pages"):
                return {}
            if endpoint.endswith("/properties/values"):
                return [{"property_name": "repository_tier", "value": "tier-1"}]
            if endpoint.endswith("/code-scanning/default-setup"):
                return {"state": "configured", "languages": ["python"]}
            if endpoint.endswith("/code-quality/setup"):
                return {"state": "configured", "languages": ["python"], "schedule": "weekly"}
            if endpoint.endswith("/keys"):
                return []
            if endpoint.endswith("/actions/secrets"):
                return {"total_count": 0, "secrets": []}
            if endpoint.endswith("/actions/variables"):
                return {"total_count": 0, "variables": []}
            return {}

        def get_paginated(self, endpoint: str):
            self.calls.append(endpoint)
            if endpoint == "/enterprises/octo-enterprise/organizations":
                return [{"login": "octo"}]
            if endpoint == "/enterprises/octo-enterprise/admins":
                return [{"login": "admin1"}, {"login": "admin2"}]
            if endpoint == "/orgs/octo/members?role=admin":
                return [{"login": "admin1"}, {"login": "admin2"}]
            return []

    customer_client = CustomerClient()
    assessor = LiveWellArchitectedAssessor(client=customer_client, repo_root=tmp_path)
    report = assessor.assess(
        enterprise="octo-enterprise",
        owner="octo",
        repo="governance",
    )

    assert report.target_enterprise == "octo-enterprise"
    assert report.owner_type == "Organization"
    assert report.collection_errors == []
    assert all(check.verdict != "CONFIG_READY" for check in report.checks)
    assert all(check.evidence_source != "local_configuration" for check in report.checks)
    assert report.summary["not_assessed"] > 0
    assert not any("/git/trees/" in endpoint for endpoint in customer_client.calls)
    assert not any("/git/blobs/" in endpoint for endpoint in customer_client.calls)
    returned_check_ids = {check.check_id for check in report.checks}
    assert {
        "REPO-WAF-16",
        "REPO-WAF-20",
        "ORG-WAF-09",
        "AI-WAF-02",
        "ARC-WAF-01",
        "OBS-WAF-01",
        "OBS-WAF-02",
    }.isdisjoint(returned_check_ids)

    organization_only_report = assessor.assess(
        enterprise="octo-enterprise",
        owner="octo",
        repo="",
    )
    repository_checks = [
        check for check in organization_only_report.checks if check.scope == "Repository"
    ]

    assert organization_only_report.target_repo == ""
    assert repository_checks
    assert all(check.verdict == "NOT_ASSESSED" for check in repository_checks)
    repository_sources = {check.evidence_source for check in repository_checks}
    assert repository_sources == {"scope_not_selected"}


def test_export_reports_falls_back_when_excel_file_is_locked(tmp_path, monkeypatch) -> None:
    report = WafAssessmentReport(
        target_enterprise="octo-enterprise",
        target_owner="octo",
        target_repo="governance",
        owner_type="Organization",
        assessed_at="2026-12-03T00:00:00+00:00",
        mode="live_github_api",
        checks=[_check("REPO-WAF-01", "Repository", "PASS")],
    )

    from openpyxl import Workbook

    original_save = Workbook.save
    locked_target = tmp_path / "well-architected-assessment.xlsx"

    def save_with_excel_lock(self, filename):
        if str(filename) == str(locked_target):
            raise PermissionError("File locked by Microsoft Excel")
        return original_save(self, filename)

    monkeypatch.setattr(Workbook, "save", save_with_excel_lock)
    paths = LiveWellArchitectedAssessor.export_reports(report, tmp_path)

    assert paths["xlsx"] != locked_target
    assert paths["xlsx"].exists()
    assert paths["xlsx"].name.startswith("well-architected-assessment-")
    assert paths["xlsx"].name in paths["html"].read_text(encoding="utf-8")
