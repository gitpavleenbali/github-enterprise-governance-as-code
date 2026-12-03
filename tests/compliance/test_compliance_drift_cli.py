from __future__ import annotations

import json
from datetime import date

from gh_governance import cli
from gh_governance.governance import (
    ComplianceEngine,
    DiscoveryEngine,
    DriftDetector,
    assess_inventory,
    build_sample_inventory,
)
from gh_governance.reporting import export_compliance_reports


def test_compliance_engine_evaluates_findings_and_exports_all_formats(governance_config, tmp_path):
    inventory = build_sample_inventory(governance_config)
    engine = ComplianceEngine(governance_config)
    report = engine.evaluate(inventory, as_of=date(2026, 12, 3))

    assert report.summary["total_controls"] >= 15
    assert report.summary["failed"] > 0  # Mock snapshot intentionally includes brownfield drift
    assert report.summary["failed_by_severity"]["Critical"] >= 1

    paths = export_compliance_reports(report, tmp_path)
    for fmt in ("json", "csv", "markdown", "html"):
        assert paths[fmt].exists()
        assert paths[fmt].stat().st_size > 100
    assert "GitHub Enterprise Continuous Compliance Dashboard" in paths["html"].read_text(encoding="utf-8")


def test_expired_waiver_triggers_high_severity_finding(governance_config):
    inventory = build_sample_inventory(governance_config)
    report = ComplianceEngine(governance_config).evaluate(inventory, as_of=date(2027, 5, 1))
    expired_findings = [f for f in report.findings if f.control_id == "GOV-WAIVER-EXP"]
    assert len(expired_findings) == 2
    assert all(f.severity.value == "High" for f in expired_findings)


def test_drift_detector_routes_terraform_vs_api_remediation(governance_config):
    inventory = build_sample_inventory(governance_config)
    drift = DriftDetector(governance_config).detect(inventory)
    assert drift.has_drift is True
    owners = {item.remediation_owner for item in drift.drifted_items}
    assert "terraform" in owners
    assert "api" in owners


def test_assessment_includes_breaking_changes_and_manual_actions(governance_config):
    inventory = build_sample_inventory(governance_config)
    report = assess_inventory(inventory, governance_config)
    assert len(report.breaking_change_risks) >= 2
    assert len(report.manual_actions) >= 3


def test_cli_end_to_end_commands(repo_root, tmp_path, capsys):
    cfg = str(repo_root / "config")
    ms = str(repo_root / "templates" / "github-private" / "copilot" / "managed-settings.json")

    assert cli.main(["--config-dir", cfg, "validate", "--managed-settings", ms]) == 0
    assert cli.main(["--config-dir", cfg, "permissions"]) == 0
    assert cli.main(["--config-dir", cfg, "discover", "--mock", "--out-dir", str(tmp_path / "disc")]) == 0
    assert (tmp_path / "disc" / "discovery-inventory.json").exists()
    assert (tmp_path / "disc" / "discovery-repositories.csv").exists()

    assert cli.main(["--config-dir", cfg, "assess", "--mock"]) == 0
    assert cli.main(["--config-dir", cfg, "plan", "--environment", "prod", "--mock"]) == 0
    assert cli.main(["--config-dir", cfg, "copilot", "plan", "--mock"]) == 0
    assert cli.main(["--config-dir", cfg, "security", "plan", "--mock"]) == 0
    assert cli.main(["--config-dir", cfg, "compliance", "scan", "--mock", "--out-dir", str(tmp_path / "comp")]) == 0
    assert cli.main(["--config-dir", cfg, "drift", "--mock"]) == 0
    assert cli.main(["--config-dir", cfg, "report", "--mock", "--out-file", str(tmp_path / "rep.json")]) == 0
    data = json.loads((tmp_path / "rep.json").read_text(encoding="utf-8"))
    assert data["ai_credits_and_billing"]["unit_price_usd"] == 0.01

    # Production safety gate: must refuse live prod apply without --confirm-prod
    assert cli.main(["--config-dir", cfg, "copilot", "apply", "--environment", "prod"]) == 3

    # Live/snapshot Well-Architected Assessment CLI command
    assert (
        cli.main(
            [
                "--config-dir",
                cfg,
                "waf-assess",
                "--owner",
                "gitpavleenbali",
                "--repo",
                "github-enterprise-governance-as-code",
                "--mock",
                "--out-dir",
                str(tmp_path / "waf"),
            ]
        )
        == 0
    )
    assert (tmp_path / "waf" / "well-architected-assessment.md").exists()
    assert (tmp_path / "waf" / "well-architected-assessment.csv").exists()
    assert (tmp_path / "waf" / "well-architected-assessment.html").exists()
