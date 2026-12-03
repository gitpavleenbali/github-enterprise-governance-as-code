"""Unified CLI for the GitHub Enterprise & Copilot Enterprise Governance-as-Code Platform.

Commands:
  governance validate                  Validate all YAML configs & managed-settings.json
  governance discover [--mock]         Read-only enterprise discovery (JSON + CSV)
  governance assess [--mock]           Gap analysis, breaking-change risks, manual actions checklist
  governance plan [--environment prod] Show Terraform + API planned changes (dry-run)
  governance copilot plan|apply        Plan or apply Enterprise/Org Copilot & AI Controls policies
  governance security plan|apply       Plan or apply Enterprise/Org Code Security Configurations
  governance compliance scan [--mock]  Desired vs Actual scan -> JSON, CSV, Markdown, HTML dashboard
  governance drift [--mock]            Detect Terraform & API configuration drift
  governance report [--mock]           Generate Copilot usage, AI Credits, ARC & Audit analytics
  governance permissions               Display verified minimum GitHub App/PAT permissions matrix
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from gh_governance.api import GitHubApiClient
from gh_governance.authentication import PERMISSIONS_MATRIX, AuthProvider
from gh_governance.configuration import ConfigValidationError, load_governance_config
from gh_governance.copilot import (
    CopilotAgentGovernanceManager,
    CopilotModelPolicyManager,
    CopilotPolicyAndSeatManager,
    validate_managed_settings,
)
from gh_governance.governance import (
    ComplianceEngine,
    DiscoveryEngine,
    DriftDetector,
    LiveWellArchitectedAssessor,
    assess_inventory,
)
from gh_governance.reporting import AnalyticsReporter, export_compliance_reports
from gh_governance.security import CodeSecurityManager


def _build_client(dry_run: bool, mock: bool) -> Optional[GitHubApiClient]:
    if mock:
        return None
    auth = AuthProvider(allow_mock=False).resolve()
    return GitHubApiClient(auth=auth, dry_run=dry_run)


def _load_or_discover(config, mock: bool, inventory_path: Optional[str]) -> dict:
    if inventory_path:
        return json.loads(Path(inventory_path).read_text(encoding="utf-8"))
    client = _build_client(dry_run=True, mock=mock)
    return DiscoveryEngine(client=client, config=config).discover(use_mock=mock)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="governance",
        description="GitHub Enterprise & Copilot Enterprise Governance-as-Code CLI",
    )
    parser.add_argument(
        "--config-dir",
        default="config",
        help="Path to declarative YAML policy directory (default: config)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # validate
    p_val = sub.add_parser("validate", help="Validate declarative YAML policies and managed-settings.json")
    p_val.add_argument(
        "--managed-settings",
        default="templates/github-private/copilot/managed-settings.json",
        help="Path to managed-settings.json to validate",
    )

    # discover
    p_disc = sub.add_parser("discover", help="Read-only enterprise & org discovery (JSON + CSV)")
    p_disc.add_argument("--out-dir", default="out/discovery", help="Output directory")
    p_disc.add_argument("--mock", action="store_true", help="Use offline reference enterprise snapshot")

    # assess
    p_ass = sub.add_parser("assess", help="Baseline gap assessment & manual-actions checklist")
    p_ass.add_argument("--inventory", default=None, help="Existing discovery-inventory.json path")
    p_ass.add_argument("--mock", action="store_true", help="Use offline reference snapshot")

    # plan
    p_plan = sub.add_parser("plan", help="Preview combined Terraform + API governance plan (dry-run)")
    p_plan.add_argument("--environment", choices=["dev", "test", "prod"], default="prod")
    p_plan.add_argument("--mock", action="store_true", help="Run dry-run plan against reference snapshot")

    # copilot
    p_cop = sub.add_parser("copilot", help="Manage Enterprise Copilot AI Controls, Models, and Agents")
    p_cop.add_argument("action", choices=["plan", "apply"])
    p_cop.add_argument("--environment", choices=["dev", "test", "prod"], default="prod")
    p_cop.add_argument("--confirm-prod", action="store_true", help="Explicit production confirmation flag")
    p_cop.add_argument("--mock", action="store_true", help="Dry-run against offline mock client")

    # security
    p_sec = sub.add_parser("security", help="Manage GHAS Code Security Configurations")
    p_sec.add_argument("action", choices=["plan", "apply"])
    p_sec.add_argument("--org", default=None, help="Optional organization slug")
    p_sec.add_argument("--confirm-prod", action="store_true")
    p_sec.add_argument("--mock", action="store_true")

    # compliance
    p_comp = sub.add_parser("compliance", help="Continuous desired-vs-actual compliance evaluation")
    p_comp.add_argument("action", choices=["scan"])
    p_comp.add_argument("--out-dir", default="out/compliance")
    p_comp.add_argument("--inventory", default=None)
    p_comp.add_argument("--mock", action="store_true")

    # drift
    p_drift = sub.add_parser("drift", help="Detect configuration drift across Terraform & API domains")
    p_drift.add_argument("--inventory", default=None)
    p_drift.add_argument("--mock", action="store_true")

    # report
    p_rep = sub.add_parser("report", help="Export Copilot adoption, AI Credits billing, ARC & audit metrics")
    p_rep.add_argument("--out-file", default="out/analytics-report.json")
    p_rep.add_argument("--mock", action="store_true")

    # permissions
    sub.add_parser("permissions", help="Print minimum GitHub App / PAT permissions matrix")

    # waf-assess (Live customer Enterprise, Organization, and Repository assessment)
    p_waf = sub.add_parser(
        "waf-assess",
        help="Run GitHub Well-Architected & Microsoft Zero Trust assessment with verdicts and feedback",
    )
    p_waf.add_argument("--enterprise", default="", help="GitHub Enterprise account slug")
    p_waf.add_argument("--owner", default="", help="GitHub Organization login")
    p_waf.add_argument(
        "--repo",
        default="",
        help="Optional target repository name; omit for Enterprise/Organization-only assessment",
    )
    p_waf.add_argument("--out-dir", default="docs/assessment", help="Output directory for MD/JSON/CSV/HTML")
    p_waf.add_argument("--mock", action="store_true", help="Use offline snapshot instead of live GitHub API")
    p_waf.add_argument(
        "--stage",
        choices=["1", "2", "3", "all"],
        default="all",
        help="Run a single live assessment stage (1=Enterprise, 2=Organization, 3=Repository+Export) or all stages",
    )
    p_waf.add_argument(
        "--state-file",
        default="",
        help="Optional JSON state file to persist collected stage snapshots across interactive stage runs",
    )

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "permissions":
        rows = [
            {
                "operation": p.operation,
                "endpoint": p.endpoint,
                "scope": p.scope_level,
                "preferred_auth": p.preferred_auth.value,
                "min_app_permission": p.min_app_permission,
                "classic_pat_scope": p.classic_pat_scope,
                "status": p.preview_status,
            }
            for p in PERMISSIONS_MATRIX
        ]
        print(json.dumps(rows, indent=2))
        return 0

    try:
        config = load_governance_config(args.config_dir)
    except ConfigValidationError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    if args.command == "validate":
        issues: List[str] = []
        ms_path = Path(args.managed_settings)
        if ms_path.exists():
            ms_data = json.loads(ms_path.read_text(encoding="utf-8"))
            issues.extend(validate_managed_settings(ms_data))
        if issues:
            print(json.dumps({"valid": False, "issues": issues}, indent=2), file=sys.stderr)
            return 2
        print(
            json.dumps(
                {
                    "valid": True,
                    "enterprise": config.enterprise_slug,
                    "organizations": config.organization_slugs,
                    "active_exceptions": len(config.active_exceptions()),
                    "expired_exceptions": len(config.expired_exceptions()),
                },
                indent=2,
            )
        )
        return 0

    if args.command == "discover":
        inventory = _load_or_discover(config, mock=args.mock, inventory_path=None)
        paths = DiscoveryEngine.export_inventory(inventory, args.out_dir)
        print(
            json.dumps(
                {
                    "status": "ok",
                    "mode": inventory.get("mode"),
                    "organizations_discovered": len(inventory.get("organizations", [])),
                    "json_path": str(paths["json"]),
                    "csv_path": str(paths["csv"]),
                },
                indent=2,
            )
        )
        return 0

    if args.command == "assess":
        inventory = _load_or_discover(config, mock=args.mock, inventory_path=args.inventory)
        assessment = assess_inventory(inventory, config)
        print(json.dumps(assessment.to_dict(), indent=2))
        return 0

    if args.command == "plan":
        inventory = _load_or_discover(config, mock=args.mock, inventory_path=None)
        drift = DriftDetector(config).detect(inventory)
        print(
            json.dumps(
                {
                    "environment": args.environment,
                    "dry_run": True,
                    "terraform_command": f"terraform -chdir=terraform/environments/{args.environment} plan",
                    "api_drift_count": len(drift.drifted_items),
                    "planned_remediations": drift.to_dict()["items"],
                },
                indent=2,
            )
        )
        return 0

    if args.command == "copilot":
        dry_run = args.action == "plan" or args.mock
        if args.action == "apply" and args.environment == "prod" and not args.confirm_prod and not args.mock:
            print(
                "Refusing production apply without --confirm-prod flag (safety guardrail).",
                file=sys.stderr,
            )
            return 3

        if args.mock:
            # Offline dry-run simulation against reference inventory
            inventory = _load_or_discover(config, mock=True, inventory_path=None)
            live_models = inventory["enterprise"]["copilot_model_policies"]
            ent_policy = config.ai_models["enterprise_model_policy"]
            output = {
                "mode": "mock_dry_run",
                "action": args.action,
                "environment": args.environment,
                "enterprise": config.enterprise_slug,
                "model_default_change": {
                    "current": live_models["default_availability"]["policy_state"],
                    "desired": ent_policy["default_availability"],
                },
                "cloud_agent_policy": config.agents["cloud_agent"]["enterprise_policy_state"],
                "custom_agents_source": ".github-private",
                "feature_flags": config.copilot["feature_flags"],
            }
            print(json.dumps(output, indent=2))
            return 0

        client = _build_client(dry_run=dry_run, mock=False)
        assert client is not None
        model_mgr = CopilotModelPolicyManager(client, config)
        policy_mgr = CopilotPolicyAndSeatManager(client, config)
        agent_mgr = CopilotAgentGovernanceManager(client, config)
        result = {
            "models": model_mgr.apply_enterprise_models() if not dry_run else model_mgr.plan_enterprise_models(),
            "features": policy_mgr.reconcile_enterprise_feature_policies(),
            "cloud_agent": agent_mgr.reconcile_enterprise_cloud_agent(),
            "dry_run_actions": [a.__dict__ for a in client.recorded_dry_run_actions],
        }
        print(json.dumps(result, indent=2))
        return 0

    if args.command == "security":
        dry_run = args.action == "plan" or args.mock
        if args.mock:
            print(
                json.dumps(
                    {
                        "mode": "mock_dry_run",
                        "action": args.action,
                        "configurations_declared": [
                            c["name"] for c in config.security.get("security_configurations", [])
                        ],
                        "licensing": config.security.get("licensing", {}),
                    },
                    indent=2,
                )
            )
            return 0
        client = _build_client(dry_run=dry_run, mock=False)
        assert client is not None
        res = CodeSecurityManager(client, config).plan_and_apply(org=args.org)
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "compliance":
        inventory = _load_or_discover(config, mock=args.mock, inventory_path=args.inventory)
        report = ComplianceEngine(config).evaluate(inventory)
        paths = export_compliance_reports(report, args.out_dir)
        print(
            json.dumps(
                {
                    "summary": report.summary,
                    "outputs": {k: str(v) for k, v in paths.items()},
                },
                indent=2,
            )
        )
        return 0

    if args.command == "drift":
        inventory = _load_or_discover(config, mock=args.mock, inventory_path=args.inventory)
        drift = DriftDetector(config).detect(inventory)
        print(json.dumps(drift.to_dict(), indent=2))
        return 0

    if args.command == "report":
        client = _build_client(dry_run=True, mock=args.mock)
        snapshot = AnalyticsReporter(client, config).generate_executive_snapshot(use_mock=args.mock)
        out_path = Path(args.out_file)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
        print(json.dumps({"out_file": str(out_path), "snapshot": snapshot}, indent=2))
        return 0

    if args.command == "waf-assess":
        client = None
        if not args.mock:
            try:
                client = _build_client(dry_run=True, mock=False)
            except PermissionError:
                client = None
        if not args.owner:
            parser.error("waf-assess requires --owner.")
        assessor = LiveWellArchitectedAssessor(client=client, repo_root=Path(args.config_dir).resolve().parent)
        use_mock = args.mock or (client is None)
        stage_arg = getattr(args, "stage", "all")
        state_path = Path(args.state_file) if getattr(args, "state_file", "") else None

        if stage_arg in {"1", "2", "3"} and not use_mock:
            snap: Dict[str, Any] = {}
            if state_path and state_path.exists():
                snap = json.loads(state_path.read_text(encoding="utf-8"))
            else:
                snap = {
                    "mode": "live_github_api",
                    "enterprise": {},
                    "owner": args.owner,
                    "repo": args.repo,
                    "owner_type": "User",
                    "org": None,
                    "org_rulesets": [],
                    "org_props": [],
                    "org_copilot": {},
                    "org_model_policies": {},
                    "org_coding_agent": {},
                    "org_actions_permissions": {},
                    "org_workflow_permissions": {},
                    "org_code_security": [],
                    "org_ai_scan": {},
                    "org_roles": {},
                    "org_custom_repo_roles": {},
                    "org_budgets": {},
                    "org_interaction_limits": {},
                    "org_codespaces": {},
                    "org_content_exclusion": {},
                    "org_admins": [],
                    "org_gh_priv_paths": [],
                    "repo_meta": {},
                    "rulesets": [],
                    "branch_protection": {},
                    "actions_permissions": {},
                    "workflow_permissions": {},
                    "environments": [],
                    "repo_hooks": [],
                    "repo_runners": [],
                    "repo_collaborators": [],
                    "repo_teams": [],
                    "repo_copilot_cloud_agent": {},
                    "repo_pages": {},
                    "repo_custom_properties": [],
                    "repo_code_scanning": {},
                    "repo_code_quality": {},
                    "repo_deploy_keys": [],
                    "repo_actions_secrets": {},
                    "repo_actions_variables": {},
                    "remote_paths": [],
                    "workflow_files": [],
                    "collection_errors": [],
                }

            assessor.collection_errors = list(snap.get("collection_errors") or [])
            if stage_arg == "1":
                snap["enterprise"] = assessor.collect_enterprise_snapshot(args.enterprise)
            elif stage_arg == "2":
                snap.update(assessor.collect_organization_snapshot(args.owner))
            elif stage_arg == "3":
                snap.update(assessor.collect_repository_snapshot(args.owner, args.repo))
            snap["collection_errors"] = list(assessor.collection_errors)

            if state_path:
                state_path.parent.mkdir(parents=True, exist_ok=True)
                state_path.write_text(json.dumps(snap, indent=2), encoding="utf-8")

            report = assessor.assess(
                enterprise=args.enterprise,
                owner=args.owner,
                repo=args.repo,
                use_mock=False,
                snapshot=snap,
            )
            stage_prefix = f"Stage {stage_arg}:"
            stage_checks = [c.to_dict() for c in report.checks if c.stage.startswith(stage_prefix)]
            if stage_arg == "3":
                paths = LiveWellArchitectedAssessor.export_reports(report, args.out_dir)
                print(
                    json.dumps(
                        {
                            "stage": stage_arg,
                            "enterprise": args.enterprise,
                            "target": f"{args.owner}/{args.repo}" if args.repo else args.owner,
                            "mode": report.mode,
                            "checks": stage_checks,
                            "summary": report.summary,
                            "outputs": {k: str(v) for k, v in paths.items()},
                        },
                        indent=2,
                    )
                )
            else:
                print(
                    json.dumps(
                        {
                            "stage": stage_arg,
                            "enterprise": args.enterprise,
                            "target": f"{args.owner}/{args.repo}" if args.repo else args.owner,
                            "mode": report.mode,
                            "checks": stage_checks,
                        },
                        indent=2,
                    )
                )
            return 0

        report = assessor.assess(
            enterprise=args.enterprise,
            owner=args.owner,
            repo=args.repo,
            use_mock=use_mock,
        )
        paths = LiveWellArchitectedAssessor.export_reports(report, args.out_dir)
        print(
            json.dumps(
                {
                    "enterprise": args.enterprise,
                    "target": f"{args.owner}/{args.repo}" if args.repo else args.owner,
                    "mode": report.mode,
                    "summary": report.summary,
                    "outputs": {k: str(v) for k, v in paths.items()},
                },
                indent=2,
            )
        )
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
