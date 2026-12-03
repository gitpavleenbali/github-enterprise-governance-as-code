"""Copilot Usage Metrics, AI Credits Billing, Cost Center Attribution, and Audit Log Reporter.

Verified GitHub REST API endpoints (X-GitHub-Api-Version: 2026-03-10):
  - GET /enterprises/{enterprise}/copilot/metrics/reports/enterprise-28-day/latest
  - GET /enterprises/{enterprise}/copilot/metrics/reports/enterprise-1-day?day=YYYY-MM-DD
  - GET /enterprises/{enterprise}/copilot/metrics/reports/users-28-day/latest
  - GET /enterprises/{enterprise}/copilot/metrics/reports/repos-1-day?day=YYYY-MM-DD
  - GET /enterprises/{enterprise}/settings/billing/ai_credit/usage
  - GET /enterprises/{enterprise}/settings/billing/premium_request/usage
  - GET /enterprises/{enterprise}/settings/billing/usage/summary
  - GET /enterprises/{enterprise}/audit-log
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from gh_governance.api import GitHubApiClient
from gh_governance.configuration import GovernanceConfig


def build_sample_analytics(config: GovernanceConfig) -> Dict[str, Any]:
    """Build representative enterprise Copilot, AI Credits, Actions/ARC, and Audit analytics."""
    ai_cfg = config.billing_reporting.get("ai_credits_model", {})
    included_ent = int(ai_cfg.get("included_monthly_credits_per_seat", {}).get("copilot_enterprise", 3900))
    unit_price = float(ai_cfg.get("unit_price_usd", 0.01))

    seats_total = 144
    seats_active = 109
    seats_inactive_30d = 35
    pooled_included_credits = seats_total * included_ent
    consumed_credits = 492_400
    overage_credits = max(0, consumed_credits - pooled_included_credits)

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "enterprise": config.enterprise_slug,
        "window": "28-day rolling (2-day finalization lag)",
        "copilot_adoption": {
            "total_licensed_seats": seats_total,
            "active_users_28d": seats_active,
            "inactive_seats_over_30d": seats_inactive_30d,
            "seat_utilization_percent": round((seats_active / seats_total) * 100, 1),
            "reclaimable_monthly_spend_usd": round(seats_inactive_30d * 39.0, 2),
            "code_acceptance_rate_percent": 31.4,
            "agent_pr_count_28d": 42,
            "agent_pr_human_approved_percent": 100.0,
            "top_clients": [
                {"client": "VS Code", "active_users": 84},
                {"client": "JetBrains IDEs", "active_users": 15},
                {"client": "Copilot CLI", "active_users": 29},
                {"client": "GitHub.com / Cloud Agent", "active_users": 38},
            ],
        },
        "ai_credits_and_billing": {
            "billing_model": "GitHub AI Credits (effective June 1, 2026)",
            "unit_price_usd": unit_price,
            "enterprise_pooled_included_credits": pooled_included_credits,
            "consumed_credits_mtd": consumed_credits,
            "pool_utilization_percent": round((consumed_credits / pooled_included_credits) * 100, 1),
            "overage_credits_mtd": overage_credits,
            "estimated_overage_usd": round(overage_credits * unit_price, 2),
            "by_model": [
                {"model": "gpt-4.1", "credits": 124_000, "share_pct": 25.2},
                {"model": "gpt-5.3-codex", "credits": 182_600, "share_pct": 37.1},
                {"model": "claude-sonnet-4", "credits": 141_300, "share_pct": 28.7},
                {"model": "claude-opus-4", "credits": 44_500, "share_pct": 9.0},
            ],
            "by_cost_center": [
                {"cost_center": "cc-payments", "budget_usd": 2500, "actual_usd": 1720, "burn_pct": 68.8},
                {"cost_center": "cc-platform-core", "budget_usd": 1500, "actual_usd": 940, "burn_pct": 62.7},
                {"cost_center": "cc-innovation", "budget_usd": 1000, "actual_usd": 410, "burn_pct": 41.0},
            ],
        },
        "actions_and_arc_aks": {
            "total_jobs_28d": 14_820,
            "github_hosted_minutes": 48_200,
            "arc_aks_ephemeral_jobs": 9_340,
            "arc_aks_median_startup_seconds": 11.4,
            "arc_aks_failed_pod_rate_percent": 0.4,
            "scale_to_zero_savings_percent": 61.0,
        },
        "security_and_audit": {
            "audit_events_streamed_28d": 284_910,
            "push_protection_secrets_blocked": 19,
            "push_protection_bypasses": 1,
            "ruleset_bypass_events": 0,
            "codeql_high_critical_open": 3,
            "dependabot_autofix_prs_merged": 27,
        },
    }


class AnalyticsReporter:
    """Queries GitHub Copilot Usage Metrics, Enhanced Billing AI Credits, and Audit APIs."""

    def __init__(self, client: Optional[GitHubApiClient], config: GovernanceConfig) -> None:
        self.client = client
        self.config = config

    def get_copilot_28d_report_links(self) -> Dict[str, Any]:
        if self.client is None:
            return {"mode": "mock", "download_links": []}
        ent = self.config.enterprise_slug
        return self.client.get(f"/enterprises/{ent}/copilot/metrics/reports/enterprise-28-day/latest") or {}

    def get_ai_credit_usage(
        self, year: Optional[int] = None, month: Optional[int] = None, cost_center_id: Optional[str] = None
    ) -> Dict[str, Any]:
        if self.client is None:
            return build_sample_analytics(self.config)["ai_credits_and_billing"]
        ent = self.config.enterprise_slug
        params: Dict[str, Any] = {}
        if year:
            params["year"] = year
        if month:
            params["month"] = month
        if cost_center_id:
            params["cost_center_id"] = cost_center_id
        return self.client.get(f"/enterprises/{ent}/settings/billing/ai_credit/usage", params=params) or {}

    def get_billing_usage_summary(self, year: Optional[int] = None, month: Optional[int] = None) -> Dict[str, Any]:
        if self.client is None:
            return {"usageItems": []}
        ent = self.config.enterprise_slug
        params: Dict[str, Any] = {}
        if year:
            params["year"] = year
        if month:
            params["month"] = month
        return self.client.get(f"/enterprises/{ent}/settings/billing/usage/summary", params=params) or {}

    def query_audit_events(self, phrase: str = "", include: str = "all", per_page: int = 50) -> List[Dict[str, Any]]:
        if self.client is None:
            return []
        ent = self.config.enterprise_slug
        params: Dict[str, Any] = {"include": include, "per_page": per_page}
        if phrase:
            params["phrase"] = phrase
        res = self.client.get(f"/enterprises/{ent}/audit-log", params=params)
        return res if isinstance(res, list) else []

    def generate_executive_snapshot(self, use_mock: bool = False) -> Dict[str, Any]:
        if use_mock or self.client is None:
            return build_sample_analytics(self.config)
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "enterprise": self.config.enterprise_slug,
            "copilot_28d_report": self.get_copilot_28d_report_links(),
            "ai_credit_usage": self.get_ai_credit_usage(),
            "billing_summary": self.get_billing_usage_summary(),
        }
