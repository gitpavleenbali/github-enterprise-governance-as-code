# Reporting, Analytics, Cost & Observability Guide

Designed for Enterprise and Organization Owners who need repeatable visibility across Copilot adoption, AI Credit spend, Actions/ARC runner operations, and security/audit posture.

## 1. Native Dashboards vs Exports vs REST APIs

| Domain | Native GitHub UI Dashboard | CSV / NDJSON Export | REST API Endpoint (`2026-03-10`) | Recommended Cadence |
|---|---|---|---|---|
| **Copilot Adoption & Engagement** | Enterprise Insights -> Copilot Usage & IDE Code Generation | Daily NDJSON download (up to 1 yr) | `GET /enterprises/{ent}/copilot/metrics/reports/enterprise-28-day/latest` & `enterprise-1-day` | Daily automated pull into Log Analytics / Power BI |
| **Per-User & Per-Team Adoption** | Org -> Copilot -> Access | User Activity CSV | `GET /enterprises/{ent}/copilot/metrics/reports/users-28-day/latest` & `user-teams-1-day` | Weekly team enablement review |
| **Agent PR & Code Review Impact** | Copilot Usage -> Agent Adoption | Daily Repos NDJSON | `GET /enterprises/{ent}/copilot/metrics/reports/repos-1-day` | Weekly engineering review |
| **Seat Utilization & Inactive Users** | Org -> Settings -> Copilot -> Access | Seat list CSV | `GET /orgs/{org}/copilot/billing/seats` (`last_activity_at`) | Monthly 30-day inactive seat reclamation |
| **AI Credits & Model Spend** | Enterprise -> Billing -> Usage / AI Credits | Usage-Based Billing CSV | `GET /enterprises/{ent}/settings/billing/ai_credit/usage` (filter by `cost_center_id`, `model`, `org`) | Weekly FinOps budget burn check |
| **Actions & Storage Spend** | Enterprise -> Billing -> Usage | Metered Usage CSV | `GET /enterprises/{ent}/settings/billing/usage/summary` | Monthly showback / chargeback |
| **Audit & Security Activity** | Enterprise -> Settings -> Audit Log | JSON/CSV export (UI) | `GET /enterprises/{ent}/audit-log` + **Event Hubs Streaming** | Real-time streaming to Microsoft Sentinel |

## 2. GitHub AI Credits Model (Effective June 1, 2026)

- **Billing Unit:** $0.01 per AI Credit (token-based consumption replacing legacy Premium Request Units).
- **Included Monthly Allowance (Pooled at Enterprise Level):**
  - **Copilot Business:** 1,900 AI Credits / seat / month.
  - **Copilot Enterprise:** 3,900 AI Credits / seat / month.
- **Included Unlimited Baseline:** IDE code completions and Next Edit Suggestions (NES).
- **Cost Controls:** Configure Enterprise Cost Centers (`cc-payments`, `cc-platform-core`, `cc-innovation`), monthly budgets, alert thresholds (50% / 75% / 90% / 100%), and `stop_usage_at_limit` guardrails.

## 3. Running Analytics & Compliance Reports via CLI

```bash
# Export Copilot adoption, AI Credits spend, ARC runner & audit snapshot
governance report --mock --out-file out/analytics-report.json

# Run full Desired-vs-Actual compliance scan (JSON + CSV + Markdown + HTML Dashboard)
governance compliance scan --mock --out-dir out/compliance
```

## 4. Azure Monitor & Microsoft Sentinel Integration

Ready-to-run KQL queries for Log Analytics and Microsoft Sentinel are maintained in `scripts/arc-aks/azure-monitor-kql-queries.kql`, covering:
1. High-risk governance changes (ruleset deletions, bypass invocations, Org Owner grants, push-protection bypasses).
2. Copilot AI Controls & model policy audit trail.
3. ARC on AKS pod failures, OOMKills, and queue pressure (`gha_assigned_jobs` vs `gha_registered_runners`).
4. End-to-end agent PR -> human approval -> environment deployment correlation.
