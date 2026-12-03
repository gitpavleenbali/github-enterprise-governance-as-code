<#
.SYNOPSIS
    Zero-Install GitHub CLI (`gh api`) Admin Cookbook (X-GitHub-Api-Version: 2026-03-10).
    Use this when your organization has neither Terraform nor Python — just `gh` CLI + JSON files.
#>

$Enterprise = 'enterprise-platform'
$Org        = 'enterprise-core'
$ApiVer     = 'X-GitHub-Api-Version: 2026-03-10'

# 1. Read-Only Discovery (Org settings, Rulesets, Live Copilot Models, Seats, AI Credits)
gh api -H $ApiVer "/orgs/$Org"
gh api -H $ApiVer "/orgs/$Org/rulesets"
gh api -H $ApiVer "/enterprises/$Enterprise/copilot/model-policies"
gh api -H $ApiVer "/orgs/$Org/copilot/billing/seats" --paginate
gh api -H $ApiVer "/enterprises/$Enterprise/copilot/metrics/reports/enterprise-28-day/latest"
gh api -H $ApiVer "/enterprises/$Enterprise/settings/billing/ai_credit/usage"

# 2. Apply Organization Settings from declarative JSON (Zero Terraform)
gh api --method PATCH -H $ApiVer "/orgs/$Org" --input scripts/json-payloads/org-settings.json

# 3. Create Tier 1 Organization Branch Ruleset from declarative JSON
gh api --method POST -H $ApiVer "/orgs/$Org/rulesets" --input scripts/json-payloads/org-ruleset-tier1.json

# 4. Enforce Actions SHA Pinning & Read-Only Default GITHUB_TOKEN
gh api --method PUT -H $ApiVer "/orgs/$Org/actions/permissions" -f enabled_repositories=all -f allowed_actions=selected -F sha_pinning_required=true
gh api --method PUT -H $ApiVer "/orgs/$Org/actions/permissions/workflow" -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false

# 5. Apply Enterprise Copilot Model Policies (Fail-Closed Default)
gh api --method PATCH -H $ApiVer "/enterprises/$Enterprise/copilot/model-policies" --input scripts/json-payloads/copilot-model-policies.json

# 6. Create Enforced Enterprise Code Security Configuration (GHAS)
gh api --method POST -H $ApiVer "/enterprises/$Enterprise/code-security/configurations" --input scripts/json-payloads/code-security-tier1.json

# 7. Deploy Azure ARC on AKS, OIDC Federated Identities, Event Hubs & Log Analytics via Native Bicep (Zero Terraform)
# az deployment group what-if --resource-group rg-gh-arc-prod-weu --template-file bicep/azure-arc-aks/main.bicep --parameters bicep/azure-arc-aks/main.bicepparam
