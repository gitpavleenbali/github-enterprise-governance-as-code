# Contributing to GitHub Enterprise Governance-as-Code

All governance changes follow GitOps: propose changes via pull request, validate via CI, and deploy through environment-gated approvals.

## Change Lifecycle

1. Create a short-lived branch (`policy/<topic>` or `feat/<topic>`) from `main`.
2. Update declarative policy YAML files in `config/` or reusable Terraform/Python modules.
3. Run local validation before opening a pull request:
   - `governance validate`
   - `terraform fmt -check -recursive terraform/`
   - `pytest`
4. Open a pull request against `main` documenting business intent, blast radius, rollback procedure, and whether any AI assistance was used.
5. Required CODEOWNERS (Platform Governance, Security Engineering, and Identity Engineering for IAM/OIDC changes) review and approve.
6. Production deployment runs only after protected environment approval with short-lived OIDC/GitHub App credentials.

## Security Rules

- Never commit personal access tokens, GitHub App private keys, Azure client secrets, or Terraform state files.
- Pin third-party GitHub Actions to full 40-character commit SHAs.
- Keep preview GitHub APIs isolated behind explicit feature flags in `config/`.
- Record any temporary policy waiver in `config/exceptions.yaml` with an owner, ticket reference, and expiry date.
