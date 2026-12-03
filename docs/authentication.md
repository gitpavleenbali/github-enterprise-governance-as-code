# Identity & Authentication Architecture

## Human Identity Governance (Entra ID + EMU)

- **Identity Provider:** Microsoft Entra ID via SAML 2.0 / OIDC and automated SCIM 2.0 Joiner/Mover/Leaver provisioning.
- **Enterprise Managed Users (EMU):** Recommended for strict enterprise account ownership, preventing personal account sprawl and unmanaged public repository creation.
- **Team Sync:** Map Entra Security Groups (`SG-GH-Platform-Governance`, `SG-GH-Security-Engineering`, `SG-GH-App-Engineering`) to GitHub Teams; keep organization base repository permission set to **`none`**.
- **Break-Glass Access:** Maintain 2 dedicated break-glass owner accounts protected by hardware MFA / Entra PIM with real-time Sentinel login alerts and mandatory post-incident review.

## Non-Human Identity Decision Matrix

| Actor / Use Case | Recommended Identity | Maximum Lifetime | Prohibited Pattern |
|---|---|---|---|
| Workflow acting in its own repository | `GITHUB_TOKEN` (default `read`) | Single job duration | `permissions: write-all` |
| Workflow deploying to Azure / AKS | GitHub OIDC -> Entra Managed Identity | ~15 min federated JWT | Static Azure SP client secret |
| Cross-repo automation & ARC on AKS | GitHub App Installation Token | 60 minutes (auto-rotated) | Personal Access Token bound to an employee |
| Enterprise AI Controls API automation | GitHub App User Token w/ Custom Role | Short-lived session | Granting Enterprise Owner to a service bot |
| Enterprise Audit Log REST polling | Scoped Classic PAT (`read:audit_log`) in Key Vault | <= 30 days rotation | Long-lived unrotated admin PAT |
