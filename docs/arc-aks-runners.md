# GitHub Actions & Actions Runner Controller (ARC) on AKS Operations Guide

## Architecture Summary

ARC replaces static, long-lived self-hosted runner VMs with **ephemeral, single-job Kubernetes pods** orchestrated on a **private Azure Kubernetes Service (AKS)** cluster.

- **Controller Namespace (`arc-systems`):** Hosts `gha-runner-scale-set-controller` (2 replicas) and `RunnerScaleSetListener` pods maintaining outbound HTTPS long-poll connections to GitHub Actions (zero inbound internet ports required).
- **CI Runner Scale Set (`arc-runners-ci`):** Dedicated tainted AKS node pool (`workload=github-ci:NoSchedule`), `minRunners: 0` (scale-to-zero cost savings), `maxRunners: 30`, Kubernetes `containerMode` (no privileged Docker-in-Docker).
- **Prod Runner Scale Set (`arc-runners-prod`):** Dedicated isolated node pool (`workload=github-prod:NoSchedule`), restricted via GitHub Runner Groups to approved Tier 1 repositories and reusable deployment workflows only.
- **Identity & Secrets:** GitHub App private key stored in **Azure Key Vault** (RBAC + Private Endpoint) and projected via the **Secrets Store CSI Driver**. Cloud deployments authenticate via **GitHub OIDC -> Microsoft Entra ID Workload Identity** (zero stored Azure client secrets).
- **Network Security:** Azure CNI Overlay + Cilium network policies blocking Azure IMDS (`169.254.169.254`) from untrusted CI pods; hub Azure Firewall enforcing egress FQDN allowlist.

## Admin Troubleshooting Runbook

Run `.\scripts\arc-aks\Diagnose-ArcRunners.ps1` or follow this 5-step triage flow:

| Symptom | First Check | Common Root Cause | Resolution |
|---|---|---|---|
| Jobs stuck in **Queued** | `kubectl get autoscalinglisteners -n arc-runners-ci` | Listener unable to reach `api.github.com` or GitHub App rate-limited / secret mismatch | Check listener logs, Azure Firewall FQDN allowlist, and Key Vault CSI secret mount |
| Runner pods stuck in **Pending** | `kubectl describe pod <pod> -n arc-runners-ci` | Node pool autoscaler at `max_count`, subnet IP exhaustion, or taint/toleration mismatch | Verify `arcci` node pool max nodes, subnet CIDR, and `workload=github-ci:NoSchedule` toleration |
| Runner pods failing with **ImagePullBackOff** | `kubectl get events -n arc-runners-ci` | Missing `AcrPull` RBAC on AKS kubelet identity or private DNS zone link missing for ACR | Verify `AcrPull` assignment and `privatelink.azurecr.io` DNS link |
| Runner OOMKilled mid-build | Azure Monitor `KubePodInventory` KQL | Build toolchain exceeds container `memory.limit` (4Gi default) | Route heavy builds to a dedicated large-SKU runner scale set |
| OIDC `azure/login` fails | Check job `permissions: id-token: write` & Entra FIC | Subject claim mismatch (`repo:org/repo:environment:production`) | Align `github_actions_organization_oidc_subject_claim_customization_template` with Entra FIC |
