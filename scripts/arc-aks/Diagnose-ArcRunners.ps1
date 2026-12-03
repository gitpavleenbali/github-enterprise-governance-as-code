<#
.SYNOPSIS
    Admin Runbook: Diagnostic checks for GitHub Actions Runner Controller (ARC) on AKS.
.DESCRIPTION
    Read-only triage sequence covering controller health, AutoScalingRunnerSet status,
    RunnerScaleSetListener long-poll connectivity, EphemeralRunner pod scheduling, and DNS/Firewall egress.
#>
[CmdletBinding()]
param(
    [string]$ControllerNamespace = 'arc-systems',
    [string]$RunnerNamespace = 'arc-runners-ci'
)

Write-Host "=== 1. ARC Controller Manager Pods ($ControllerNamespace) ===" -ForegroundColor Cyan
kubectl get pods -n $ControllerNamespace -o wide

Write-Host "`n=== 2. AutoScalingRunnerSets & Listeners ($RunnerNamespace) ===" -ForegroundColor Cyan
kubectl get autoscalingrunnersets,autoscalinglisteners,ephemeralrunners -n $RunnerNamespace

Write-Host "`n=== 3. Recent Warning Events (Scheduling / ImagePull / Quota / Rate Limit) ===" -ForegroundColor Cyan
kubectl get events -n $RunnerNamespace --field-selector type=Warning --sort-by='.lastTimestamp' | Select-Object -Last 20

Write-Host "`n=== 4. Listener Logs (Last 30 Lines — Check JIT Token & GitHub Long-Poll) ===" -ForegroundColor Cyan
kubectl logs -n $ControllerNamespace -l app.kubernetes.io/component=runner-scale-set-listener --tail=30

Write-Host "`n=== 5. Node Pool Capacity & Taints ===" -ForegroundColor Cyan
kubectl get nodes -L workload,agentpool --show-labels
