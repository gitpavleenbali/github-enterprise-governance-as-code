from __future__ import annotations

import re

from gh_governance.authentication import AuthProvider


def test_terraform_providers_are_pinned(repo_root):
    providers = (repo_root / "terraform" / "providers.tf").read_text(encoding="utf-8")
    assert 'version = "~> 6.13.0"' in providers
    assert 'version = "~> 4.0"' in providers
    assert 'use_oidc = true' in providers


def test_workflows_pin_third_party_actions_to_full_sha(repo_root):
    sha_pattern = re.compile(r"uses:\s+[\w\-]+/[\w\-]+@[0-9a-f]{40}")
    for wf in (repo_root / ".github" / "workflows").glob("*.yml"):
        text = wf.read_text(encoding="utf-8")
        uses_lines = [line.strip() for line in text.splitlines() if "uses:" in line]
        assert uses_lines, f"{wf.name} has no action uses lines"
        for line in uses_lines:
            assert sha_pattern.search(line), f"Unpinned Action in {wf.name}: {line}"
        assert "persist-credentials: false" in text, f"{wf.name} must set persist-credentials: false"


def test_no_hardcoded_github_tokens_in_repo_configs_or_terraform(repo_root):
    for folder in ("config", "terraform", "templates", "bicep", "scripts"):
        for path in (repo_root / folder).rglob("*"):
            if path.is_file() and path.suffix in {".yaml", ".yml", ".tf", ".bicep", ".bicepparam", ".json", ".md", ".ps1", ".psm1"}:
                hits = AuthProvider.validate_no_hardcoded_secrets(path.read_text(encoding="utf-8"))
                assert not hits, f"Hardcoded secret detected in {path}"


def test_zero_terraform_json_payloads_and_bicep_exist_and_parse(repo_root):
    import json

    payloads_dir = repo_root / "scripts" / "json-payloads"
    expected = [
        "org-settings.json",
        "org-ruleset-tier1.json",
        "actions-permissions.json",
        "copilot-model-policies.json",
        "code-security-tier1.json",
    ]
    for fname in expected:
        data = json.loads((payloads_dir / fname).read_text(encoding="utf-8"))
        assert isinstance(data, dict) and len(data) > 0

    bicep_text = (repo_root / "bicep" / "azure-arc-aks" / "main.bicep").read_text(encoding="utf-8")
    assert "Microsoft.ContainerService/managedClusters" in bicep_text
    assert "federatedIdentityCredentials" in bicep_text
