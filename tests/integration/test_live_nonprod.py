"""Opt-in integration tests against a dedicated non-production GitHub organization.

NEVER run against a production enterprise. Enable only in a dedicated sandbox by setting:
  RUN_LIVE_GITHUB_INTEGRATION=1
  GITHUB_TEST_ORG=<nonprod-org>
  GITHUB_APP_INSTALLATION_TOKEN=<scoped-token>
"""

from __future__ import annotations

import os
import pytest

from gh_governance.api import GitHubApiClient
from gh_governance.authentication import AuthProvider


pytestmark = pytest.mark.integration


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_GITHUB_INTEGRATION") != "1",
    reason="Live GitHub non-prod integration tests require RUN_LIVE_GITHUB_INTEGRATION=1",
)
def test_nonprod_org_readonly_discovery():
    org = os.environ["GITHUB_TEST_ORG"]
    auth = AuthProvider().resolve()
    client = GitHubApiClient(auth=auth, dry_run=True)
    meta = client.get(f"/orgs/{org}")
    assert meta["login"].lower() == org.lower()
