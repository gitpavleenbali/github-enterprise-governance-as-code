from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

import pytest

from gh_governance.authentication import AuthContext, TokenType
from gh_governance.configuration import GovernanceConfig, load_governance_config


REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture()
def governance_config() -> GovernanceConfig:
    return load_governance_config(REPO_ROOT / "config")


@pytest.fixture()
def mock_auth() -> AuthContext:
    return AuthContext(
        token="ghs_mock_installation_token_1234567890",
        token_type=TokenType.GITHUB_APP_INSTALLATION,
        source_env_var="GITHUB_APP_INSTALLATION_TOKEN",
    )


def make_http_response(
    status_code: int = 200,
    json_data: Any = None,
    headers: Optional[Dict[str, str]] = None,
    text: str = "",
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.text = text if text else ("{}" if json_data is not None else "")
    resp.json.return_value = json_data
    return resp
