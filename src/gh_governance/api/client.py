"""Resilient, idempotent GitHub REST & GraphQL API client.

Features:
- Standard headers including X-GitHub-Api-Version: 2026-03-10
- Automatic Link-header pagination
- Rate-limit inspection & exponential backoff retry on 429/5xx
- First-class dry-run mode (never mutates when dry_run=True)
- Structured logging with automatic secret redaction
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

import requests

from gh_governance import GITHUB_API_VERSION
from gh_governance.authentication import AuthContext, redact_secrets

logger = logging.getLogger("gh_governance.api")


class GitHubApiError(RuntimeError):
    """Structured error raised on non-recoverable GitHub API failures."""

    def __init__(self, status_code: int, method: str, endpoint: str, message: str) -> None:
        self.status_code = status_code
        self.method = method
        self.endpoint = endpoint
        self.message = redact_secrets(message)
        super().__init__(f"GitHub API {method} {endpoint} failed ({status_code}): {self.message}")


class RateLimitExceededError(GitHubApiError):
    """Raised when primary or secondary rate limits cannot be recovered within retry budget."""


@dataclass
class DryRunAction:
    method: str
    endpoint: str
    payload: Optional[Dict[str, Any]] = None
    reason: str = ""
    diff: Dict[str, Any] = field(default_factory=dict)


class GitHubApiClient:
    """GitHub REST & GraphQL client with pagination, rate-limit backoff, and dry-run safety."""

    def __init__(
        self,
        auth: AuthContext,
        base_url: str = "https://api.github.com",
        api_version: str = GITHUB_API_VERSION,
        dry_run: bool = True,
        max_retries: int = 3,
        backoff_base_seconds: float = 0.5,
        timeout_seconds: int = 30,
        session: Optional[requests.Session] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.auth = auth
        self.base_url = base_url.rstrip("/")
        self.api_version = api_version
        self.dry_run = dry_run
        self.max_retries = max_retries
        self.backoff_base_seconds = backoff_base_seconds
        self.timeout_seconds = timeout_seconds
        self.session = session or requests.Session()
        self._sleep = sleep_fn
        self.recorded_dry_run_actions: List[DryRunAction] = []

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": self.api_version,
            "User-Agent": "github-enterprise-governance-as-code/1.0",
            **self.auth.authorization_header(),
        }
        if extra:
            headers.update(extra)
        return headers

    def _full_url(self, endpoint: str) -> str:
        if endpoint.startswith("http://") or endpoint.startswith("https://"):
            return endpoint
        return f"{self.base_url}/{endpoint.lstrip('/')}"

    def request(
        self,
        method: str,
        endpoint: str,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        reason: str = "",
    ) -> Any:
        method_upper = method.upper()
        if method_upper in {"POST", "PUT", "PATCH", "DELETE"} and self.dry_run:
            action = DryRunAction(
                method=method_upper,
                endpoint=endpoint,
                payload=json_body,
                reason=reason or "Dry-run mode active: mutation skipped",
            )
            self.recorded_dry_run_actions.append(action)
            logger.info("[DRY-RUN] %s %s (%s)", method_upper, endpoint, action.reason)
            return {"dry_run": True, "method": method_upper, "endpoint": endpoint, "payload": json_body}

        url = self._full_url(endpoint)
        for attempt in range(self.max_retries + 1):
            resp = self.session.request(
                method=method_upper,
                url=url,
                headers=self._headers(),
                params=params,
                json=json_body,
                timeout=self.timeout_seconds,
            )

            # Check rate limit or transient server error
            remaining = resp.headers.get("X-RateLimit-Remaining")
            is_rate_limited = resp.status_code == 429 or (
                resp.status_code == 403 and remaining == "0"
            )
            is_transient = resp.status_code in {500, 502, 503, 504}

            if is_rate_limited or is_transient:
                if attempt < self.max_retries:
                    retry_after = resp.headers.get("Retry-After")
                    delay = (
                        float(retry_after)
                        if retry_after and retry_after.isdigit()
                        else self.backoff_base_seconds * (2**attempt)
                    )
                    logger.warning(
                        "Retryable HTTP %s on %s %s; backing off %.2fs (attempt %d/%d)",
                        resp.status_code,
                        method_upper,
                        endpoint,
                        delay,
                        attempt + 1,
                        self.max_retries,
                    )
                    self._sleep(delay)
                    continue
                if is_rate_limited:
                    raise RateLimitExceededError(resp.status_code, method_upper, endpoint, resp.text)

            if resp.status_code == 204:
                return None

            if 200 <= resp.status_code < 300:
                if not resp.text:
                    return None
                return resp.json()

            raise GitHubApiError(resp.status_code, method_upper, endpoint, resp.text)

        raise GitHubApiError(500, method_upper, endpoint, "Exhausted retry budget")

    def get(self, endpoint: str, params: Optional[Dict[str, Any]] = None) -> Any:
        return self.request("GET", endpoint, params=params)

    def get_paginated(
        self,
        endpoint: str,
        params: Optional[Dict[str, Any]] = None,
        items_key: Optional[str] = None,
        per_page: int = 100,
    ) -> List[Any]:
        """Follow GitHub Link: <...>; rel="next" headers across all pages."""
        results: List[Any] = []
        next_url: Optional[str] = self._full_url(endpoint)
        query_params = dict(params or {})
        query_params.setdefault("per_page", per_page)

        first = True
        while next_url:
            resp = self.session.request(
                method="GET",
                url=next_url,
                headers=self._headers(),
                params=query_params if first else None,
                timeout=self.timeout_seconds,
            )
            first = False
            if not (200 <= resp.status_code < 300):
                raise GitHubApiError(resp.status_code, "GET", next_url, resp.text)
            payload = resp.json()
            if items_key and isinstance(payload, dict):
                results.extend(payload.get(items_key, []))
            elif isinstance(payload, list):
                results.extend(payload)
            else:
                results.append(payload)
            next_url = self._parse_next_link(resp.headers.get("Link", ""))
        return results

    @staticmethod
    def _parse_next_link(link_header: str) -> Optional[str]:
        if not link_header:
            return None
        match = re.search(r'<([^>]+)>;\s*rel="next"', link_header)
        return match.group(1) if match else None

    def graphql(self, query: str, variables: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a GitHub GraphQL query (read-only queries always run even in dry_run)."""
        url = self._full_url("/graphql")
        resp = self.session.request(
            method="POST",
            url=url,
            headers=self._headers(),
            json={"query": query, "variables": variables or {}},
            timeout=self.timeout_seconds,
        )
        if not (200 <= resp.status_code < 300):
            raise GitHubApiError(resp.status_code, "POST", "/graphql", resp.text)
        body = resp.json()
        if "errors" in body and body["errors"]:
            raise GitHubApiError(422, "POST", "/graphql", str(body["errors"]))
        return body.get("data", {})

    def reconcile_patch(
        self,
        get_endpoint: str,
        patch_endpoint: str,
        desired_fields: Dict[str, Any],
        reason: str = "",
    ) -> Dict[str, Any]:
        """Idempotent GET-before-PATCH helper: only sends PATCH if desired state differs."""
        current = self.get(get_endpoint) or {}
        changes: Dict[str, Dict[str, Any]] = {}
        for key, expected in desired_fields.items():
            actual = current.get(key)
            if actual != expected:
                changes[key] = {"current": actual, "desired": expected}

        if not changes:
            return {"changed": False, "endpoint": patch_endpoint, "diff": {}}

        if self.dry_run:
            action = DryRunAction(
                method="PATCH",
                endpoint=patch_endpoint,
                payload={k: v["desired"] for k, v in changes.items()},
                reason=reason or "State drift detected",
                diff=changes,
            )
            self.recorded_dry_run_actions.append(action)
            return {"changed": True, "dry_run": True, "endpoint": patch_endpoint, "diff": changes}

        response = self.request(
            "PATCH",
            patch_endpoint,
            json_body={k: v["desired"] for k, v in changes.items()},
            reason=reason,
        )
        return {"changed": True, "dry_run": False, "endpoint": patch_endpoint, "diff": changes, "response": response}
