"""Authentication abstraction and minimum-permission matrix for GitHub API automation."""

from .provider import (
    AuthContext,
    AuthProvider,
    PERMISSIONS_MATRIX,
    TokenType,
    redact_secrets,
)

__all__ = [
    "AuthContext",
    "AuthProvider",
    "PERMISSIONS_MATRIX",
    "TokenType",
    "redact_secrets",
]
