"""OAuth grant status for MCP gateways."""

from enum import StrEnum


class GrantStatus(StrEnum):
    USABLE = "usable"
    REFRESHABLE = "refreshable"
    NEEDS_AUTHORIZATION = "needs_authorization"

    @property
    def authorized(self) -> bool:
        """Whether the grant allows use or a refresh attempt without prompting."""
        return self in (GrantStatus.USABLE, GrantStatus.REFRESHABLE)


def grant_status(
    *,
    at: float,
    has_access_token: bool = False,
    access_token_expires_at: float | None = None,
    has_refresh_token: bool = False,
    authorization_invalid: bool = False,
) -> GrantStatus:
    """Classify a grant at a given Unix time, using None for unknown expiry."""
    if authorization_invalid:
        return GrantStatus.NEEDS_AUTHORIZATION
    if has_access_token and (
        access_token_expires_at is None or access_token_expires_at > at
    ):
        return GrantStatus.USABLE
    if has_refresh_token:
        return GrantStatus.REFRESHABLE
    return GrantStatus.NEEDS_AUTHORIZATION
