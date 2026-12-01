"""Shared policy for the two public authentication models."""

from datetime import UTC, datetime, timedelta

DEFAULT_TOKEN_RENEWAL_MARGIN = timedelta(minutes=5)


def extract_token_payload(data: dict[str, object]) -> dict[str, object] | None:
    """Return the login payload, falling back to renewal when absent."""
    login = data.get("login")
    if isinstance(login, dict):
        return login
    renewal = data.get("renewToken")
    if isinstance(renewal, dict):
        return renewal
    return None


def token_needs_renewal(token: str, expires_at: datetime | None, margin: timedelta) -> bool:
    """Apply the shared renewal window and unknown-expiry policy."""
    if expires_at is None:
        return bool(token and len(token.split(".")) >= 3)
    return datetime.now(UTC) >= expires_at - margin
