"""Client credential and request context ownership contracts."""

from unittest.mock import patch

import pytest

from python_frank_energie import FrankEnergie
from python_frank_energie.exceptions import RefreshTokenInvalidException


@pytest.mark.parametrize(
    ("access", "refresh", "expected"),
    [
        (None, None, None),
        ("persisted-access", None, ("persisted-access", "")),
        (None, "persisted-refresh", ("", "persisted-refresh")),
        ("persisted-access", "persisted-refresh", ("persisted-access", "persisted-refresh")),
    ],
)
def test_get_tokens_reads_authoritative_credentials(
    access: str | None, refresh: str | None, expected: tuple[str, str] | None
) -> None:
    """Expose the current token pair independently of the legacy writable attributes."""
    client = FrankEnergie(auth_token=access, refresh_token=refresh)

    assert client.access_token is None
    assert client.refresh_token is None
    assert client.get_tokens() == expected

    client.access_token = "legacy-access"
    client.refresh_token = "legacy-refresh"

    assert client.access_token == "legacy-access"
    assert client.refresh_token == "legacy-refresh"
    assert client.get_tokens() == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("final_operation", ["logout", "rejected renewal"])
async def test_get_tokens_tracks_credential_transitions(final_operation: str) -> None:
    """Read installed credentials after login and renewal, then observe clearing."""
    client = FrankEnergie()
    login = {"data": {"login": {"authToken": "login-access", "refreshToken": "login-refresh"}}}
    renewal = {"data": {"renewToken": {"authToken": "renewed-access", "refreshToken": "renewed-refresh"}}}
    final_response = (
        {"data": {"logout": True}}
        if final_operation == "logout"
        else RefreshTokenInvalidException("Synthetic rejected refresh")
    )

    with patch.object(client, "_query", side_effect=[login, renewal, final_response]):
        await client.login("synthetic@example.test", "synthetic-password")
        original = client.get_tokens()
        assert original == ("login-access", "login-refresh")

        await client.renew_token()
        assert client.get_tokens() == ("renewed-access", "renewed-refresh")
        assert original == ("login-access", "login-refresh")

        if final_operation == "logout":
            assert await client.logout("synthetic-installation")
        else:
            with pytest.raises(RefreshTokenInvalidException):
                await client.renew_token()

    assert client.get_tokens() is None
