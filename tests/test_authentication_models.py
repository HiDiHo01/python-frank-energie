"""Compatibility checks for the two public authentication models."""

from dataclasses import asdict
from datetime import UTC, datetime, timedelta

import pytest
from freezegun import freeze_time

from python_frank_energie import Authentication, FrankEnergie
from python_frank_energie.authentication import Authentication as StandaloneAuthentication
from python_frank_energie.models import Authentication as ClientAuthentication


def test_authentication_imports_and_constructors():
    """Preserve both dataclass shapes and the client's credential type."""
    assert Authentication is StandaloneAuthentication
    standalone = Authentication(auth_token="access", refresh_token="refresh")
    client = FrankEnergie(auth_token="access", refresh_token="refresh", version="v1")
    client_auth = client.auth

    assert standalone.authToken == "access"
    assert standalone.refreshToken == "refresh"
    assert standalone.version is None
    assert type(client_auth) is ClientAuthentication
    assert type(standalone) is not type(client_auth)
    assert asdict(standalone)["auth_token"] == asdict(client_auth)["authToken"]
    assert client_auth.refreshToken == "refresh"


@pytest.mark.parametrize("operation", ["login", "renewToken"])
def test_authentication_parsers_keep_distinct_metadata_contracts(operation):
    """Both parsers select the same payload and retain their result contracts."""
    response = {
        "data": {"version": "v1", operation: {"authToken": "access", "refreshToken": "refresh"}},
    }
    standalone = Authentication.from_dict(response)
    client = ClientAuthentication.from_dict(response)

    assert type(standalone) is Authentication
    assert type(client) is ClientAuthentication
    assert standalone.authToken == client.authToken == "access"
    assert standalone.refreshToken == client.refreshToken == "refresh"
    assert standalone.version is None
    assert client.version == "v1"


@freeze_time("2026-01-01")
@pytest.mark.parametrize("remaining_seconds, expired", [(300, True), (301, False)])
def test_authentication_models_use_same_renewal_boundary(remaining_seconds, expired):
    """Both public models apply the five-minute access-token renewal window."""
    expiry = datetime.now(UTC) + timedelta(seconds=remaining_seconds)
    standalone = Authentication("access", "refresh", token_expires_at=expiry, refresh_token_expires_at=expiry)
    client = ClientAuthentication("access", "refresh", None, token_expires_at=expiry)

    assert standalone.is_expired is expired
    assert standalone.is_refresh_token_expired is expired
    assert client.is_expired is expired


def test_standalone_parser_does_not_log_credentials(caplog):
    """Debug output excludes the token values in a successful response."""
    with caplog.at_level("DEBUG", logger="python_frank_energie.authentication"):
        Authentication.from_dict(
            {"data": {"login": {"authToken": "synthetic-access-secret", "refreshToken": "synthetic-refresh-secret"}}}
        )

    assert "synthetic-access-secret" not in caplog.text
    assert "synthetic-refresh-secret" not in caplog.text
