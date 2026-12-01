"""Regression tests for concurrent credential transitions."""

import asyncio
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import aiohttp
import pytest

from python_frank_energie import FrankEnergie, RateLimitException
from python_frank_energie.exceptions import AuthRequiredException
from python_frank_energie.models import Authentication

_TRANSPORT = "python_frank_energie._graphql_transport.post_graphql"


def _client(*, expired: bool = False) -> FrankEnergie:
    """Create a client with synthetic credentials and a borrowed mock session."""
    client = FrankEnergie(MagicMock(spec=aiohttp.ClientSession))
    expiry = datetime.now(UTC) + timedelta(hours=-1 if expired else 1)
    client._auth = Authentication("initial-access", "initial-refresh", None, expiry)
    return client


def _credentials_response(field: str, label: str) -> tuple[dict[str, object], None]:
    """Return a synthetic successful login or renewal response."""
    return {"data": {field: {"authToken": f"{label}-access", "refreshToken": f"{label}-refresh"}}}, None


@pytest.mark.asyncio
async def test_validation_waits_for_explicit_renewal() -> None:
    """The validator uses the fresh credentials instead of sending the old pair again."""
    client = _client(expired=True)
    renewal_started = asyncio.Event()
    release_renewal = asyncio.Event()
    validation_started = asyncio.Event()
    sent_pairs: list[tuple[str, str]] = []

    async def respond(_session, _url, payload, _headers, *, operation_name):
        """Hold the renewal response until validation has started."""
        assert operation_name == "RenewToken"
        variables = payload["variables"]
        sent_pairs.append((variables["authToken"], variables["refreshToken"]))
        renewal_started.set()
        await release_renewal.wait()
        return _credentials_response("renewToken", "renewed")

    async def validate() -> tuple[bool, Authentication | None]:
        """Record which credentials are current when validation returns."""
        validation_started.set()
        valid = await client.validate_authentication()
        return valid, client.auth

    with patch(_TRANSPORT, side_effect=respond):
        async with asyncio.timeout(5), asyncio.TaskGroup() as group:
            renewal = group.create_task(client.renew_token())
            await renewal_started.wait()
            validation = group.create_task(validate())
            await validation_started.wait()
            assert not validation.done(), "Validation returned before renewal completed"
            release_renewal.set()

    assert sent_pairs == [("initial-access", "initial-refresh")]
    valid, credentials = validation.result()
    assert valid is True
    assert credentials is renewal.result()
    assert client.auth is renewal.result()


@pytest.mark.asyncio
async def test_explicit_renewal_uses_credentials_from_in_flight_validation() -> None:
    """Explicit renewal still sends a request using the newly installed token pair."""
    client = _client(expired=True)
    renewal_started = asyncio.Event()
    release_renewal = asyncio.Event()
    explicit_started = asyncio.Event()
    sent_pairs: list[tuple[str, str]] = []

    async def respond(_session, _url, payload, _headers, *, operation_name):
        """Rotate to a new pair on each successful renewal."""
        assert operation_name == "RenewToken"
        variables = payload["variables"]
        sent_pairs.append((variables["authToken"], variables["refreshToken"]))
        if len(sent_pairs) == 1:
            renewal_started.set()
            await release_renewal.wait()
            return _credentials_response("renewToken", "automatic")
        return _credentials_response("renewToken", "explicit")

    async def renew() -> Authentication:
        """Signal entry before forcing a renewal."""
        explicit_started.set()
        return await client.renew_token()

    with patch(_TRANSPORT, side_effect=respond):
        async with asyncio.timeout(5), asyncio.TaskGroup() as group:
            validation = group.create_task(client.validate_authentication())
            await renewal_started.wait()
            explicit = group.create_task(renew())
            await explicit_started.wait()
            release_renewal.set()

    assert sent_pairs == [("initial-access", "initial-refresh"), ("automatic-access", "automatic-refresh")]
    assert validation.result() is True
    assert explicit.result().authToken == "explicit-access"
    assert client.auth is explicit.result()


@pytest.mark.asyncio
async def test_logout_uses_credentials_from_in_flight_renewal() -> None:
    """Logout runs after renewal and leaves the client signed out."""
    client = _client()
    renewal_started = asyncio.Event()
    release_renewal = asyncio.Event()
    logout_started = asyncio.Event()
    logout_headers: list[str] = []

    async def respond(_session, _url, _payload, headers, *, operation_name):
        """Hold renewal until logout attempts to start."""
        if operation_name == "RenewToken":
            renewal_started.set()
            await release_renewal.wait()
            return _credentials_response("renewToken", "renewed")
        assert operation_name == "Logout"
        logout_headers.append(headers["Authorization"])
        return {"data": {"logout": True}}, None

    async def logout() -> bool:
        """Signal entry before sending logout."""
        logout_started.set()
        return await client.logout("synthetic-installation")

    with patch(_TRANSPORT, side_effect=respond):
        async with asyncio.timeout(5), asyncio.TaskGroup() as group:
            group.create_task(client.renew_token())
            await renewal_started.wait()
            signed_out = group.create_task(logout())
            await logout_started.wait()
            release_renewal.set()

    assert logout_headers == ["Bearer renewed-access"]
    assert signed_out.result() is True
    assert client.is_authenticated is False


@pytest.mark.asyncio
async def test_renewal_waiting_for_logout_raises_auth_required() -> None:
    """A forced renewal waiting behind logout sends no refresh request."""
    client = _client()
    logout_started = asyncio.Event()
    release_logout = asyncio.Event()
    renewal_started = asyncio.Event()
    operations: list[str] = []

    async def respond(_session, _url, _payload, _headers, *, operation_name):
        """Hold logout open while the renewal attempts to start."""
        operations.append(operation_name)
        if operation_name == "Logout":
            logout_started.set()
            await release_logout.wait()
            return {"data": {"logout": True}}, None
        return _credentials_response("renewToken", "renewed")

    async def renew() -> Authentication | None:
        """Convert the expected authentication error into a task result."""
        renewal_started.set()
        try:
            return await client.renew_token()
        except AuthRequiredException:
            return None

    with patch(_TRANSPORT, side_effect=respond):
        async with asyncio.timeout(5), asyncio.TaskGroup() as group:
            signed_out = group.create_task(client.logout("synthetic-installation"))
            await logout_started.wait()
            renewal = group.create_task(renew())
            await renewal_started.wait()
            release_logout.set()

    assert signed_out.result() is True
    assert renewal.result() is None
    assert operations == ["Logout"]
    assert client.is_authenticated is False


@pytest.mark.asyncio
async def test_logout_renews_expired_credentials_without_deadlock() -> None:
    """Allow logout's own expiry preflight to run while logout is serialized."""
    client = _client(expired=True)
    requests: list[tuple[str, str | None]] = []

    async def respond(_session, _url, _payload, headers, *, operation_name):
        """Record both requests and supply successful response bodies."""
        requests.append((operation_name, headers.get("Authorization")))
        if operation_name == "RenewToken":
            return _credentials_response("renewToken", "renewed")
        assert operation_name == "Logout"
        return {"data": {"logout": True}}, None

    with patch(_TRANSPORT, side_effect=respond):
        async with asyncio.timeout(5):
            assert await client.logout("synthetic-installation") is True

    assert requests == [("RenewToken", None), ("Logout", "Bearer renewed-access")]
    assert client.is_authenticated is False


@pytest.mark.asyncio
async def test_login_waits_for_in_flight_logout() -> None:
    """A login queued after logout installs credentials from the new session."""
    client = _client()
    logout_started = asyncio.Event()
    release_logout = asyncio.Event()
    login_started = asyncio.Event()
    login_headers: list[str | None] = []

    async def respond(_session, _url, _payload, headers, *, operation_name):
        """Hold logout while login attempts to send an authentication request."""
        if operation_name == "Logout":
            logout_started.set()
            await release_logout.wait()
            return {"data": {"logout": True}}, None
        assert operation_name == "Login"
        login_headers.append(headers.get("Authorization"))
        return _credentials_response("login", "signed-in")

    async def login() -> Authentication | None:
        """Signal entry before requesting new credentials."""
        login_started.set()
        return await client.login("synthetic@example.test", "synthetic-password")

    with patch(_TRANSPORT, side_effect=respond):
        async with asyncio.timeout(5), asyncio.TaskGroup() as group:
            signed_out = group.create_task(client.logout("synthetic-installation"))
            await logout_started.wait()
            signed_in = group.create_task(login())
            await login_started.wait()
            release_logout.set()

    assert signed_out.result() is True
    assert login_headers == [None]
    assert signed_in.result() is not None
    assert client.auth is signed_in.result()
    assert client.is_authenticated is True


@pytest.mark.asyncio
async def test_cancelled_renewal_keeps_credentials_and_releases_transition() -> None:
    """Cancel renewal in transport, then exercise a second request through the lock."""
    client = _client()
    previous_auth = client.auth
    renewal_started = asyncio.Event()
    wait_forever = asyncio.Event()

    async def blocked_renewal(*_args, **_kwargs):
        """Wait for cancellation before modifying credentials."""
        renewal_started.set()
        await wait_forever.wait()

    with patch(_TRANSPORT, side_effect=blocked_renewal):
        async with asyncio.timeout(5):
            cancelled = asyncio.create_task(client.renew_token())
            try:
                await renewal_started.wait()
            finally:
                cancelled.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await cancelled

    assert client.auth is previous_auth

    with patch(_TRANSPORT, return_value=({"errors": [{"message": "Too Many Requests"}]}, "17")) as request:
        async with asyncio.timeout(5):
            with pytest.raises(RateLimitException) as limited:
                await client.renew_token()

    assert limited.value.retry_after == 17
    request.assert_awaited_once()
    assert client.auth is previous_auth
