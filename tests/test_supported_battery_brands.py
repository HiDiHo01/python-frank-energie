"""Verify the opt-in Smart Battery catalogue with synthetic offline responses."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, patch
from urllib.parse import urlsplit

import aiohttp
import pytest

from python_frank_energie import FrankEnergie, RateLimitException, RequestException, SmartBatterySupportedBrand
from python_frank_energie.exceptions import AuthRequiredException

if TYPE_CHECKING:
    from aresponses import ResponsesMockServer

_ROOT = "smartBatterySupportedBrands"
_RECORD = {"brand": "synthetic-brand", "connectMode": "mode-one", "provider": "provider-one"}


async def test_catalogue_operation_and_multiple_options() -> None:
    """Send only the documented fields and preserve every advertised option."""
    records = [_RECORD, {**_RECORD, "connectMode": "future-mode", "provider": "provider-two"}]
    client = FrankEnergie(auth_token="synthetic-token")
    with patch.object(client, "_query", return_value={"data": {_ROOT: records}}) as send:
        options = await client.smart_battery_supported_brands()
    send.assert_awaited_once()
    query = send.await_args.args[0]
    assert query.operation_name == "SmartBatterySupportedBrands"
    assert query.variables == {}
    assert " ".join(query.query.split()) == (
        "query SmartBatterySupportedBrands { smartBatterySupportedBrands { brand connectMode provider } }"
    )
    assert options == [
        SmartBatterySupportedBrand("synthetic-brand", "mode-one", "provider-one"),
        SmartBatterySupportedBrand("synthetic-brand", "future-mode", "provider-two"),
    ]


@pytest.mark.parametrize("root", [None, []])
async def test_catalogue_null_and_empty_are_distinct(root: object) -> None:
    """Return only explicit null or an explicit successful empty list."""
    client = FrankEnergie(auth_token="synthetic-token")
    with patch.object(client, "_query", return_value={"data": {_ROOT: root}}):
        result = await client.smart_battery_supported_brands()
    assert result == root


@pytest.mark.parametrize(
    "response",
    [
        {},
        {"data": None},
        {"data": {}},
        {"data": {_ROOT: {}}},
        {"data": {_ROOT: [None]}},
        {"data": {_ROOT: [42]}},
        {"data": {_ROOT: [{"brand": "private-marker"}]}},
        {"data": {_ROOT: []}, "errors": None},
        {"data": {_ROOT: []}, "errors": [{"message": "private-marker"}]},
    ],
)
async def test_catalogue_rejects_invalid_envelopes(response: dict[str, object]) -> None:
    """Reject malformed or partial responses without leaking provider values."""
    client = FrankEnergie(auth_token="synthetic-token")
    with (
        patch.object(client, "_query", return_value=response),
        pytest.raises(RequestException) as raised,
    ):
        await client.smart_battery_supported_brands()
    assert "private-marker" not in str(raised.value)


@pytest.mark.parametrize("key", list(_RECORD))
@pytest.mark.parametrize("value", [None, 42, False, "", "   ", {"private-marker": 1}])
def test_catalogue_entry_requires_nonblank_string(key: str, value: object) -> None:
    """Reject null and malformed fields rather than inventing supported values."""
    candidate = {**_RECORD, key: value}
    with pytest.raises(RequestException) as raised:
        SmartBatterySupportedBrand.from_dict(candidate)
    assert key in str(raised.value)
    assert "private-marker" not in str(raised.value)


async def test_catalogue_requires_authentication() -> None:
    """Avoid sending a request from an unauthenticated SDK client."""
    client = FrankEnergie()
    with (
        patch.object(client, "_query", new_callable=AsyncMock) as send,
        pytest.raises(AuthRequiredException),
    ):
        await client.smart_battery_supported_brands()
    send.assert_not_awaited()


async def test_catalogue_propagates_cancellation() -> None:
    """Never turn an interrupted read into an empty catalogue."""
    client = FrankEnergie(auth_token="synthetic-token")
    with (
        patch.object(client, "_query", side_effect=asyncio.CancelledError),
        pytest.raises(asyncio.CancelledError),
    ):
        await client.smart_battery_supported_brands()


@pytest.mark.parametrize(
    ("message", "error"),
    [
        ("upstream private-marker", RequestException),
        ("user-error:auth-required", AuthRequiredException),
        ("Too Many Requests", RateLimitException),
    ],
)
async def test_catalogue_transport_errors_remain_private_and_typed(
    message: str, error: type[Exception], aresponses: ResponsesMockServer, caplog: pytest.LogCaptureFixture
) -> None:
    """Exercise the actual shared GraphQL transport with a synthetic HTTP response."""
    response = {"data": {_ROOT: []}, "errors": [{"message": message}]}
    aresponses.add(
        urlsplit(FrankEnergie.DATA_URL).netloc,
        "/",
        "POST",
        aresponses.Response(
            text=json.dumps(response), headers={"Content-Type": "application/json", "Retry-After": "30"}
        ),
    )
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        with (
            caplog.at_level(logging.DEBUG, logger="python_frank_energie"),
            pytest.raises(error) as raised,
        ):
            await client.smart_battery_supported_brands()
    assert "private-marker" not in caplog.text
    assert "private-marker" not in str(raised.value)
    if isinstance(raised.value, RateLimitException):
        assert raised.value.operation_name == "SmartBatterySupportedBrands"
        assert raised.value.retry_after == 30
    aresponses.assert_plan_strictly_followed()
