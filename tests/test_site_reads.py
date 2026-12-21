"""Offline checks for site-bound inventories and enrollments from issue #332."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import date
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, patch
from urllib.parse import urlsplit

import aiohttp
import pytest

from python_frank_energie import FrankEnergie
from python_frank_energie.exceptions import (
    AuthRequiredException,
    FrankEnergieException,
    NetworkError,
    RequestException,
    SmartFeedInNotEnabledException,
)

if TYPE_CHECKING:
    from aresponses import ResponsesMockServer

_READS = {
    "smart_batteries": ("smartBatteries", "batteries"),
    "smart_pv_systems": ("smartPvSystems", "systems"),
    "enode_chargers": ("enodeChargers", "chargers"),
    "user_smart_charging": ("userSmartCharging", None),
    "user_smart_feed_in": ("userSmartFeedIn", None),
}
_OPTIONAL = tuple(name for name in _READS if name != "enode_chargers")


async def _read(client: FrankEnergie, method: str, site: Any) -> Any:
    """Exercise the public SDK method, including the existing charger date argument."""
    if method == "period_usage_and_costs":
        return await client.period_usage_and_costs(site, "2025", include_details=True)
    if method == "weighted_average_prices_for_year":
        return await client.weighted_average_prices_for_year(site, "2025")
    if method == "enode_chargers":
        return await client.enode_chargers(site, date(2025, 1, 1))
    return await getattr(client, method)(site_reference=site)


@pytest.mark.asyncio
@pytest.mark.parametrize("method", _READS)
async def test_selected_site_is_bound_per_call(method: str) -> None:
    """Both the query and variables must reference just the requested site."""
    client = FrankEnergie(auth_token="synthetic-token")
    root, collection = _READS[method]
    response = {"data": {root: [] if collection else None}}
    with patch.object(client, "_query", new_callable=AsyncMock, return_value=response) as send:
        for site in ("site-a", 'site b "quoted"'):
            result = await _read(client, method, site)
            if collection:
                assert getattr(result, collection) == []
            else:
                assert result is None
            query = send.await_args.args[0]
            assert query.operation_name == root[0].upper() + root[1:]
            assert f"query {query.operation_name}($siteReference: String!)" in query.query
            assert f"{root}(siteReference: $siteReference)" in query.query
            assert query.query.count("$siteReference") == 2
            assert query.variables == {"siteReference": site}
            assert site not in query.query
    assert send.await_count == 2
    assert send.await_args_list[0].args[0].variables == {"siteReference": "site-a"}


@pytest.mark.asyncio
@pytest.mark.parametrize("method", _OPTIONAL)
async def test_legacy_call_has_no_site_variable_or_argument(method: str) -> None:
    """An omitted site maintains the account-level operation and response contract."""
    client = FrankEnergie(auth_token="synthetic-token")
    root, collection = _READS[method]
    response = {"data": {root: [] if collection else None}}
    with patch.object(client, "_query", new_callable=AsyncMock, return_value=response) as send:
        await getattr(client, method)()
    send.assert_awaited_once()
    query = send.await_args.args[0]
    assert query.variables == {}
    assert "siteReference" not in query.query
    assert f"query {query.operation_name} {{" in query.query
    assert f"{root} {{" in query.query


@pytest.mark.asyncio
@pytest.mark.parametrize("method", _READS)
@pytest.mark.parametrize("site", ["", "  ", 42, False])
async def test_invalid_site_never_becomes_an_account_read(method: str, site: object) -> None:
    """Reject explicit invalid identifiers without changing the charger's error class."""
    client = FrankEnergie(auth_token="synthetic-token")
    expected = FrankEnergieException if method == "enode_chargers" else ValueError
    with (
        patch.object(client, "_query", new_callable=AsyncMock) as send,
        pytest.raises(expected, match="site_reference"),
    ):
        await _read(client, method, site)
    send.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("method", _READS)
async def test_authentication_precedes_site_validation(method: str) -> None:
    """Require authentication before issuing scoped reads."""
    with pytest.raises(AuthRequiredException):
        await _read(FrankEnergie(), method, "  ")


@pytest.mark.asyncio
@pytest.mark.parametrize("method", _READS)
@pytest.mark.parametrize("error", [NetworkError("offline"), asyncio.CancelledError()])
async def test_failed_or_cancelled_site_query_never_retries_unscoped(method: str, error: BaseException) -> None:
    """Keep the original failure and never reissue with a wider scope."""
    client = FrankEnergie(auth_token="synthetic-token")
    with (
        patch.object(client, "_query", new_callable=AsyncMock, side_effect=error) as send,
        pytest.raises(type(error)) as raised,
    ):
        await _read(client, method, "site-b")
    assert raised.value is error
    send.assert_awaited_once()
    assert send.await_args.args[0].variables == {"siteReference": "site-b"}


@pytest.mark.asyncio
@pytest.mark.parametrize("method", _READS)
async def test_missing_roots_and_null_inventories_do_not_report_success(method: str) -> None:
    """Only enrollment operations can explicitly return null."""
    client = FrankEnergie(auth_token="synthetic-token")
    root, collection = _READS[method]
    with patch.object(client, "_query", new_callable=AsyncMock, return_value={"data": {}}) as send:
        with pytest.raises(RequestException):
            await _read(client, method, "site-a")
        if collection:
            send.return_value = {"data": {root: None}}
            with pytest.raises(RequestException):
                await _read(client, method, "site-a")


@pytest.mark.asyncio
async def test_scoped_pv_preserves_disabled_service_exception() -> None:
    """The existing disabled-service sentinel remains distinct from an empty PV inventory."""
    result = {"data": None, "errors": [{"message": "user-error:smart-feed-in-not-enabled", "path": ["smartPvSystems"]}]}
    client = FrankEnergie(auth_token="synthetic-token")
    with (
        patch.object(client, "_query", new_callable=AsyncMock, return_value=result) as send,
        pytest.raises(SmartFeedInNotEnabledException),
    ):
        await client.smart_pv_systems(site_reference="site-a")
    send.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("method", [*_READS, "period_usage_and_costs", "weighted_average_prices_for_year"])
@pytest.mark.parametrize("failure", ["unknown", "malformed", "mixed", "http"])
async def test_private_provider_errors_do_not_leak(
    method: str, failure: str, aresponses: ResponsesMockServer, caplog: pytest.LogCaptureFixture
) -> None:
    """Check the real transport, including classification after an unknown error."""
    marker = "private-provider-marker"
    errors = [{"message": marker, "path": [marker], "extensions": {"id": marker}}]
    if failure == "mixed":
        errors.append({"message": "user-error:auth-required"})
    payload = {"data": {marker: marker}, "errors": marker if failure == "malformed" else errors}
    aresponses.add(
        urlsplit(FrankEnergie.DATA_URL).netloc,
        "/",
        "POST",
        aresponses.Response(
            text=json.dumps(payload),
            status=500 if failure == "http" else 200,
            reason=marker,
            headers={"Content-Type": "application/json"},
        ),
    )
    site = "private-site-marker"
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        with (
            caplog.at_level(logging.DEBUG, logger="python_frank_energie"),
            pytest.raises(FrankEnergieException) as raised,
        ):
            await _read(client, method, site)
    cause = raised.value.__cause__ if method == "period_usage_and_costs" else raised.value
    if failure == "mixed":
        assert isinstance(cause, AuthRequiredException)
    elif failure != "http":
        assert isinstance(cause, RequestException)
    assert marker not in caplog.text + str(raised.value) + str(cause)
    assert site not in caplog.text
    aresponses.assert_plan_strictly_followed()


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [None, "private-timestamp-marker"])
async def test_invalid_feed_in_timestamp_is_private(value: str | None) -> None:
    """Exclude the provider's raw timestamp even when parsing fails."""
    client = FrankEnergie(auth_token="synthetic-token")
    payload = {"data": {"userSmartFeedIn": {"userCreatedAt": value}}}
    with (
        patch.object(client, "_query", new_callable=AsyncMock, return_value=payload),
        pytest.raises(ValueError, match="userCreatedAt") as raised,
    ):
        await client.user_smart_feed_in(site_reference="site-a")
    assert "private-timestamp-marker" not in str(raised.value)
    assert raised.value.__cause__ is None


@pytest.mark.asyncio
async def test_vehicles_remain_account_wide() -> None:
    """Enode vehicles do not share the charger's site argument."""
    client = FrankEnergie(auth_token="synthetic-token")
    with patch.object(client, "_query", new_callable=AsyncMock, return_value={"data": {"enodeVehicles": []}}) as send:
        await client.enode_vehicles()
    send.assert_awaited_once()
    query = send.await_args.args[0]
    assert query.operation_name == "EnodeVehicles"
    assert query.variables == {}
    assert "siteReference" not in query.query


@pytest.mark.asyncio
@pytest.mark.parametrize("auth_failed", [False, True])
@pytest.mark.parametrize("message", ["private-provider-marker", "", "  "])
async def test_default_usage_classifies_errors_before_accepting_partial_data(
    auth_failed: bool, message: str, aresponses: ResponsesMockServer, caplog: pytest.LogCaptureFixture
) -> None:
    """Keep the original default read usable without logging a provider diagnostic."""
    period = {
        "_id": "synthetic-period",
        "electricity": {"unit": "KWH", "usageTotal": 3.5, "costsTotal": 0.0, "items": None},
    }
    errors = [{"message": message}]
    if auth_failed:
        errors.append({"message": "user-error:auth-required"})
    payload = {"data": {"periodUsageAndCosts": period}, "errors": errors}
    aresponses.add(
        urlsplit(FrankEnergie.DATA_URL).netloc,
        "/",
        "POST",
        aresponses.Response(text=json.dumps(payload), status=200, headers={"Content-Type": "application/json"}),
    )
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        with caplog.at_level(logging.DEBUG, logger="python_frank_energie"):
            if auth_failed:
                with pytest.raises(FrankEnergieException) as raised:
                    await client.period_usage_and_costs("private-site-marker", "2025")
                assert isinstance(raised.value.__cause__, AuthRequiredException)
            else:
                usage = await client.period_usage_and_costs("private-site-marker", "2025")
                assert usage.electricity is not None
                assert usage.electricity.usage_total == 3.5
                assert usage.electricity.costs_total == 0.0
                assert usage.electricity.items == []
                assert usage.gas is None
    assert "private-provider-marker" not in caplog.text
    assert "private-site-marker" not in caplog.text
    aresponses.assert_plan_strictly_followed()


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["weighted_average_prices_for_year", "smart_pv_systems", "period_usage_and_costs"])
async def test_invalid_utf8_gets_a_private_request_error(
    method: str, aresponses: ResponsesMockServer, caplog: pytest.LogCaptureFixture
) -> None:
    """Keep malformed provider bytes out of exceptions on sensitive operations."""
    aresponses.add(
        urlsplit(FrankEnergie.DATA_URL).netloc,
        "/",
        "POST",
        aresponses.Response(
            body=b'{"private-provider-marker":"\xff"}',
            status=200,
            headers={"Content-Type": "application/json"},
        ),
    )
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        with (
            caplog.at_level(logging.DEBUG, logger="python_frank_energie"),
            pytest.raises(FrankEnergieException) as raised,
        ):
            await _read(client, method, "private-site-marker")
    error = raised.value.__cause__ if method == "period_usage_and_costs" else raised.value
    assert isinstance(error, RequestException)
    assert "JSON response" in str(error)
    assert error.__cause__ is None
    assert error.__suppress_context__
    assert "private-provider-marker" not in caplog.text + str(error)
    assert "private-site-marker" not in caplog.text
    aresponses.assert_plan_strictly_followed()
