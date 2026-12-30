"""Offline checks for site-bound inventories and enrollments."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, date, datetime
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, patch
from urllib.parse import urlsplit

import aiohttp
import pytest

from python_frank_energie import FrankEnergie, RateLimitException, UserSmartTradingStatus
from python_frank_energie.exceptions import (
    AuthRequiredException,
    FrankEnergieException,
    NetworkError,
    RequestException,
    SmartFeedInNotEnabledException,
    SmartTradingNotEnabledException,
)
from python_frank_energie.models import UserSmartFeedInStatus

if TYPE_CHECKING:
    from aresponses import ResponsesMockServer

_READS = {
    "smart_batteries": ("smartBatteries", "batteries"),
    "smart_pv_systems": ("smartPvSystems", "systems"),
    "enode_chargers": ("enodeChargers", "chargers"),
    "user_smart_charging": ("userSmartCharging", None),
    "user_smart_feed_in": ("userSmartFeedIn", None),
    "user_smart_trading": ("userSmartTrading", None),
}
_OPTIONAL = tuple(name for name in _READS if name not in {"enode_chargers", "user_smart_trading"})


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


_TRADING_FLAGS = (
    "hasAcceptedTerms",
    "isActivated",
    "isAppOnboardingAvailable",
    "isAvailableInCountry",
    "isAvailableOnSite",
)


def _trading_status(**overrides: object) -> dict[str, object]:
    """Build a synthetic inactive status without assuming any provider defaults."""
    return {**dict.fromkeys(_TRADING_FLAGS, False), "userCreatedAt": None, **overrides}


async def test_trading_requires_a_site_even_for_none() -> None:
    """Reject a null reference before sending a request."""
    client = FrankEnergie(auth_token="synthetic-token")
    with (
        patch.object(client, "_query") as send,
        pytest.raises(ValueError, match="site_reference"),
    ):
        await _read(client, "user_smart_trading", None)
    send.assert_not_awaited()


async def test_trading_document_and_inactive_status() -> None:
    """Match the Android request and preserve an inactive, site-unavailable status."""
    client = FrankEnergie(auth_token="synthetic-token")
    record = _trading_status(isAvailableInCountry=True, isAppOnboardingAvailable=True)
    response = {"data": {"userSmartTrading": record}, "errors": []}
    with patch.object(client, "_query", return_value=response) as send:
        status = await client.user_smart_trading(site_reference="site-a")
    send.assert_awaited_once()
    query = send.await_args.args[0]
    assert " ".join(query.query.split()) == (
        "query UserSmartTrading($siteReference: String!) { userSmartTrading(siteReference: $siteReference) { "
        "hasAcceptedTerms isActivated isAppOnboardingAvailable isAvailableInCountry isAvailableOnSite userCreatedAt } }"
    )
    assert isinstance(status, UserSmartTradingStatus)
    assert status.is_activated is False
    assert status.is_available_on_site is False
    assert status.is_available_in_country is True
    assert status.is_app_onboarding_available is True
    assert status.has_accepted_terms is False
    assert status.user_created_at is None


@pytest.mark.parametrize("enabled", _TRADING_FLAGS)
def test_trading_flags_are_independent(enabled: str) -> None:
    """Map each wire field independently even when the creation time is null."""
    record = _trading_status(**{enabled: True})
    status = UserSmartTradingStatus.from_dict({"data": {"userSmartTrading": record}})
    assert status is not None
    assert {key: status[key] for key in record} == record


@pytest.mark.parametrize("key", [*_TRADING_FLAGS, "userCreatedAt"])
def test_trading_requires_all_selected_fields(key: str) -> None:
    """Distinguish a missing field from a nullable timestamp."""
    record = _trading_status()
    del record[key]
    with pytest.raises(RequestException):
        UserSmartTradingStatus.from_dict({"data": {"userSmartTrading": record}})


@pytest.mark.parametrize("key", _TRADING_FLAGS)
@pytest.mark.parametrize("value", [None, 0, "false"])
def test_trading_rejects_non_boolean_flags(key: str, value: object) -> None:
    """Reject a malformed flag instead of reporting inactive trading."""
    record = _trading_status(**{key: value})
    with pytest.raises(RequestException, match=key):
        UserSmartTradingStatus.from_dict({"data": {"userSmartTrading": record}})


@pytest.mark.parametrize("created", ["2025-03-01T00:00:00Z", "2025-03-01T01:00:00+01:00"])
def test_trading_timestamp_preserves_the_instant(created: str) -> None:
    """Normalize explicit offsets to UTC."""
    record = _trading_status(userCreatedAt=created, isActivated=True)
    status = UserSmartTradingStatus.from_dict({"data": {"userSmartTrading": record}})
    assert status is not None
    assert status.user_created_at == datetime(2025, 3, 1, tzinfo=UTC)
    assert status.user_created_at.tzinfo is UTC


@pytest.mark.parametrize("value", [False, "", "private-marker", "2025-03-01T00:00:00", "0001-01-01T00:00:00+01:00"])
def test_invalid_trading_timestamp_is_private(value: object) -> None:
    """Reject invalid or ambiguous instants without disclosing raw values."""
    record = _trading_status(userCreatedAt=value)
    with pytest.raises(RequestException, match="userCreatedAt") as raised:
        UserSmartTradingStatus.from_dict({"data": {"userSmartTrading": record}})
    assert "private-marker" not in str(raised.value)
    assert raised.value.__cause__ is None


@pytest.mark.parametrize(
    "response",
    [
        {"data": None},
        {"data": {"userSmartTrading": []}},
        {"data": {"userSmartTrading": None}, "errors": None},
        {"data": {"userSmartTrading": _trading_status()}, "errors": [{"message": "private-marker"}]},
    ],
)
def test_failed_trading_read_never_yields_status(response: dict[str, object]) -> None:
    """Reject malformed or partial results even when flags look usable."""
    with pytest.raises(RequestException) as raised:
        UserSmartTradingStatus.from_dict(response)
    assert "private-marker" not in str(raised.value)


@pytest.mark.parametrize(
    ("message", "error"),
    [
        ("user-error:smart-trading-not-enabled", SmartTradingNotEnabledException),
        ("Too Many Requests", RateLimitException),
    ],
)
async def test_trading_preserves_typed_errors(
    message: str, error: type[FrankEnergieException], aresponses: ResponsesMockServer
) -> None:
    """Keep typed failures distinct from a successful null root."""
    response = {"data": {"userSmartTrading": None}, "errors": [{"message": message}]}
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
        with pytest.raises(error) as raised:
            await client.user_smart_trading(site_reference="site-a")
    if isinstance(raised.value, RateLimitException):
        assert raised.value.operation_name == "UserSmartTrading"
        assert raised.value.retry_after == 30
    aresponses.assert_plan_strictly_followed()


def _feed_in_status(**overrides: object) -> dict[str, object]:
    """Build a synthetic status with explicit null user metadata."""
    return {
        "hasAcceptedTerms": False,
        "isActivated": False,
        "isAppOnboardingAvailable": True,
        "isAvailableInCountry": True,
        "userCreatedAt": None,
        "userId": None,
        **overrides,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("site", [None, "site-a"])
@pytest.mark.parametrize("activated", [False, True])
async def test_feed_in_null_user_fields_preserve_status(
    site: str | None, activated: bool, aresponses: ResponsesMockServer
) -> None:
    """Exercise both scopes through the HTTP transport without inferring activation from null metadata."""
    payload = {"data": {"userSmartFeedIn": _feed_in_status(isActivated=activated)}}
    aresponses.add(
        urlsplit(FrankEnergie.DATA_URL).netloc,
        "/",
        "POST",
        aresponses.Response(text=json.dumps(payload), status=200, headers={"Content-Type": "application/json"}),
    )
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        status = await client.user_smart_feed_in(site_reference=site)
    aresponses.assert_plan_strictly_followed()
    assert isinstance(status, UserSmartFeedInStatus)
    assert status.is_activated is activated
    assert status.has_accepted_terms is False
    assert status.is_available_in_country is True
    assert status.is_app_onboarding_available is True
    assert status.user_created_at is None
    assert status["userCreatedAt"] is None
    assert status.user_id is None
    assert status.get("userId", "missing") is None


@pytest.mark.parametrize(
    ("created", "identifier"),
    [(None, "synthetic"), ("2025-03-01T01:00:00+01:00", None), ("2025-03-01T00:00:00Z", "synthetic")],
)
def test_feed_in_metadata_preserves_each_value(created: str | None, identifier: str | None) -> None:
    """Keep independently populated fields and preserve the instant of an offset timestamp."""
    record = _feed_in_status(userCreatedAt=created, userId=identifier)
    status = UserSmartFeedInStatus.from_dict({"data": {"userSmartFeedIn": record}})
    assert status is not None
    assert status.user_created_at == (datetime(2025, 3, 1, tzinfo=UTC) if created else None)
    assert status.user_id == identifier


@pytest.mark.asyncio
@pytest.mark.parametrize("site", [None, "site-a"])
async def test_feed_in_timestamp_without_offset_keeps_legacy_utc(site: str | None) -> None:
    """Keep the original UTC interpretation for offset-free timestamps in both scopes."""
    client = FrankEnergie(auth_token="synthetic-token")
    record = _feed_in_status(userCreatedAt="2025-03-01T01:02:03.456", userId="synthetic", isActivated=True)
    payload = {"data": {"userSmartFeedIn": record}}
    with patch.object(client, "_query", new_callable=AsyncMock, return_value=payload) as send:
        status = await client.user_smart_feed_in(site_reference=site)
    send.assert_awaited_once()
    assert status is not None
    assert status.is_activated is True
    assert status.user_created_at == datetime(2025, 3, 1, 1, 2, 3, 456000, tzinfo=UTC)


@pytest.mark.parametrize("key", list(_feed_in_status()))
def test_feed_in_missing_key_is_not_null(key: str) -> None:
    """Require every selected key even if a field can be null."""
    record = _feed_in_status()
    del record[key]
    with pytest.raises(ValueError, match=key):
        UserSmartFeedInStatus.from_dict({"data": {"userSmartFeedIn": record}})


@pytest.mark.parametrize(
    "response",
    [
        {"data": {"userSmartFeedIn": []}},
        {"data": {"userSmartFeedIn": _feed_in_status()}, "errors": None},
        {"data": {"userSmartFeedIn": _feed_in_status()}, "errors": [{"message": "private-marker"}]},
    ],
)
def test_feed_in_failed_envelope_never_yields_status(response: dict[str, object]) -> None:
    """Keep invalid roots and GraphQL failures distinct from a nullable status."""
    with pytest.raises(RequestException) as raised:
        UserSmartFeedInStatus.from_dict(response)
    assert "private-marker" not in str(raised.value)


@pytest.mark.parametrize("value", ["", "  ", False, 0, [], {"private-id-marker": 1}])
def test_invalid_feed_in_user_id_is_private(value: object) -> None:
    """Reject malformed identifiers without disclosing their value."""
    record = _feed_in_status(userId=value)
    with pytest.raises(ValueError, match="userId") as raised:
        UserSmartFeedInStatus.from_dict({"data": {"userSmartFeedIn": record}})
    assert "private-id-marker" not in str(raised.value)


@pytest.mark.parametrize("value", [None, "false", 0])
def test_feed_in_invalid_activation_is_not_false(value: object) -> None:
    """Reject an invalid flag even when both user fields are null."""
    record = _feed_in_status(isActivated=value)
    with pytest.raises(ValueError, match="isActivated"):
        UserSmartFeedInStatus.from_dict({"data": {"userSmartFeedIn": record}})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "value", ["private-timestamp-marker", "", "  ", False, 0, {}, "2025-02-29T00:00:00", "0001-01-01T00:00:00+01:00"]
)
async def test_invalid_feed_in_timestamp_is_private(value: object) -> None:
    """Exclude the provider's raw timestamp even when parsing fails."""
    client = FrankEnergie(auth_token="synthetic-token")
    payload = {"data": {"userSmartFeedIn": _feed_in_status(userCreatedAt=value)}}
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
@pytest.mark.parametrize(
    "method", ["weighted_average_prices_for_year", "smart_pv_systems", "period_usage_and_costs", "user_smart_trading"]
)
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
