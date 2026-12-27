"""Synthetic regressions for independently reported PV session quantities."""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import asdict
from datetime import UTC, date, datetime, timedelta
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, patch
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import aiohttp
import pytest

from python_frank_energie import FeedInPriceType, FeedInSessionStatus, FrankEnergie, SmartFeedInDay, SmartFeedInPeriod
from python_frank_energie.domain import SessionStatus
from python_frank_energie.exceptions import (
    AuthException,
    AuthRequiredException,
    NetworkError,
    RateLimitException,
    RequestException,
)
from python_frank_energie.models import FeedInSession, SmartFeedInSessionData

from . import load_fixtures

if TYPE_CHECKING:
    from aresponses import ResponsesMockServer

DEVICE = "synthetic-pv-one"
START = date(2025, 6, 8)
END = date(2025, 6, 10)
DAY = date(2025, 6, 9)


def period(**overrides: object) -> dict[str, object]:
    """Synthetic period values deliberately unequal and not computed."""
    return {
        "deviceId": DEVICE,
        "previousSessionDate": None,
        "nextSessionDate": "2025-06-11",
        "periodStartDate": START.isoformat(),
        "periodEndDate": END.isoformat(),
        "periodGeneratedVolume": 17.25,
        "periodGeneratedVolumeEstimate": 0,
        "periodInjectedVolume": 5.5,
        "periodSavings": -2.75,
        "periodBonus": None,
        "sessions": [
            {
                "date": DAY.isoformat(),
                "status": "PROCESSED",
                "result": -1.5,
                "cumulativeResult": 12,
                "bonus": None,
                "cumulativeBonus": 0,
            }
        ],
        **overrides,
    }


def interval(**overrides: object) -> dict[str, object]:
    """Synthetic interval; injection is not selected."""
    return {
        "intervalStart": "2025-06-09T08:00:00+02:00",
        "intervalEnd": "2025-06-09T08:15:00+02:00",
        "generatedVolume": 0.6,
        "generatedVolumeEstimate": None,
        "price": -0.07,
        **overrides,
    }


def detail(**overrides: object) -> dict[str, object]:
    """Synthetic daily data with independent volume and accounting fields."""
    return {
        "deviceId": DEVICE,
        "date": DAY.isoformat(),
        "previousSessionDate": None,
        "nextSessionDate": None,
        "sessionStart": "2025-06-09T00:00:00+02:00",
        "sessionEnd": "2025-06-10T00:00:00+02:00",
        "generatedVolume": 8.5,
        "generatedVolumeEstimate": None,
        "injectedVolume": 2.2,
        "savings": -1.25,
        "bonus": None,
        "status": "PROCESSED",
        "intervalPriceType": "ALL_IN",
        "intervals": [interval()],
        **overrides,
    }


def parse_period(payload: object) -> SmartFeedInPeriod | None:
    """Parse a matched period."""
    return SmartFeedInPeriod.from_dict(
        {"data": {"smartFeedInSessions": payload}}, device_id=DEVICE, start_date=START, end_date=END
    )


def parse_day(payload: object) -> SmartFeedInDay | None:
    """Parse a matched day."""
    return SmartFeedInDay.from_dict({"data": {"smartFeedInSession": payload}}, device_id=DEVICE, selected_date=DAY)


def test_period_separates_quantities_and_preserves_legacy_constructor() -> None:
    """Never infer legacy volume or confuse zero, null, and signed amounts."""
    result = parse_period(period())
    assert result is not None
    assert period_quantities(result) == (17.25, 0.0, 5.5, -2.75, None)
    assert result["periodGeneratedVolumeEstimate"] == 0
    assert result.sessions[0].status is FeedInSessionStatus.PROCESSED
    assert result.sessions[0].bonus is None
    assert result.sessions[0].cumulative_bonus == 0
    assert "volume" not in asdict(result.sessions[0])
    legacy = SmartFeedInSessionData(
        1.0, "end", "start", 9.0, [FeedInSession(0.0, 1.0, "day", SessionStatus.UNKNOWN, 5.0)]
    )
    assert legacy.period_volume == 9
    assert legacy.sessions[0].volume == 5


def period_quantities(result: SmartFeedInPeriod) -> tuple[float | None, ...]:
    """Return all independent period quantities for comparison."""
    return (
        result.period_generated_volume,
        result.period_generated_volume_estimate,
        result.period_injected_volume,
        result.period_savings,
        result.period_bonus,
    )


def test_day_separates_quantities_and_preserves_provider_timestamp() -> None:
    """No interval injection and no derived day totals."""
    result = parse_day(detail())
    assert result is not None
    assert result.generated_volume == 8.5
    assert result.generated_volume_estimate is None
    assert result.injected_volume == 2.2
    assert result.savings == -1.25
    assert result.bonus is None
    assert result.interval_price_type is FeedInPriceType.ALL_IN
    assert result.intervals[0].generated_volume == 0.6
    assert result.intervals[0].generated_volume_estimate is None
    assert result.intervals[0].price == -0.07
    assert result.intervals[0].interval_start.utcoffset() == timedelta(hours=2)
    assert "injected_volume" not in asdict(result.intervals[0])


def test_null_roots_and_empty_lists_are_independent() -> None:
    """A verified null root is not an empty list or a zero."""
    assert parse_period(None) is None
    assert parse_day(None) is None
    p = parse_period(period(sessions=[]))
    assert p is not None
    assert p.sessions == []
    d = parse_day(detail(intervals=[]))
    assert d is not None
    assert d.intervals == []


@pytest.mark.parametrize("parser,factory", [(parse_period, period), (parse_day, detail)])
@pytest.mark.parametrize("key", ["deviceId", "nextSessionDate"])
def test_missing_selected_fields_fail_closed(parser, factory, key: str) -> None:
    """Missing selected keys are not silently converted to null."""
    data = factory()
    del data[key]
    with pytest.raises(RequestException, match=key):
        parser(data)


@pytest.mark.parametrize(
    "parser,factory,key", [(parse_period, period, "periodGeneratedVolume"), (parse_day, detail, "generatedVolume")]
)
@pytest.mark.parametrize("value", [True, "1.0", float("nan"), float("inf"), 10**400, []])
def test_bad_numeric_values_are_rejected(parser, factory, key: str, value: object) -> None:
    """Reject bool, coercion, overflow and nonfinite numbers."""
    data = factory(**{key: value})
    with pytest.raises(RequestException, match=key):
        parser(data)


@pytest.mark.parametrize("parser,factory", [(parse_period, period), (parse_day, detail)])
def test_wrong_device_fails_without_exposing_identity(parser, factory) -> None:
    """Another device's response is never accepted."""
    private = "synthetic-other-device"
    data = factory(deviceId=private)
    with pytest.raises(RequestException) as raised:
        parser(data)
    assert private not in str(raised.value)


@pytest.mark.parametrize(
    "override",
    [
        {"periodStartDate": "2025-06-07"},
        {"periodStartDate": None},
        {"periodEndDate": "2025-06-11"},
        {"periodStartDate": "20250608"},
        {"periodStartDate": "2025-02-31"},
        {"sessions": None},
        {"sessions": [{}]},
        {
            "sessions": [
                {
                    "date": "2025-06-11",
                    "status": "PROCESSED",
                    "result": 1,
                    "cumulativeResult": 2,
                    "bonus": None,
                    "cumulativeBonus": 0,
                }
            ]
        },
    ],
)
def test_invalid_period(override: dict[str, object]) -> None:
    """Require exact selected boundaries and valid nested rows."""
    data = period(**override)
    with pytest.raises(RequestException):
        parse_period(data)


def test_duplicate_rows_are_rejected() -> None:
    """Avoid accepting duplicate provider calendar rows."""
    row = period()["sessions"][0]
    data = period(sessions=[row, row])
    with pytest.raises(RequestException, match="Duplicate"):
        parse_period(data)


@pytest.mark.parametrize(
    "override",
    [
        {"date": "2025-06-10"},
        {"sessionStart": "2025-06-09"},
        {"sessionStart": None},
        {"status": " "},
        {"sessionStart": "2025-06-09T00:00:00"},
        {"sessionStart": "invalid"},
        {"sessionEnd": "2025-06-09T00:00:00+02:00"},
        {"intervals": None},
        {"intervals": [interval(), interval()]},
        {"intervals": [interval(intervalEnd="2025-06-09T07:59:00+02:00")]},
        {"intervals": [interval(intervalEnd="2025-06-10T00:01:00+02:00")]},
        {"intervals": [interval(intervalStart="2025-06-08T23:59:00+02:00")]},
    ],
)
def test_invalid_day(override: dict[str, object]) -> None:
    """Validate the selected day and temporal interval bounds."""
    data = detail(**override)
    with pytest.raises(RequestException):
        parse_day(data)


def test_missing_nested_value_is_not_null() -> None:
    """An incomplete interval is rejected, even when the missing field can be null."""
    item = interval()
    del item["generatedVolumeEstimate"]
    data = detail(intervals=[item])
    with pytest.raises(RequestException, match="generatedVolumeEstimate"):
        parse_day(data)


def test_unknown_status_and_price_do_not_log_provider_text(caplog: pytest.LogCaptureFixture) -> None:
    """Unknown labels degrade without disclosing arbitrary strings."""
    marker = "synthetic-private-status"
    with caplog.at_level(logging.DEBUG):
        result = parse_day(detail(status=marker, intervalPriceType=marker))
    assert result is not None
    assert result.status is FeedInSessionStatus.UNKNOWN
    assert result.interval_price_type is FeedInPriceType.UNKNOWN
    assert marker not in caplog.text
    result = parse_day(detail(status=None, intervalPriceType=None))
    assert result is not None
    assert result.status is None
    assert result.interval_price_type is None


@pytest.mark.parametrize("selected_day,count", [(date(2025, 3, 30), 92), (date(2025, 10, 26), 100)])
def test_dst_days_do_not_assume_fixed_interval_count(selected_day: date, count: int) -> None:
    """Preserve both 23-hour and 25-hour calendar days without deriving time zones."""
    zone = ZoneInfo("Europe/Amsterdam")
    start = datetime.combine(selected_day, datetime.min.time(), zone)
    end = datetime.combine(selected_day + timedelta(days=1), datetime.min.time(), zone)
    utc = start.astimezone(UTC)
    intervals = [
        interval(
            intervalStart=(utc + timedelta(minutes=15 * idx)).astimezone(zone).isoformat(),
            intervalEnd=(utc + timedelta(minutes=15 * (idx + 1))).astimezone(zone).isoformat(),
        )
        for idx in range(count)
    ]
    response = detail(
        date=selected_day.isoformat(), sessionStart=start.isoformat(), sessionEnd=end.isoformat(), intervals=intervals
    )
    result = SmartFeedInDay.from_dict(
        {"data": {"smartFeedInSession": response}}, device_id=DEVICE, selected_date=selected_day
    )
    assert result is not None
    assert len(result.intervals) == count


async def test_exact_outgoing_queries_and_device_isolation(aresponses: ResponsesMockServer) -> None:
    """Check actual HTTP selections, variable binding and one request per call."""
    bodies = []
    other = "synthetic-pv-two"
    responses = [
        {"data": {"smartFeedInSessions": period()}},
        {"data": {"smartFeedInSession": detail(deviceId=other)}},
    ]

    async def respond(request):
        bodies.append(await request.json())
        return aresponses.Response(text=json.dumps(responses.pop(0)), headers={"Content-Type": "application/json"})

    for _ in range(2):
        aresponses.add(urlsplit(FrankEnergie.DATA_URL).netloc, "/", "POST", respond)
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        p = await client.smart_feed_in_sessions(DEVICE, START, END)
        d = await client.smart_feed_in_session_details(other, DAY)
    assert p is not None
    assert d is not None
    assert p.device_id == DEVICE
    assert d.device_id == other
    assert bodies[0]["operationName"] == "SmartFeedInSessions"
    assert bodies[0]["variables"] == {"deviceId": DEVICE, "startDate": START.isoformat(), "endDate": END.isoformat()}
    assert " ".join(bodies[0]["query"].split()) == (
        "query SmartFeedInSessions($deviceId: String!, $startDate: String!, $endDate: String!) { "
        "smartFeedInSessions(deviceId: $deviceId, startDate: $startDate, endDate: $endDate) { "
        "deviceId previousSessionDate nextSessionDate periodStartDate periodEndDate periodGeneratedVolume "
        "periodGeneratedVolumeEstimate periodInjectedVolume periodSavings periodBonus "
        "sessions { bonus cumulativeBonus cumulativeResult date result status } } }"
    )
    assert bodies[1]["operationName"] == "SmartFeedInSession"
    assert bodies[1]["variables"] == {"deviceId": other, "date": DAY.isoformat()}
    assert " ".join(bodies[1]["query"].split()) == (
        "query SmartFeedInSession($deviceId: String!, $date: String!) { "
        "smartFeedInSession(deviceId: $deviceId, date: $date) { deviceId previousSessionDate nextSessionDate date "
        "sessionStart sessionEnd generatedVolume generatedVolumeEstimate injectedVolume savings bonus status intervalPriceType "
        "intervals { intervalStart intervalEnd generatedVolume generatedVolumeEstimate price } } }"
    )
    aresponses.assert_plan_strictly_followed()


@pytest.mark.parametrize("device", ["", " ", None, 25])
async def test_invalid_device_no_requests(device) -> None:
    """Validate identity without account fallback."""
    client = FrankEnergie(auth_token="synthetic-token")
    with patch.object(client, "_query", new_callable=AsyncMock) as send:
        with pytest.raises(ValueError, match="device_id"):
            await client.smart_feed_in_sessions(device, START, END)
        with pytest.raises(ValueError, match="device_id"):
            await client.smart_feed_in_session_details(device, DAY)
    send.assert_not_awaited()


async def test_invalid_dates_no_requests() -> None:
    """Reject backwards periods and datetime inputs, without a network call."""
    client = FrankEnergie(auth_token="synthetic-token")
    timestamp = datetime.now(UTC)
    with patch.object(client, "_query", new_callable=AsyncMock) as send:
        with pytest.raises(ValueError):
            await client.smart_feed_in_sessions(DEVICE, END, START)
        with pytest.raises(ValueError):
            await client.smart_feed_in_session_details(DEVICE, timestamp)
    send.assert_not_awaited()


async def test_authentication_precedes_query() -> None:
    """Require authentication for both new operations."""
    client = FrankEnergie()
    with pytest.raises(AuthRequiredException):
        await client.smart_feed_in_sessions(DEVICE, START, END)
    with pytest.raises(AuthRequiredException):
        await client.smart_feed_in_session_details(DEVICE, DAY)


@pytest.mark.parametrize(
    "error",
    [
        NetworkError("offline"),
        asyncio.CancelledError(),
        RateLimitException("SmartFeedInSession", retry_after=3),
        AuthException("auth"),
    ],
)
async def test_errors_propagate_and_next_explicit_request_recovers(error: BaseException) -> None:
    """No implicit retry; explicit subsequent call remains usable."""
    client = FrankEnergie(auth_token="synthetic-token")
    with patch.object(
        client, "_query", new_callable=AsyncMock, side_effect=[error, {"data": {"smartFeedInSession": detail()}}]
    ) as send:
        with pytest.raises(type(error)) as raised:
            await client.smart_feed_in_session_details(DEVICE, DAY)
        assert raised.value is error
        send.assert_awaited_once()
        result = await client.smart_feed_in_session_details(DEVICE, DAY)
    assert result is not None
    assert send.await_count == 2


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"data": {}},
        {"data": {"smartFeedInSession": detail()}, "errors": None},
        {"data": {"smartFeedInSession": detail()}, "errors": [{"message": "synthetic-private"}]},
        {"data": {"smartFeedInSession": detail()}, "errors": [{"message": "user-error:smart-feed-in-not-enabled"}]},
    ],
)
async def test_failed_or_partial_envelopes_never_become_zero(payload: object) -> None:
    """Reject partial/invalid responses including disabled-service errors."""
    client = FrankEnergie(auth_token="synthetic-token")
    with (
        patch.object(client, "_query", new_callable=AsyncMock, return_value=payload),
        pytest.raises(RequestException),
    ):
        await client.smart_feed_in_session_details(DEVICE, DAY)


@pytest.mark.parametrize("http_status", [200, 429])
async def test_transport_redacts_private_errors_and_preserves_retry_metadata(
    http_status: int, aresponses: ResponsesMockServer, caplog: pytest.LogCaptureFixture
) -> None:
    """HTTP and GraphQL failures expose neither upstream details nor identities."""
    marker = "synthetic-private-marker"
    aresponses.add(
        urlsplit(FrankEnergie.DATA_URL).netloc,
        "/",
        "POST",
        aresponses.Response(
            text=json.dumps({"errors": [{"message": marker}]}),
            status=http_status,
            reason=marker,
            headers={"Content-Type": "application/json", "Retry-After": "9"},
        ),
    )
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        exception = RateLimitException if http_status == 429 else RequestException
        with caplog.at_level(logging.DEBUG), pytest.raises(exception) as raised:
            await client.smart_feed_in_session_details(DEVICE, DAY)
    assert marker not in caplog.text + str(raised.value)
    assert DEVICE not in caplog.text
    if isinstance(raised.value, RateLimitException):
        assert raised.value.retry_after == 9
    aresponses.assert_plan_strictly_followed()


def _pv_inventory(device_id: str) -> dict[str, object]:
    """Reuse the synthetic inventory shape with a selected device identity."""
    response = json.loads(load_fixtures("smart_pv_systems.json"))
    system = response["data"]["smartPvSystems"][0]
    system.update(
        id=device_id,
        connectionEAN=f"synthetic-ean-{device_id}",
        externalReference=f"synthetic-ref-{device_id}",
        inverterSerialNumbers=[f"synthetic-serial-{device_id}"],
    )
    return response


async def test_two_site_inventory_selection_and_session_isolation(aresponses: ResponsesMockServer) -> None:
    """Exercise explicit site inventories followed by device-only reads on the HTTP boundary."""
    other = "synthetic-pv-two"
    scenarios = [
        ("SmartPvSystems", {"siteReference": "synthetic-site-a"}, _pv_inventory(DEVICE)),
        ("SmartPvSystems", {"siteReference": "synthetic-site-b"}, _pv_inventory(other)),
        (
            "SmartFeedInSessions",
            {"deviceId": DEVICE, "startDate": START.isoformat(), "endDate": END.isoformat()},
            {"data": {"smartFeedInSessions": period()}},
        ),
        (
            "SmartFeedInSession",
            {"deviceId": other, "date": DAY.isoformat()},
            {"data": {"smartFeedInSession": detail(deviceId=other)}},
        ),
        (
            "SmartFeedInSession",
            {"deviceId": DEVICE, "date": DAY.isoformat()},
            {"data": {"smartFeedInSession": detail(deviceId=other)}},
        ),
    ]

    async def respond(request):
        operation, variables, payload = scenarios.pop(0)
        body = await request.json()
        assert body["operationName"] == operation
        assert body["variables"] == variables
        if operation == "SmartPvSystems":
            assert "smartPvSystems(siteReference: $siteReference)" in body["query"]
        return aresponses.Response(text=json.dumps(payload), headers={"Content-Type": "application/json"})

    for _ in scenarios:
        aresponses.add(urlsplit(FrankEnergie.DATA_URL).netloc, "/", "POST", respond)

    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        site_a = await client.smart_pv_systems(site_reference="synthetic-site-a")
        site_b = await client.smart_pv_systems(site_reference="synthetic-site-b")
        assert site_a is not None
        assert site_b is not None
        assert [system.id for system in site_a.systems] == [DEVICE]
        assert [system.id for system in site_b.systems] == [other]
        assert site_a.systems[0].connection_ean != site_b.systems[0].connection_ean
        device_a = site_a.systems[0].id
        device_b = site_b.systems[0].id
        p = await client.smart_feed_in_sessions(device_a, START, END)
        d = await client.smart_feed_in_session_details(device_b, DAY)
        assert p is not None
        assert d is not None
        assert p.device_id == device_a
        assert d.device_id == device_b
        with pytest.raises(RequestException):
            await client.smart_feed_in_session_details(device_a, DAY)

    assert not scenarios
    aresponses.assert_plan_strictly_followed()


@pytest.mark.parametrize("operation", ["period", "day"])
async def test_expired_token_rate_limit_never_sends_pv_query(operation: str, aresponses: ResponsesMockServer) -> None:
    """A rate-limited renewal preserves authentication and never sends or retries a PV query."""
    bodies = []

    async def respond(request):
        bodies.append(await request.json())
        return aresponses.Response(status=429, headers={"Retry-After": "9"})

    aresponses.add(urlsplit(FrankEnergie.DATA_URL).netloc, "/", "POST", respond)
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token", refresh_token="synthetic-refresh")
        auth = client._auth
        assert auth is not None
        auth.token_expires_at = datetime.now(UTC) - timedelta(minutes=10)
        read = (
            client.smart_feed_in_sessions(DEVICE, START, END)
            if operation == "period"
            else client.smart_feed_in_session_details(DEVICE, DAY)
        )
        with pytest.raises(RateLimitException) as raised:
            await read
        assert client._auth is auth
        assert not client._renew_lock.locked()

    assert raised.value.operation_name == "RenewToken"
    assert raised.value.retry_after == 9
    assert [body["operationName"] for body in bodies] == ["RenewToken"]
    aresponses.assert_plan_strictly_followed()


@pytest.mark.parametrize("error", [TimeoutError("synthetic-private-timeout"), asyncio.CancelledError()])
async def test_transport_timeout_or_cancellation_preserves_explicit_recovery(
    error: BaseException, aresponses: ResponsesMockServer, caplog: pytest.LogCaptureFixture
) -> None:
    """Exercise the real query error path without sleeping or mocking the SDK query."""
    aresponses.add(
        urlsplit(FrankEnergie.DATA_URL).netloc,
        "/",
        "POST",
        aresponses.Response(
            text=json.dumps({"data": {"smartFeedInSession": detail()}}),
            headers={"Content-Type": "application/json"},
        ),
    )
    expected = NetworkError if isinstance(error, TimeoutError) else asyncio.CancelledError
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        with patch.object(session, "post", side_effect=error) as send, pytest.raises(expected) as raised:
            await client.smart_feed_in_session_details(DEVICE, DAY)
        send.assert_called_once()
        assert raised.value.__cause__ is None
        assert "synthetic-private-timeout" not in str(raised.value) + caplog.text
        result = await client.smart_feed_in_session_details(DEVICE, DAY)
    assert result is not None
    assert result.device_id == DEVICE
    aresponses.assert_plan_strictly_followed()


async def test_transport_disabled_service_never_becomes_zero_or_replays(aresponses: ResponsesMockServer) -> None:
    """An explicit disabled-service response remains an error, not a PV reading."""
    aresponses.add(
        urlsplit(FrankEnergie.DATA_URL).netloc,
        "/",
        "POST",
        aresponses.Response(
            text=json.dumps(
                {
                    "data": {"smartFeedInSession": None},
                    "errors": [{"message": "user-error:smart-feed-in-not-enabled"}],
                }
            ),
            headers={"Content-Type": "application/json"},
        ),
    )
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        with pytest.raises(RequestException):
            await client.smart_feed_in_session_details(DEVICE, DAY)
    aresponses.assert_plan_strictly_followed()
