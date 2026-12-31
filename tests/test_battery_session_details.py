"""Deterministic tests for the independently observed Smart Battery session operations."""

import asyncio
import logging
from dataclasses import asdict
from datetime import UTC, date, datetime, timedelta
from http import HTTPStatus
from unittest.mock import AsyncMock, MagicMock, patch
from zoneinfo import ZoneInfo

import aiohttp
import pytest
from multidict import CIMultiDict, CIMultiDictProxy

from python_frank_energie import FrankEnergie, SmartBatteryEnhancedSessions, SmartBatterySessionDetails
from python_frank_energie.domain import SessionStatus
from python_frank_energie.exceptions import (
    AuthException,
    AuthRequiredException,
    NetworkError,
    RateLimitException,
    RequestException,
    SmartBatteryNotFoundException,
)
from python_frank_energie.models import SmartBatterySessions

DEVICE = "synthetic-battery"
START = date(2025, 1, 10)
END = date(2025, 1, 12)
PERIOD_ROOT = "smartBatterySessions"
DAY_ROOT = "smartBatterySession"


def period_payload() -> dict:
    """Invent values that preserve signed amounts and intentionally do not add up."""
    return {
        "deviceId": DEVICE,
        "fairUsePolicyVerified": False,
        "previousSessionDate": None,
        "nextSessionDate": "2025-01-13",
        "periodBonus": 0.0,
        "periodBreakdownCongestionCompensation": {"amount": 2.3, "isProvisional": True},
        "periodBreakdownDiscountInvoice": 7.5,
        "periodBreakdownEpexCorrection": -0.006,
        "periodBreakdownFrankSlim": 0.1,
        "periodBreakdownTradingResult": None,
        "periodChargedVolume": 3.2,
        "periodDischargedVolume": 1.7,
        "periodStartDate": START.isoformat(),
        "periodEndDate": END.isoformat(),
        "periodResult": 12.5,
        "periodSavings": 0,
        "sessions": [{"date": START.isoformat(), "cumulativeResult": None, "result": -0.4, "status": "COMPLETE_FINAL"}],
    }


def interval_payload() -> dict:
    """One selected synthetic interval with explicit offset and signed volume."""
    return {
        "intervalStart": "2025-01-09T23:00:00Z",
        "intervalEnd": "2025-01-09T23:15:00Z",
        "startCharge": 42.2,
        "endCharge": None,
        "volume": -0.3,
        "price": -0.12,
        "isCongestion": False,
    }


def day_payload() -> dict:
    """Use standalone daily fields, not the legacy summary row."""
    return {
        "deviceId": DEVICE,
        "date": START.isoformat(),
        "sessionStart": "2025-01-10T00:00:00+01:00",
        "sessionEnd": "2025-01-11T00:00:00+01:00",
        "previousSessionDate": None,
        "nextSessionDate": None,
        "fairUsePolicyVerified": None,
        "status": "COMPLETE_FINAL",
        "intervalPriceType": "ALL_IN",
        "chargedVolume": 1.9,
        "dischargedVolume": 2.2,
        "result": 9.9,
        "savings": None,
        "bonus": 0,
        "breakdownDiscountInvoice": 8.8,
        "breakdownEpexCorrection": -0.05,
        "breakdownFrankSlim": None,
        "breakdownTradingResult": 2.5,
        "breakdownCongestionCompensation": {"amount": 0, "isProvisional": True},
        "intervals": [interval_payload()],
    }


def parse_period(payload: object) -> SmartBatteryEnhancedSessions:
    """Parse one selected period."""
    return SmartBatteryEnhancedSessions.from_dict(
        {"data": {PERIOD_ROOT: payload}}, device_id=DEVICE, start_date=START, end_date=END
    )


def parse_day(payload: object) -> SmartBatterySessionDetails:
    """Parse one selected day."""
    return SmartBatterySessionDetails.from_dict({"data": {DAY_ROOT: payload}}, device_id=DEVICE, session_date=START)


def mock_client(payload: object) -> tuple[FrankEnergie, MagicMock, MagicMock]:
    """Mock the HTTP boundary while retaining the actual shared transport."""
    response = MagicMock()
    response.raise_for_status.return_value = None
    response.json = AsyncMock(return_value=payload)
    response.headers = {}
    session = MagicMock(spec=aiohttp.ClientSession)
    session.post.return_value.__aenter__.return_value = response
    client = FrankEnergie(session, auth_token="synthetic-token")  # noqa: S106
    return client, session, response


def test_period_serialization_preserves_independent_amounts() -> None:
    """Keep actual reported totals; never recalculate or add compensation."""
    result = parse_period(period_payload())
    assert result.device_id == DEVICE
    assert result.period_start_date == START
    assert result.period_end_date == END
    assert result.previous_session_date is None
    assert result.next_session_date == date(2025, 1, 13)
    assert result.fair_use_policy_verified is False
    assert result.period_charged_volume == 3.2
    assert result.period_discharged_volume == 1.7
    assert result.period_savings == 0
    assert result.period_bonus == 0
    assert result.period_result == 12.5
    assert result.period_breakdown_discount_invoice == 7.5
    assert result.period_breakdown_epex_correction == -0.006
    assert result.period_breakdown_frank_slim == 0.1
    assert result.period_breakdown_trading_result is None
    assert result.period_breakdown_congestion_compensation is not None
    assert result.period_breakdown_congestion_compensation.amount == 2.3
    assert result.period_breakdown_congestion_compensation.is_provisional is True
    assert result.sessions is not None
    assert result.sessions[0].date == START
    assert result.sessions[0].cumulative_result is None
    assert result.sessions[0].result == -0.4
    assert result.sessions[0].status is SessionStatus.COMPLETE_FINAL
    assert asdict(result)["period_breakdown_congestion_compensation"] == {"amount": 2.3, "is_provisional": True}


def test_day_serialization_does_not_infer_final_compensation() -> None:
    """Final session status and provisional compensation can coexist."""
    result = parse_day(day_payload())
    assert result.date == START
    assert result.status is SessionStatus.COMPLETE_FINAL
    assert result.fair_use_policy_verified is None
    assert result.interval_price_type == "ALL_IN"
    assert result.charged_volume == 1.9
    assert result.discharged_volume == 2.2
    assert result.result == 9.9
    assert result.savings is None
    assert result.bonus == 0
    assert result.breakdown_discount_invoice == 8.8
    assert result.breakdown_epex_correction == -0.05
    assert result.breakdown_frank_slim is None
    assert result.breakdown_trading_result == 2.5
    assert result.breakdown_congestion_compensation is not None
    assert result.breakdown_congestion_compensation.amount == 0
    assert result.breakdown_congestion_compensation.is_provisional is True
    assert result.intervals is not None
    interval = result.intervals[0]
    assert interval.start_charge == 42.2
    assert interval.end_charge is None
    assert interval.volume == -0.3
    assert interval.price == -0.12
    assert interval.is_congestion is False
    assert interval.interval_start.utcoffset() == timedelta(0)
    assert asdict(result)["intervals"][0]["volume"] == -0.3


@pytest.mark.parametrize("value", [None, []])
def test_null_and_empty_lists_remain_distinct(value: list | None) -> None:
    """Do not generate zero-activity data for null or empty arrays."""
    assert parse_period({**period_payload(), "sessions": value}).sessions == value
    assert parse_day({**day_payload(), "intervals": value}).intervals == value


@pytest.mark.parametrize("value", [None, 0, -0.5])
def test_nullable_number_preserves_zero_and_sign(value: float | None) -> None:
    """Read exactly an optional finite amount."""
    assert parse_day({**day_payload(), "chargedVolume": value}).charged_volume == value


@pytest.mark.parametrize("value", [True, False, "0", "1.5", float("nan"), -float("inf"), 10**400, [], {}])
def test_invalid_numbers_are_not_coerced(value: object) -> None:
    """Reject malformed or nonfinite amounts without exposing input."""
    payload = {**day_payload(), "chargedVolume": value}
    with pytest.raises(RequestException, match="Smart Battery session number"):
        parse_day(payload)


@pytest.mark.parametrize("value", [0, "false", [], {}])
def test_invalid_boolean_is_not_coerced(value: object) -> None:
    """Do not infer boolean compliance or congestion."""
    payload = {**period_payload(), "fairUsePolicyVerified": value}
    with pytest.raises(RequestException, match="session flag"):
        parse_period(payload)


def test_missing_field_does_not_become_null_or_zero() -> None:
    """An incomplete selection differs from explicit null."""
    payload = period_payload()
    del payload["periodSavings"]
    with pytest.raises(RequestException, match="Missing Smart Battery session field: periodSavings"):
        parse_period(payload)


@pytest.mark.parametrize("value", [None, 0, [], "synthetic-invalid"])
def test_invalid_root_not_successful_absence(value: object) -> None:
    """A null or malformed root is not an empty valid result."""
    with pytest.raises(RequestException):
        parse_day(value)


@pytest.mark.parametrize("errors", [None, {}, [{"message": "synthetic-private-upstream"}]])
def test_partial_or_malformed_envelopes_fail_safely(errors: object) -> None:
    """An error-bearing envelope must not expose partial telemetry."""
    envelope = {"data": {DAY_ROOT: day_payload()}, "errors": errors}
    with pytest.raises(RequestException, match="contains errors") as raised:
        SmartBatterySessionDetails.from_dict(envelope, device_id=DEVICE, session_date=START)
    assert "synthetic-private-upstream" not in str(raised.value)


@pytest.mark.parametrize(
    ("field", "value"),
    [("deviceId", "other-device"), ("periodStartDate", "2025-01-09"), ("periodEndDate", "2025-01-13")],
)
def test_period_mismatch(field: str, value: str) -> None:
    """Refuse the wrong selected device or date bounds."""
    payload = {**period_payload(), field: value}
    with pytest.raises(RequestException, match="identity mismatch"):
        parse_period(payload)


@pytest.mark.parametrize(("field", "value"), [("deviceId", "other-device"), ("date", "2025-01-11")])
def test_day_mismatch(field: str, value: str) -> None:
    """Do not attribute data to another day or device."""
    payload = {**day_payload(), field: value}
    with pytest.raises(RequestException, match="identity mismatch"):
        parse_day(payload)


def test_period_rows_must_belong_to_period_and_be_unique() -> None:
    """Do not silently include unrelated summary rows."""
    payload = period_payload()
    rows = payload["sessions"]
    with pytest.raises(RequestException, match="Duplicate"):
        parse_period({**payload, "sessions": rows + rows})
    with pytest.raises(RequestException, match="outside requested period"):
        parse_period({**payload, "sessions": [{**rows[0], "date": "2025-01-09"}]})


@pytest.mark.parametrize("value", ["not-a-date", "20250110", "2025-01-10T00:00:00Z"])
def test_day_identity_must_be_calendar_date(value: str) -> None:
    """Do not infer an identity from alternate formats."""
    payload = {**day_payload(), "date": value}
    with pytest.raises(RequestException, match="session date"):
        parse_day(payload)


@pytest.mark.parametrize(
    "interval",
    [
        {"intervalStart": "2025-01-09T23:00:00"},
        {"intervalEnd": "2025-01-09T22:00:00Z"},
        {"intervalStart": "2025-01-09T22:45:00Z"},
        {"price": "synthetic-private"},
        {"volume": True},
    ],
)
def test_invalid_interval_is_not_silently_discarded(interval: dict) -> None:
    """Reject malformed interval data or out-of-session bounds."""
    payload = {**day_payload(), "intervals": [{**interval_payload(), **interval}]}
    with pytest.raises(RequestException) as raised:
        parse_day(payload)
    assert "synthetic-private" not in str(raised.value)


def test_overlapping_intervals_rejected() -> None:
    """Do not represent two overlapping intervals as independent trade data."""
    interval = interval_payload()
    payload = {**day_payload(), "intervals": [interval, interval]}
    with pytest.raises(RequestException, match="Overlapping"):
        parse_day(payload)


def test_unknown_status_safe_and_price_type_opaque(caplog: pytest.LogCaptureFixture) -> None:
    """Unknown provider status is not logged and unverified price type is preserved."""
    caplog.set_level(logging.DEBUG)
    result = parse_day({**day_payload(), "status": "synthetic-private-status", "intervalPriceType": "NEW_TYPE"})
    assert result.status is SessionStatus.UNKNOWN
    assert result.interval_price_type == "NEW_TYPE"
    assert "synthetic-private-status" not in caplog.text


@pytest.mark.parametrize(("day", "count"), [(date(2025, 3, 30), 92), (date(2025, 10, 26), 100)])
def test_dst_days_preserve_provider_intervals(day: date, count: int) -> None:
    """Accept 23/25-hour local days by checking explicit timestamp instants."""
    zone = ZoneInfo("Europe/Amsterdam")
    start = datetime.combine(day, datetime.min.time(), zone)
    end = datetime.combine(day + timedelta(days=1), datetime.min.time(), zone)
    instant = start.astimezone(UTC)
    rows = []
    for _ in range(count):
        following = instant + timedelta(minutes=15)
        rows.append({**interval_payload(), "intervalStart": instant.isoformat(), "intervalEnd": following.isoformat()})
        instant = following
    raw = {
        **day_payload(),
        "date": day.isoformat(),
        "sessionStart": start.isoformat(),
        "sessionEnd": end.isoformat(),
        "intervals": rows,
    }
    result = SmartBatterySessionDetails.from_dict({"data": {DAY_ROOT: raw}}, device_id=DEVICE, session_date=day)
    assert result.intervals is not None
    assert len(result.intervals) == count
    assert result.intervals[0].interval_start == start
    assert result.intervals[-1].interval_end == end


@pytest.mark.parametrize("breakdown", [2.5, 0.0, -0.75, None])
async def test_exact_enhanced_period_http_selection_and_legacy_default(breakdown: float | None) -> None:
    """Preserve the enhanced selection and parse the supported legacy breakdown field."""
    client, session, _ = mock_client({"data": {PERIOD_ROOT: period_payload()}})
    result = await client.smart_battery_sessions_enhanced(DEVICE, START, END)
    assert isinstance(result, SmartBatteryEnhancedSessions)
    session.post.assert_called_once()
    request = session.post.call_args.kwargs["json"]
    assert request["operationName"] == "SmartBatterySessions"
    assert request["variables"] == {"deviceId": DEVICE, "startDate": START.isoformat(), "endDate": END.isoformat()}
    query = " ".join(request["query"].split())
    assert query == (
        "query SmartBatterySessions($startDate: String!, $endDate: String!, $deviceId: String!) { "
        "smartBatterySessions(startDate: $startDate, endDate: $endDate, deviceId: $deviceId) { "
        "deviceId fairUsePolicyVerified nextSessionDate previousSessionDate periodBonus "
        "periodBreakdownCongestionCompensation { amount isProvisional } "
        "periodBreakdownDiscountInvoice periodBreakdownEpexCorrection periodBreakdownFrankSlim "
        "periodBreakdownTradingResult periodChargedVolume periodDischargedVolume periodEndDate "
        "periodResult periodSavings periodStartDate sessions { cumulativeResult date result status } } }"
    )

    legacy_payload = {"deviceId": DEVICE, "sessions": [], "periodBreakdownFrankSlim": breakdown}
    legacy_client, legacy_http, _ = mock_client({"data": {PERIOD_ROOT: legacy_payload}})
    legacy = await legacy_client.smart_battery_sessions(DEVICE, START, END)
    assert isinstance(legacy, SmartBatterySessions)
    assert legacy.period_frank_slim is None
    assert legacy.period_breakdown_frank_slim == breakdown
    assert "period_charged_volume" not in asdict(legacy)
    legacy_http.post.assert_called_once()
    old_query = legacy_http.post.call_args.kwargs["json"]["query"]
    assert "periodTradeIndex" in old_query
    assert "periodFrankSlim" not in old_query  # the provider rejects the whole query
    assert "periodBreakdownFrankSlim" in old_query
    assert "periodChargedVolume" not in old_query
    assert "periodBreakdownCongestionCompensation" not in old_query


async def test_exact_day_http_selection_and_device_isolation() -> None:
    """Use a separate operation and never fallback when a second device differs."""
    client, session, _ = mock_client({"data": {DAY_ROOT: day_payload()}})
    result = await client.smart_battery_session_details(DEVICE, START)
    assert isinstance(result, SmartBatterySessionDetails)
    session.post.assert_called_once()
    request = session.post.call_args.kwargs["json"]
    assert request["operationName"] == "SmartBatterySession"
    assert request["variables"] == {"deviceId": DEVICE, "date": START.isoformat()}
    assert " ".join(request["query"].split()) == (
        "query SmartBatterySession($date: String!, $deviceId: String!) { "
        "smartBatterySession(date: $date, deviceId: $deviceId) { bonus "
        "breakdownCongestionCompensation { amount isProvisional } breakdownDiscountInvoice "
        "breakdownEpexCorrection breakdownFrankSlim breakdownTradingResult chargedVolume date deviceId "
        "dischargedVolume fairUsePolicyVerified intervalPriceType intervals { endCharge intervalEnd "
        "intervalStart isCongestion price startCharge volume } nextSessionDate previousSessionDate "
        "result savings sessionEnd sessionStart status } }"
    )
    with pytest.raises(RequestException, match="identity mismatch"):
        await client.smart_battery_session_details("another-device", START)
    assert session.post.call_count == 2
    assert session.post.call_args.kwargs["json"]["variables"]["deviceId"] == "another-device"


@pytest.mark.parametrize(
    ("device", "start", "end"),
    [("", START, END), ("  ", START, END), (None, START, END), (DEVICE, datetime.now(UTC), END), (DEVICE, END, START)],
)
async def test_invalid_request_before_transport(device: str, start: date, end: date) -> None:
    """Invalid caller data never reaches the provider."""
    client, session, _ = mock_client({})
    with pytest.raises(ValueError):
        await client.smart_battery_sessions_enhanced(device, start, end)
    session.post.assert_not_called()


async def test_authentication_required_before_transport() -> None:
    """New on-demand reads do not send an unauthenticated request."""
    client = FrankEnergie()
    with patch.object(client, "_query", AsyncMock()) as query, pytest.raises(AuthRequiredException):
        await client.smart_battery_session_details(DEVICE, START)
    query.assert_not_awaited()


@pytest.mark.parametrize("method", ["smart_battery_sessions_enhanced", "smart_battery_session_details"])
@pytest.mark.parametrize("source", ["graphql", "http", "renew"])
async def test_rate_limit_metadata_and_single_request(method: str, source: str) -> None:
    """Preserve both request and renewal throttling, without use of partial data."""
    client, session, response = mock_client({"errors": [{"message": "Too Many Requests"}]})
    response.headers = CIMultiDictProxy(CIMultiDict({"Retry-After": "120"}))
    if source == "http":
        response.raise_for_status.side_effect = aiohttp.ClientResponseError(
            request_info=MagicMock(), history=(), status=HTTPStatus.TOO_MANY_REQUESTS, headers=response.headers
        )
    if source == "renew":
        assert client._auth is not None
        client._auth.token_expires_at = datetime.now(UTC) - timedelta(minutes=10)
    args = (DEVICE, START, END) if method.endswith("enhanced") else (DEVICE, START)
    with pytest.raises(RateLimitException) as raised:
        await getattr(client, method)(*args)
    expected = "SmartBatterySessions" if method.endswith("enhanced") else "SmartBatterySession"
    if source == "renew":
        expected = "RenewToken"
    assert raised.value.operation_name == expected
    assert raised.value.retry_after == 120
    session.post.assert_called_once()


@pytest.mark.parametrize(
    "error", [AuthException("auth"), NetworkError("timeout"), RequestException("error"), asyncio.CancelledError()]
)
async def test_typed_failures_and_cancellation_propagate(error: BaseException) -> None:
    """Never collapse request failures or cancellation into zero-volume data."""
    client, _, _ = mock_client({})
    with (
        patch.object(client, "_query", AsyncMock(side_effect=error)) as query,
        pytest.raises(type(error)) as raised,
    ):
        await client.smart_battery_session_details(DEVICE, START)
    assert raised.value is error
    query.assert_awaited_once()


async def test_recognized_missing_battery_distinct_from_null_root() -> None:
    """Only the known provider not-found exception results in None."""
    client, _, _ = mock_client({})
    with patch.object(client, "_query", AsyncMock(side_effect=SmartBatteryNotFoundException("not found"))):
        assert await client.smart_battery_session_details(DEVICE, START) is None
    with (
        patch.object(client, "_query", AsyncMock(return_value={"data": {DAY_ROOT: None}})),
        pytest.raises(RequestException, match="root is null"),
    ):
        await client.smart_battery_session_details(DEVICE, START)


async def test_provider_error_body_is_not_logged_or_returned(caplog: pytest.LogCaptureFixture) -> None:
    """Actual shared transport logs no untrusted provider error content."""
    caplog.set_level(logging.DEBUG)
    client, session, _ = mock_client(
        {
            "data": {DAY_ROOT: day_payload()},
            "errors": [{"message": "synthetic-private-error", "path": ["synthetic-private"]}],
        }
    )
    with pytest.raises(RequestException) as raised:
        await client.smart_battery_session_details(DEVICE, START)
    assert "synthetic-private" not in caplog.text
    assert "synthetic-private" not in str(raised.value)
    session.post.assert_called_once()


@pytest.mark.parametrize("value", [None, 0, 0.4])
def test_interval_volume_keeps_provider_values(value: float | None) -> None:
    """A missing measurement is different from zero or charging volume."""
    result = parse_day({**day_payload(), "intervals": [{**interval_payload(), "volume": value}]})
    assert result.intervals is not None
    assert result.intervals[0].volume == value


def test_nullable_metadata_is_not_fabricated() -> None:
    """Nullable status, time bounds, compensation and lists remain distinct."""
    result = parse_day(
        {
            **day_payload(),
            "status": None,
            "breakdownCongestionCompensation": None,
            "sessionStart": None,
            "sessionEnd": None,
            "intervals": None,
        }
    )
    assert result.status is None
    assert result.breakdown_congestion_compensation is None
    assert result.session_start is None
    assert result.session_end is None
    assert result.intervals is None


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("date", None, "Null Smart Battery session date"),
        ("status", 42, "Invalid Smart Battery session text"),
        ("sessionStart", "invalid", "Invalid Smart Battery session timestamp"),
        ("sessionStart", None, "Cannot verify Smart Battery intervals"),
        ("sessionStart", "2025-01-15T00:00:00Z", "Invalid Smart Battery session bounds"),
        ("intervals", {}, "Invalid Smart Battery session list"),
        ("intervals", [None], "Invalid Smart Battery session object"),
    ],
)
def test_incomplete_or_invalid_metadata(field: str, value: object, message: str) -> None:
    """Reject malformed metadata needed to attribute otherwise populated records."""
    payload = {**day_payload(), field: value}
    with pytest.raises(RequestException, match=message):
        parse_day(payload)


async def test_malformed_http_payload_rejected_safely() -> None:
    """Unexpected JSON root must raise a domain request error, not AttributeError."""
    client, session, _ = mock_client(["synthetic-private"])
    with pytest.raises(RequestException, match="expected an object") as raised:
        await client.smart_battery_session_details(DEVICE, START)
    assert "synthetic-private" not in str(raised.value)
    session.post.assert_called_once()


async def test_http_timeout_and_private_key_errors_are_safe() -> None:
    """The actual shared transport redacts timeout causes and malformed keys."""
    client, session, response = mock_client({})
    for error in (TimeoutError("synthetic-private-timeout"), KeyError("synthetic-private-key")):
        response.raise_for_status.side_effect = error
        with pytest.raises(NetworkError) as raised:
            await client.smart_battery_session_details(DEVICE, START)
        assert "synthetic-private" not in str(raised.value)
        assert raised.value.__cause__ is None
    assert session.post.call_count == 2


async def test_enhanced_missing_battery_and_authentication() -> None:
    """The opt-in period method distinguishes known missing from unauthorized."""
    client, _, _ = mock_client({})
    with patch.object(client, "_query", AsyncMock(side_effect=SmartBatteryNotFoundException("not found"))):
        assert await client.smart_battery_sessions_enhanced(DEVICE, START, END) is None
    unauthenticated = FrankEnergie()
    with patch.object(unauthenticated, "_query", AsyncMock()) as query, pytest.raises(AuthRequiredException):
        await unauthenticated.smart_battery_sessions_enhanced(DEVICE, START, END)
    query.assert_not_awaited()
