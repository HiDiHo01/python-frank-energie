"""Tests for Frank Energie Smart batteries implementation."""

import json
import logging
from dataclasses import asdict
from datetime import UTC, date, datetime
from typing import Any
from unittest.mock import patch

import aiohttp
import pytest
from syrupy.assertion import SnapshotAssertion

from python_frank_energie import FrankEnergie
from python_frank_energie.domain import (
    SmartBatteryActivityStatus,
    SmartBatteryConnectionStatus,
    SmartBatteryGridCongestionStatus,
    SmartBatteryMode,
    SmartBatteryStatus,
    SmartBatteryTradingAlgorithm,
)
from python_frank_energie.exceptions import (
    AuthException,
    AuthRequiredException,
    FrankEnergieException,
    NetworkError,
    RateLimitException,
    RequestException,
    SmartBatteryNotFoundException,
)
from python_frank_energie.frank_energie import FrankEnergieQuery
from python_frank_energie.models import SmartBatterySessions, SmartBatterySummary

from . import load_fixtures

SIMPLE_DATA_URL = "frank-graphql-prod.graphcdn.app"


@pytest.mark.asyncio
async def test_smart_batteries(aresponses, snapshot: SnapshotAssertion):
    """Test request with authentication."""
    aresponses.add(
        SIMPLE_DATA_URL,
        "/",
        "POST",
        aresponses.Response(
            text=load_fixtures("smart_batteries.json"),
            status=200,
            headers={"Content-Type": "application/json"},
        ),
    )

    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        smart_batteries = await api.smart_batteries()
        await api.close()

    assert smart_batteries is not None
    assert smart_batteries == snapshot


@pytest.mark.asyncio
async def test_smart_battery_sessions(aresponses, snapshot: SnapshotAssertion) -> None:
    """Test request with authentication."""
    requests: list[dict[str, Any]] = []

    async def handler(request: Any) -> Any:
        requests.append(await request.json())
        return aresponses.Response(
            text=load_fixtures("smart_battery_sessions.json"),
            status=200,
            headers={"Content-Type": "application/json"},
        )

    aresponses.add(
        SIMPLE_DATA_URL,
        "/",
        "POST",
        handler,
    )

    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        sessions = await api.smart_battery_sessions("device_id", datetime.now(UTC), datetime.now(UTC))
        await api.close()

    assert sessions is not None
    assert sessions == snapshot
    assert sessions.fair_use_policy_verified is None
    assert sessions.fairuse_policy_verified is False
    assert len(requests) == 1
    query = requests[0]["query"]
    assert requests[0]["operationName"] == "SmartBatterySessions"
    assert requests[0]["variables"]["deviceId"] == "device_id"
    assert "fairUsePolicyVerified" in query
    assert "fairusePolicyVerified" not in query
    for field_name in (
        "periodBreakdownTradingResult",
        "periodBreakdownFrankSlim",
        "periodResult",
        "periodBreakdownEpexCorrection",
        "date",
        "result",
        "status",
    ):
        assert field_name in query


@pytest.mark.parametrize(
    ("payload", "verified"),
    [
        ({"fairUsePolicyVerified": True}, True),
        ({"fairUsePolicyVerified": False}, False),
        ({"fairUsePolicyVerified": None}, None),
        ({}, None),
        ({"fairUsePolicyVerified": 1}, None),
        ({"fairusePolicyVerified": True}, True),
        ({"fairUsePolicyVerified": False, "fairusePolicyVerified": True}, False),
        ({"fairUsePolicyVerified": None, "fairusePolicyVerified": True}, None),
    ],
)
async def test_fair_use_policy_public_read(aresponses, payload: dict[str, object], verified: bool | None) -> None:
    """Parse the selected field through one mocked HTTP request."""
    requests: list[dict[str, Any]] = []

    async def handler(request: Any) -> Any:
        requests.append(await request.json())
        return aresponses.Response(
            text=json.dumps({"data": {"smartBatterySessions": payload}}),
            status=200,
            headers={"Content-Type": "application/json"},
        )

    aresponses.add(SIMPLE_DATA_URL, "/", "POST", handler)
    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        result = await api.smart_battery_sessions("synthetic-device", date(2026, 12, 1), date(2026, 12, 2))
        await api.close()
    assert result is not None
    assert result.fair_use_policy_verified is verified
    assert result.fairuse_policy_verified is (verified is True)
    assert len(requests) == 1
    request = requests[0]
    assert request["operationName"] == "SmartBatterySessions"
    variables = request["variables"]
    assert set(variables) == {"deviceId", "startDate", "endDate"}
    assert variables["deviceId"] == "synthetic-device"
    assert variables["startDate"] == "2026-12-01"
    assert variables["endDate"] == "2026-12-02"
    query = request["query"]
    assert "startDate: $startDate" in query
    assert "endDate: $endDate" in query
    assert "deviceId: $deviceId" in query
    assert "fairUsePolicyVerified" in query
    assert "fairusePolicyVerified" not in query


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ({"fairUsePolicyVerified": True}, True),
        ({"fairUsePolicyVerified": False}, False),
        ({"fairUsePolicyVerified": None}, None),
        ({}, None),
        ({"fairUsePolicyVerified": "true"}, None),
        ({"fairUsePolicyVerified": 1}, None),
        ({"fairUsePolicyVerified": 0}, None),
        ({"fairUsePolicyVerified": []}, None),
        ({"fairUsePolicyVerified": {}}, None),
        ({"fairusePolicyVerified": True}, True),
        ({"fairusePolicyVerified": False}, False),
        ({"fairusePolicyVerified": "false"}, None),
        ({"fairUsePolicyVerified": False, "fairusePolicyVerified": True}, False),
        ({"fairUsePolicyVerified": True, "fairusePolicyVerified": False}, True),
        ({"fairUsePolicyVerified": None, "fairusePolicyVerified": True}, None),
        ({"fairUsePolicyVerified": "invalid", "fairusePolicyVerified": True}, None),
    ],
)
def test_fair_use_policy_mapping(payload: dict[str, object], expected: bool | None) -> None:
    """Preserve provider booleans and distinguish unknown from false."""
    result = SmartBatterySessions.from_dict({"data": {"smartBatterySessions": payload}})
    assert result.fair_use_policy_verified is expected
    assert result.fairuse_policy_verified is (expected is True)
    serialized = asdict(result)
    assert serialized["fair_use_policy_verified"] is expected
    assert serialized["fairuse_policy_verified"] is (expected is True)


def test_fair_use_policy_legacy_constructor() -> None:
    """Keep the original positional arguments and legacy attribute."""
    result = SmartBatterySessions("synthetic-device", True, None, None, None, None, None, None, None, None, None, [])
    assert result.fairuse_policy_verified is True
    assert result.fair_use_policy_verified is None


def test_smart_battery_sessions_period_breakdowns_preserve_signed_zero_and_missing_values() -> None:
    """Parse new period fields without changing signs or collapsing null and zero."""
    sessions = SmartBatterySessions.from_dict(
        {
            "data": {
                "smartBatterySessions": {
                    "deviceId": "synthetic-device",
                    "periodBreakdownTradingResult": 0,
                    "periodBreakdownFrankSlim": None,
                    "periodBreakdownEpexCorrection": 0.0009,
                    "sessions": [
                        {
                            "date": "2026-11-16",
                            "result": 0,
                            "status": "COMPLETE_FINAL",
                        }
                    ],
                }
            }
        }
    )

    assert sessions.period_breakdown_trading_result == pytest.approx(0.0)
    assert sessions.period_breakdown_frank_slim is None
    assert sessions.period_result is None
    assert sessions.period_breakdown_epex_correction == pytest.approx(0.0009)
    assert sessions.sessions[0].date.isoformat() == "2026-11-16T00:00:00+00:00"
    assert sessions.sessions[0].result == pytest.approx(0.0)
    assert sessions.sessions[0].status.value == "COMPLETE_FINAL"


@pytest.mark.asyncio
async def test_smart_battery_details_not_found():
    """Test smart_battery_details returns None when battery is not found."""
    from unittest.mock import patch

    from python_frank_energie.exceptions import SmartBatteryNotFoundException

    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        with patch.object(
            api,
            "_query",
            side_effect=SmartBatteryNotFoundException("smart-battery-error:battery-not-found"),
        ):
            result = await api.smart_battery_details("missing_device")
            assert result is None


@pytest.mark.asyncio
async def test_smart_battery_sessions_not_found():
    """Test smart_battery_sessions returns None when battery is not found."""
    from unittest.mock import patch

    from python_frank_energie.exceptions import SmartBatteryNotFoundException

    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        with patch.object(
            api,
            "_query",
            side_effect=SmartBatteryNotFoundException("smart-battery-error:battery-not-found"),
        ):
            result = await api.smart_battery_sessions(
                "missing_device",
                datetime.now(UTC),
                datetime.now(UTC),
            )
            assert result is None


@pytest.mark.asyncio
async def test_smart_battery_settings(aresponses, snapshot: SnapshotAssertion):
    """Test the per-battery adjustable settings, options and update windows."""
    requests: list[dict] = []

    async def handler(request):
        requests.append(await request.json())
        return aresponses.Response(
            text=load_fixtures("smart_battery_settings.json"),
            status=200,
            headers={"Content-Type": "application/json"},
        )

    aresponses.add(SIMPLE_DATA_URL, "/", "POST", handler)

    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        settings = await api.smart_battery_settings("device_id")
        await api.close()

    assert [(r["operationName"], r["variables"]) for r in requests] == [
        ("SmartBatterySettings", {"deviceId": "device_id"})
    ]
    assert settings is not None
    assert settings == snapshot


@pytest.mark.asyncio
async def test_smart_battery_settings_not_found(aresponses):
    """Test the real battery-not-found GraphQL error maps to None."""
    aresponses.add(
        SIMPLE_DATA_URL,
        "/",
        "POST",
        aresponses.Response(
            text=json.dumps(
                {
                    "data": None,
                    "errors": [{"message": "smart-battery-error:battery-not-found", "path": ["smartBatterySettings"]}],
                }
            ),
            status=200,
            headers={"Content-Type": "application/json"},
        ),
    )

    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        result = await api.smart_battery_settings("missing_device")
        await api.close()

    assert result is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        AuthException("Not authorized"),
        AuthRequiredException("Authentication required"),
        RateLimitException("SmartBatterySettings"),
        NetworkError("Frank Energie API timeout"),
    ],
    ids=["auth", "auth-required", "rate-limit", "network"],
)
async def test_smart_battery_settings_propagates_request_failures(error):
    """Request failures propagate so callers can reauthenticate, back off or retry instead of seeing 'no settings'."""
    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        with (
            patch.object(api, "_query", side_effect=error),
            pytest.raises(type(error)),
        ):
            await api.smart_battery_settings("device_id")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response",
    [
        {
            "data": {"smartBatterySettings": {"imbalanceTradingStrategy": None, "lockedForUpdatesTill": None}},
            "errors": [{"message": "Something failed", "path": ["smartBatterySettings", "imbalanceTradingStrategy"]}],
        },
        {"data": {"smartBatterySettings": {"lockedForUpdatesTill": "tomorrow"}}},
        {"data": {"smartBatterySettings": {"lockedForUpdatesTill": "2026-11-05T23:00:00"}}},
        {"data": {"smartBatterySettings": {"lockedForUpdatesTill": "2026-11-05"}}},
        None,
        {"data": None},
        {"data": {"smartBatterySettings": None}},
        {"data": {"smartBatterySettings": {"batteryMode": {"current": "TRADING", "options": []}}}},
        {"data": {"smartBatterySettings": {"batteryMode": {"current": "TRADING", "updatable": True}}}},
        {"data": {"smartBatterySettings": {"batteryMode": {"current": "TRADING", "updatable": True, "options": {}}}}},
        {
            "data": {
                "smartBatterySettings": {
                    "selfConsumptionTradingThresholdPrice": {
                        "current": 0.2,
                        "updatable": True,
                        "options": [{"amount": "0.2"}],
                    }
                }
            }
        },
        {
            "data": {
                "smartBatterySettings": {
                    "selfConsumptionTradingThresholdPrice": {
                        "current": 0.2,
                        "updatable": True,
                        "options": [{"amount": 10**400}],
                    }
                }
            }
        },
    ],
    ids=[
        "graphql-errors",
        "bad-datetime",
        "datetime-without-timezone",
        "date-only",
        "no-response",
        "no-data",
        "no-settings",
        "missing-updatable",
        "missing-options",
        "options-not-a-list",
        "non-numeric-amount",
        "amount-too-large-for-float",
    ],
)
async def test_smart_battery_settings_missing_or_malformed(response):
    """Test smart_battery_settings returns None instead of guessing on a bad response."""
    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        with patch.object(api, "_query", return_value=response):
            assert await api.smart_battery_settings("device_id") is None


def _details_response(trading_algorithm_field: dict, summary_extra: dict | None = None) -> str:
    """Build a SmartBattery response whose settings carry the given tradingAlgorithm field."""
    return json.dumps(
        {
            "data": {
                "smartBattery": {
                    "brand": "Sessy",
                    "capacity": 5.2,
                    "id": "device_id",
                    "settings": {
                        "batteryMode": "IMBALANCE_TRADING",
                        "imbalanceTradingStrategy": "AGGRESSIVE",
                        "selfConsumptionTradingAllowed": True,
                        "selfConsumptionTradingThresholdPrice": 0.2,
                        **trading_algorithm_field,
                    },
                },
                "smartBatterySummary": {
                    "lastKnownStateOfCharge": 50,
                    "lastKnownStatus": "ONLINE",
                    "lastUpdate": "2026-11-05T08:00:00.000Z",
                    "totalResult": 1.5,
                    **(summary_extra or {}),
                },
            }
        }
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("trading_algorithm_field", "expected"),
    [
        ({"tradingAlgorithm": "T1"}, SmartBatteryTradingAlgorithm.T1),
        ({"tradingAlgorithm": "T2"}, SmartBatteryTradingAlgorithm.T2),
        ({"tradingAlgorithm": "T3"}, SmartBatteryTradingAlgorithm.T3),
        ({"tradingAlgorithm": "t3"}, SmartBatteryTradingAlgorithm.T3),
        ({"tradingAlgorithm": "T4"}, SmartBatteryTradingAlgorithm.UNKNOWN),
        ({"tradingAlgorithm": None}, None),
        ({}, None),
    ],
    ids=["t1", "t2", "t3", "t3-lowercase", "unknown", "null", "absent"],
)
async def test_smart_battery_details_trading_algorithm(aresponses, trading_algorithm_field, expected):
    """smart_battery_details preserves known, future, null, and absent trading algorithms."""
    aresponses.add(
        SIMPLE_DATA_URL,
        "/",
        "POST",
        aresponses.Response(
            text=_details_response(trading_algorithm_field),
            status=200,
            headers={"Content-Type": "application/json"},
        ),
    )

    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        details = await api.smart_battery_details("device_id")
        await api.close()

    assert details is not None
    assert details.smart_battery.settings is not None
    assert details.smart_battery.settings.battery_mode is SmartBatteryMode.IMBALANCE_TRADING
    assert details.smart_battery.settings.trading_algorithm is expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("summary_extra", "activity", "connection", "congestion"),
    [
        (
            {"activityStatus": "CHARGING", "status": "CONNECTED", "gridCongestionStatus": "NOT_ENROLLED"},
            SmartBatteryActivityStatus.CHARGING,
            SmartBatteryConnectionStatus.CONNECTED,
            SmartBatteryGridCongestionStatus.NOT_ENROLLED,
        ),
        (
            {"activityStatus": "standby", "status": "connected", "gridCongestionStatus": "active"},
            SmartBatteryActivityStatus.STANDBY,
            SmartBatteryConnectionStatus.CONNECTED,
            SmartBatteryGridCongestionStatus.ACTIVE,
        ),
        (
            {"activityStatus": "HIBERNATING", "status": "OFFLINE", "gridCongestionStatus": "PAUSED"},
            SmartBatteryActivityStatus.UNKNOWN,
            SmartBatteryConnectionStatus.OFFLINE,
            SmartBatteryGridCongestionStatus.UNKNOWN,
        ),
        (
            {"activityStatus": "standby", "status": "offline", "gridCongestionStatus": "enrolled"},
            SmartBatteryActivityStatus.STANDBY,
            SmartBatteryConnectionStatus.OFFLINE,
            SmartBatteryGridCongestionStatus.ENROLLED,
        ),
        (
            {"activityStatus": "HIBERNATING", "status": "NOT_CONNECTED", "gridCongestionStatus": "PAUSED"},
            SmartBatteryActivityStatus.UNKNOWN,
            SmartBatteryConnectionStatus.UNKNOWN,
            SmartBatteryGridCongestionStatus.UNKNOWN,
        ),
        (
            {"activityStatus": 1, "status": {"state": "CONNECTED"}, "gridCongestionStatus": 0},
            SmartBatteryActivityStatus.UNKNOWN,
            SmartBatteryConnectionStatus.UNKNOWN,
            SmartBatteryGridCongestionStatus.UNKNOWN,
        ),
        (
            {"activityStatus": "UNKNOWN", "status": "UNKNOWN", "gridCongestionStatus": "UNKNOWN"},
            SmartBatteryActivityStatus.UNKNOWN,
            SmartBatteryConnectionStatus.UNKNOWN,
            SmartBatteryGridCongestionStatus.UNKNOWN,
        ),
        (
            {"activityStatus": None, "status": "NO_RECENT_DATA", "gridCongestionStatus": "NOT_ENROLLED"},
            None,
            SmartBatteryConnectionStatus.NO_RECENT_DATA,
            SmartBatteryGridCongestionStatus.NOT_ENROLLED,
        ),
        (
            {"activityStatus": "standby", "status": "no_recent_data", "gridCongestionStatus": "not_enrolled"},
            SmartBatteryActivityStatus.STANDBY,
            SmartBatteryConnectionStatus.NO_RECENT_DATA,
            SmartBatteryGridCongestionStatus.NOT_ENROLLED,
        ),
        ({"activityStatus": None, "status": None, "gridCongestionStatus": None}, None, None, None),
        ({"activityStatus": "", "status": "", "gridCongestionStatus": ""}, None, None, None),
        ({}, None, None, None),
    ],
    ids=[
        "known",
        "lowercase",
        "offline-mixed-statuses",
        "offline-lowercase",
        "unrecognised",
        "wrong-type",
        "explicit-unknown",
        "no-recent-data",
        "no-recent-data-lowercase",
        "null",
        "empty",
        "absent",
    ],
)
async def test_smart_battery_details_activity_connection_and_congestion_status(
    aresponses, summary_extra, activity, connection, congestion
):
    """Keep explicit UNKNOWN distinct from null, empty and absent optional status values."""
    aresponses.add(
        SIMPLE_DATA_URL,
        "/",
        "POST",
        aresponses.Response(
            text=_details_response({}, summary_extra),
            status=200,
            headers={"Content-Type": "application/json"},
        ),
    )

    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        details = await api.smart_battery_details("device_id")
        await api.close()

    assert details is not None
    assert details.smart_battery_summary.activity_status is activity
    assert details.smart_battery_summary.connection_status is connection
    assert details.smart_battery_summary.grid_congestion_status is congestion


@pytest.mark.asyncio
async def test_smart_battery_details_requests_status_fields(aresponses) -> None:
    """The outgoing query selects the three status fields on smartBatterySummary."""
    requests: list[dict[str, Any]] = []

    async def handler(request: Any) -> Any:
        requests.append(await request.json())
        return aresponses.Response(
            text=_details_response({}),
            status=200,
            headers={"Content-Type": "application/json"},
        )

    aresponses.add(SIMPLE_DATA_URL, "/", "POST", handler)

    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        await api.smart_battery_details("device_id")
        await api.close()

    query = requests[0]["query"]
    start = query.index("{", query.index("smartBatterySummary("))
    depth = 0
    summary_selection = ""
    for position in range(start, len(query)):
        depth += (query[position] == "{") - (query[position] == "}")
        if depth == 0:
            summary_selection = query[start + 1 : position]
            break
    for field_name in ("activityStatus", "gridCongestionStatus", "status"):
        assert field_name in summary_selection.split(), field_name


@pytest.mark.asyncio
async def test_smart_battery_graphql_field_validation_error_keeps_request_contract(aresponses) -> None:
    """A mocked field-validation error raises the existing request exception without retrying."""
    requests: list[dict[str, Any]] = []

    async def handler(request: Any) -> Any:
        requests.append(await request.json())
        return aresponses.Response(
            text=json.dumps(
                {
                    "data": None,
                    "errors": [
                        {
                            "message": "Graphql validation error",
                            "path": ["smartBatterySummary", "gridCongestionStatus"],
                        }
                    ],
                }
            ),
            status=200,
            headers={"Content-Type": "application/json"},
        )

    aresponses.add(SIMPLE_DATA_URL, "/", "POST", handler)

    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        query = FrankEnergieQuery(
            """
            query SmartBattery($deviceId: String!) {
                smartBatterySummary(deviceId: $deviceId) {
                    gridCongestionStatus
                }
            }
            """,
            "SmartBattery",
            {"deviceId": "synthetic-device"},
        )
        with pytest.raises(FrankEnergieException, match="Request failed: Graphql validation error"):
            await api._query(query)
        await api.close()

    assert len(requests) == 1
    assert requests[0]["operationName"] == "SmartBattery"
    assert requests[0]["variables"] == {"deviceId": "synthetic-device"}


_UUID_SHAPED = "123e4567-e89b-12d3-a456-426614174000"
_ACCOUNT_SHAPED = "NL00TEST0000000000"


@pytest.mark.parametrize(
    "raw",
    [
        1,
        3.5,
        True,
        ["CHARGING"],
        {"state": "CHARGING"},
        "  secret  ",
        "two words",
        "line\nbreak",
        "x" * 65,
        "ÄÖÜ",
        "token;drop",
        _UUID_SHAPED,
        _ACCOUNT_SHAPED,
        "REGRESSION_TOKEN",
        "GRID-FEEDING",
    ],
    ids=[
        "int",
        "float",
        "bool",
        "list",
        "dict",
        "padded",
        "words",
        "newline",
        "too-long",
        "non-ascii",
        "punctuation",
        "uuid",
        "account",
        "unknown-word",
        "hyphenated",
    ],
)
def test_lenient_enum_never_logs_values_outside_the_status_vocabulary(caplog, monkeypatch, raw) -> None:
    """Identifier-shaped, free-text and wrong-type values map to UNKNOWN without being logged."""
    from python_frank_energie import models
    from python_frank_energie.models import _lenient_enum

    monkeypatch.setattr(models, "_LOGGED_IGNORED_STATUS_CATEGORIES", set())
    with caplog.at_level(logging.DEBUG):
        member = _lenient_enum(SmartBatteryActivityStatus, raw)

    messages = [record.getMessage() for record in caplog.records]
    assert member is SmartBatteryActivityStatus.UNKNOWN
    assert messages, "the ignored value should leave a trace"
    assert all(str(raw) not in message and repr(raw) not in message for message in messages)
    assert any("SmartBatteryActivityStatus" in message for message in messages)  # the enum is named


def test_lenient_enum_reports_a_redacted_category_once(caplog, monkeypatch) -> None:
    """The redacted warning is not repeated on every poll, and not per distinct value."""
    from python_frank_energie import models
    from python_frank_energie.models import _lenient_enum

    monkeypatch.setattr(models, "_LOGGED_IGNORED_STATUS_CATEGORIES", set())
    with caplog.at_level(logging.WARNING):
        for raw in (_UUID_SHAPED, _ACCOUNT_SHAPED, "NOT-A-STATUS"):
            assert _lenient_enum(SmartBatteryConnectionStatus, raw) is SmartBatteryConnectionStatus.UNKNOWN

    assert caplog.text.count("Ignoring unexpected SmartBatteryConnectionStatus value <redacted>") == 1


@pytest.mark.parametrize("token", ["CHARGE_SOLAR_FULL", "NOT_CONNECTED", "disconnected"])
def test_lenient_enum_logs_an_unknown_status_vocabulary_token_once(caplog, monkeypatch, token) -> None:
    """An unknown value made only of status words is still reported once, so it can be added."""
    from python_frank_energie import domain
    from python_frank_energie.models import _lenient_enum

    monkeypatch.setattr(domain, "_warned_unknown_enum_values", set())
    with caplog.at_level(logging.WARNING):
        for _ in range(3):
            assert _lenient_enum(SmartBatteryGridCongestionStatus, token) is SmartBatteryGridCongestionStatus.UNKNOWN

    assert caplog.text.count(f"Unknown SmartBatteryGridCongestionStatus encountered: {token}") == 1


@pytest.mark.parametrize("raw", ["charging", "CHARGING", "Charging"])
def test_lenient_enum_matches_known_values_case_insensitively(caplog, raw) -> None:
    """A known value maps to its member without going through the warning path."""
    from python_frank_energie.models import _lenient_enum

    with caplog.at_level(logging.DEBUG):
        member = _lenient_enum(SmartBatteryActivityStatus, raw)

    assert member is SmartBatteryActivityStatus.CHARGING
    assert caplog.records == []


def test_lenient_enum_without_unknown_member_does_not_raise() -> None:
    """An enum with no UNKNOWN member yields None for unknown input instead of raising."""
    from enum import StrEnum

    from python_frank_energie.models import _lenient_enum

    class Plain(StrEnum):
        ON = "ON"

    assert _lenient_enum(Plain, "ON") is Plain.ON
    assert _lenient_enum(Plain, "OFF") is None  # not a status word
    assert _lenient_enum(Plain, "IDLE") is None  # a status word: the enum raises ValueError
    assert _lenient_enum(Plain, ["ON"]) is None


@pytest.mark.parametrize("raw", [None, ""])
def test_lenient_enum_treats_null_and_empty_as_no_value(raw) -> None:
    """Null and empty strings are "nothing sent", not UNKNOWN."""
    from python_frank_energie.models import _lenient_enum

    assert _lenient_enum(SmartBatteryActivityStatus, raw) is None


@pytest.mark.asyncio
async def test_smart_battery_settings_are_per_device(aresponses):
    """Each device gets its own options: requests carry their own deviceId and
    two batteries with different options never share them."""
    responses = {
        "battery_t2": {
            "batteryMode": {
                "current": "SELF_CONSUMPTION_MIX",
                "updatable": True,
                "options": [
                    {"code": "IMBALANCE_TRADING", "selectable": True},
                    {"code": "SELF_CONSUMPTION_MIX", "selectable": True},
                ],
            },
        },
        "battery_t1": {
            "batteryMode": {
                "current": "TRADING",
                "updatable": True,
                "options": [
                    {"code": "TRADING", "selectable": True},
                    {"code": "SELF_CONSUMPTION", "selectable": True},
                ],
            },
        },
    }

    async def handler(request):
        device_id = (await request.json())["variables"]["deviceId"]
        return aresponses.Response(
            text=json.dumps({"data": {"smartBatterySettings": responses[device_id]}}),
            status=200,
            headers={"Content-Type": "application/json"},
        )

    aresponses.add(SIMPLE_DATA_URL, "/", "POST", handler)
    aresponses.add(SIMPLE_DATA_URL, "/", "POST", handler)

    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        t2 = await api.smart_battery_settings("battery_t2")
        t1 = await api.smart_battery_settings("battery_t1")
        await api.close()

    assert t2 is not None
    assert t2.battery_mode is not None
    assert t1 is not None
    assert t1.battery_mode is not None
    assert [option.code for option in t2.battery_mode.options] == [
        SmartBatteryMode.IMBALANCE_TRADING,
        SmartBatteryMode.SELF_CONSUMPTION_MIX,
    ]
    assert [option.code for option in t1.battery_mode.options] == [
        SmartBatteryMode.TRADING,
        SmartBatteryMode.SELF_CONSUMPTION,
    ]


@pytest.mark.parametrize(
    ("raw_status", "expected_status", "diagnostic"),
    [
        ("CHARGE_INTRADAY", SmartBatteryStatus.CHARGE_INTRADAY, None),
        ("charge_intraday", SmartBatteryStatus.CHARGE_INTRADAY, None),
        ("UNKNOWN", SmartBatteryStatus.UNKNOWN, "UNKNOWN"),
        ("CHARGING", SmartBatteryStatus.UNKNOWN, "CHARGING"),
        ("CHARGE_SOLAR", SmartBatteryStatus.UNKNOWN, "CHARGE_SOLAR"),
        ("", SmartBatteryStatus.UNKNOWN, "<empty>"),
        (None, SmartBatteryStatus.UNKNOWN, "<null>"),
        ({"deviceId": "sensitive-device-12345"}, SmartBatteryStatus.UNKNOWN, "<invalid-type>"),
        ("STATUS_ACCOUNT_SECRET123", SmartBatteryStatus.UNKNOWN, "<redacted>"),
        ("STATUS_ACCOUNT_SECRET", SmartBatteryStatus.UNKNOWN, "<redacted>"),
    ],
)
def test_smart_battery_summary_status_diagnostics(
    raw_status: object,
    expected_status: SmartBatteryStatus,
    diagnostic: str | None,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Log only safe original status tokens once, before enum fallback."""
    from python_frank_energie import models

    monkeypatch.setattr(models, "_LOGGED_BATTERY_STATUS_DIAGNOSTICS", set())
    payload = {
        "lastKnownStateOfCharge": 62,
        "lastKnownStatus": raw_status,
        "lastUpdate": "2026-11-23T10:38:25Z",
        "totalResult": 1.0,
        "deviceId": "sensitive-device-12345",
    }
    with caplog.at_level(logging.WARNING, logger="python_frank_energie.models"):
        summary = SmartBatterySummary.from_dict(payload)
        repeated_summary = SmartBatterySummary.from_dict(payload)

    assert summary.last_known_status is expected_status
    assert repeated_summary.last_known_status is expected_status
    assert summary.last_update == datetime(2026, 11, 23, 10, 38, 25, tzinfo=UTC)
    messages = [
        record.getMessage()
        for record in caplog.records
        if "SmartBatterySummary raw lastKnownStatus before enum conversion:" in record.getMessage()
    ]
    expected_messages = (
        [f"SmartBatterySummary raw lastKnownStatus before enum conversion: {diagnostic}"]
        if diagnostic is not None
        else []
    )
    assert messages == expected_messages
    assert "sensitive-device-12345" not in caplog.text
    assert "STATUS_ACCOUNT_SECRET123" not in caplog.text
    assert "STATUS_ACCOUNT_SECRET" not in caplog.text


def test_smart_battery_summary_missing_status_diagnostic(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Distinguish an absent status field from an explicit API null."""
    from python_frank_energie import models

    monkeypatch.setattr(models, "_LOGGED_BATTERY_STATUS_DIAGNOSTICS", set())
    payload = {
        "lastKnownStateOfCharge": 62,
        "lastUpdate": "2026-11-23T10:38:25Z",
        "totalResult": 1.0,
    }
    with caplog.at_level(logging.WARNING, logger="python_frank_energie.models"):
        summary = SmartBatterySummary.from_dict(payload)

    assert summary.last_known_status is SmartBatteryStatus.UNKNOWN
    assert "SmartBatterySummary raw lastKnownStatus before enum conversion: <missing>" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("failure", "reason"),
    [
        (NetworkError("Frank Energie API timeout"), "request_timeout"),
        (NetworkError("Frank Energie GraphQL timeout during operation [SmartBattery]"), "request_timeout"),
        (NetworkError("Frank Energie GraphQL timeout during operation [RenewToken]"), "request_timeout"),
        (TimeoutError("private-account-marker"), "request_timeout"),
        (NetworkError("private-account-marker"), "network_error"),
        (RateLimitException("private-account-marker"), "rate_limited"),
        (AuthException("private-account-marker"), "authentication_error"),
        (AuthRequiredException("private-account-marker"), "authentication_error"),
        (RequestException("private-account-marker"), "request_error"),
        (RuntimeError("private-account-marker"), "unexpected_error"),
        (SmartBatteryNotFoundException("private-account-marker"), "not_found"),
    ],
)
async def test_smart_battery_details_failure_diagnostic(
    failure: Exception,
    reason: str,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep request failures distinct from enum UNKNOWN without logging private data."""
    from python_frank_energie import frank_energie

    monkeypatch.setattr(frank_energie, "_SMART_BATTERY_DETAIL_REPORTED_FAILURES", set())
    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        with (
            patch.object(api, "_query", side_effect=failure),
            caplog.at_level(logging.WARNING, logger="python_frank_energie.frank_energie"),
        ):
            assert await api.smart_battery_details("private-device-marker") is None
            assert await api.smart_battery_details("private-device-marker") is None

    messages = [
        record.getMessage()
        for record in caplog.records
        if record.getMessage().startswith("SmartBattery details unavailable (")
    ]
    assert messages == [f"SmartBattery details unavailable ({reason}); no status was parsed"]
    assert "private-device-marker" not in caplog.text
    assert "private-account-marker" not in caplog.text
    assert "Frank Energie API timeout" not in caplog.text
    assert "SmartBatterySummary raw lastKnownStatus" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("response", "reason", "raises"),
    [
        (None, "empty_response", False),
        ({}, "empty_response", False),
        ({"data": None}, "invalid_data", False),
        ({"data": {"smartBattery": None, "smartBatterySummary": {}}}, "invalid_battery", True),
        ({"data": {"smartBattery": {"id": "private-device-marker"}}}, "invalid_summary", True),
        (
            {
                "data": {
                    "smartBattery": {"id": "private-device-marker"},
                    "smartBatterySummary": {"lastUpdate": "invalid-timestamp", "lastKnownStatus": "IDLE_INTRADAY"},
                }
            },
            "parse_error",
            False,
        ),
    ],
)
async def test_smart_battery_details_missing_summary_diagnostics(
    response: object,
    reason: str,
    raises: bool,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Classify absent or invalid data without changing existing return or raise contracts."""
    from python_frank_energie import frank_energie

    monkeypatch.setattr(frank_energie, "_SMART_BATTERY_DETAIL_REPORTED_FAILURES", set())
    async with aiohttp.ClientSession() as session:
        api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
        with (
            patch.object(api, "_query", return_value=response),
            caplog.at_level(logging.WARNING, logger="python_frank_energie.frank_energie"),
        ):
            if raises:
                with pytest.raises(FrankEnergieException, match="Incomplete response data"):
                    await api.smart_battery_details("private-device-marker")
            else:
                assert await api.smart_battery_details("private-device-marker") is None

    assert f"SmartBattery details unavailable ({reason}); no status was parsed" in caplog.text
    assert "private-device-marker" not in caplog.text
    assert "invalid-timestamp" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("raw_status", "expected_value"),
    [("IDLE_INTRADAY", "idle_intraday"), ("UNKNOWN", "unknown")],
)
async def test_smart_battery_details_valid_response_is_not_a_transport_failure(
    raw_status: str,
    expected_value: str,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Distinguish a successfully parsed status, including API UNKNOWN, from an unavailable summary."""
    from python_frank_energie import frank_energie

    monkeypatch.setattr(frank_energie, "_SMART_BATTERY_DETAIL_REPORTED_FAILURES", set())
    response = json.loads(_details_response({"tradingAlgorithm": "T3"}))
    response["data"]["smartBatterySummary"]["lastKnownStatus"] = raw_status
    with caplog.at_level(logging.DEBUG, logger="python_frank_energie.frank_energie"):
        async with aiohttp.ClientSession() as session:
            api = FrankEnergie(session, auth_token="a", refresh_token="b")  # noqa: S106
            with patch.object(api, "_query", return_value=response):
                details = await api.smart_battery_details("private-device-marker")

    assert details is not None
    assert details.smart_battery_summary.last_known_status.value == expected_value
    assert f"SmartBattery details parsed (status={expected_value})" in caplog.text
    assert "SmartBattery details unavailable" not in caplog.text
    assert "private-device-marker" not in caplog.text
