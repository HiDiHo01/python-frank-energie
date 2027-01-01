"""Exercise the explicit selected-PV read with synthetic, private-safe data."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, cast
from unittest.mock import AsyncMock, patch
from urllib.parse import urlsplit

import aiohttp
import pytest

from python_frank_energie import (
    FrankEnergie,
    RateLimitException,
    RequestException,
    SmartFeedInNotEnabledException,
    SmartPvSystemDetails,
)
from python_frank_energie.domain import SmartPvOnboardingStatus, SmartPvSteeringStatus
from python_frank_energie.exceptions import AuthRequiredException, NetworkError
from python_frank_energie.models import SmartPvSystem

if TYPE_CHECKING:
    from aiohttp.web import Request, Response
    from aresponses import ResponsesMockServer

_ROOT = "smartPvSystem"
_DOCUMENT = """query SmartPvSystem2($deviceId: String!) {
  smartPvSystem(deviceId: $deviceId) {
    brand canEditPanelGroups connectionEAN createdAt deletedAt displayName
    externalReference id installationDate inverterSerialNumbers model onboardingStatus
    provider steeringStatus updatedAt SmartPvSystemPanelGroups {
      id position azimuth tilt capacityKwp annualKwh panelCount installationDate
    }
  }
}"""


def _panel(identifier: str = "panel-a") -> dict[str, object]:
    """Return a complete synthetic panel record."""
    return {
        "id": identifier,
        "position": 0,
        "azimuth": 180,
        "tilt": 0,
        "capacityKwp": 0,
        "annualKwh": None,
        "panelCount": 0,
        "installationDate": "2026-02-02T10:00:00+02:00",
    }


def _record(identifier: str = "pv-private-a") -> dict[str, object]:
    """Return a synthetic full detail record; identity markers are not real values."""
    return {
        "brand": "example",
        "canEditPanelGroups": False,
        "connectionEAN": "private-marker-ean",
        "createdAt": "2026-01-01T10:00:00+02:00",
        "deletedAt": None,
        "displayName": None,
        "externalReference": "private-marker-ref",
        "id": identifier,
        "installationDate": "2026-01-02",
        "inverterSerialNumbers": None,
        "model": None,
        "onboardingStatus": "COMPLETED",
        "provider": "example-provider",
        "steeringStatus": "ACTIVE",
        "updatedAt": "2026-02-01T12:00:00Z",
        "SmartPvSystemPanelGroups": [_panel(), _panel("panel-b")],
    }


async def test_exact_document_and_two_device_isolation() -> None:
    """Send the exact APK selection to each chosen device, never another root."""
    client = FrankEnergie(auth_token="synthetic-token")
    with patch.object(
        client, "_query", side_effect=[{"data": {_ROOT: _record()}}, {"data": {_ROOT: _record("pv-b")}}]
    ) as send:
        first = await client.smart_pv_system_details("pv-private-a")
        second = await client.smart_pv_system_details("pv-b")
    assert send.await_count == 2
    for call, identifier in zip(send.await_args_list, ["pv-private-a", "pv-b"], strict=True):
        query = call.args[0]
        assert query.operation_name == "SmartPvSystem2"
        assert " ".join(query.query.split()) == " ".join(_DOCUMENT.split())
        assert query.variables == {"deviceId": identifier}
    assert isinstance(first, SmartPvSystemDetails)
    assert second is not None
    assert first.id == "pv-private-a"
    assert second.id == "pv-b"
    assert first.can_edit_panel_groups is False
    assert first.installation_date == datetime(2026, 1, 2, tzinfo=UTC)
    assert first.created_at == datetime(2026, 1, 1, 8, tzinfo=UTC)
    assert first.inverter_serial_numbers is None
    assert [g.id for g in first.panel_groups] == ["panel-a", "panel-b"]
    assert first.panel_groups[0].installation_date == datetime(2026, 2, 2, 8, tzinfo=UTC)
    assert first.panel_groups[0].capacity_kwp == 0
    assert first.panel_groups[0].annual_kwh is None
    assert "private-marker" not in repr(first)
    assert "pv-private-a" not in repr(first)


@pytest.mark.parametrize("flag", [True, False, None])
def test_nullable_values(flag: bool | None) -> None:
    """Preserve nullable capability, nullable installation and explicit empty serial list."""
    response = {
        "data": {
            _ROOT: {**_record(), "canEditPanelGroups": flag, "installationDate": None, "inverterSerialNumbers": []}
        }
    }
    details = SmartPvSystemDetails.from_response(response, device_id="pv-private-a")
    assert details is not None
    assert details.can_edit_panel_groups is flag
    assert details.installation_date is None
    assert details.inverter_serial_numbers == []


def test_unknown_status_is_private(caplog: pytest.LogCaptureFixture) -> None:
    """Unknown status fallback must not log arbitrary provider values."""
    response = {
        "data": {
            _ROOT: {**_record(), "steeringStatus": "private-marker-future", "onboardingStatus": "private-marker-other"}
        }
    }
    details = SmartPvSystemDetails.from_response(response, device_id="pv-private-a")
    assert details is not None
    assert details.steering_status == SmartPvSteeringStatus.UNKNOWN
    assert details.onboarding_status == SmartPvOnboardingStatus.UNKNOWN
    assert "private-marker" not in caplog.text


@pytest.mark.parametrize(
    "response",
    [
        None,
        {},
        {"data": {}},
        {"data": None},
        {"data": {_ROOT: []}},
        {"data": {_ROOT: {}}},
        {"data": {_ROOT: None}, "errors": None},
        {"data": {_ROOT: None}, "errors": [{"message": "private-marker"}]},
    ],
)
def test_invalid_envelope(response: object) -> None:
    """Do not interpret invalid or partial responses as explicit null."""
    with pytest.raises(RequestException) as raised:
        SmartPvSystemDetails.from_response(response, device_id="pv-private-a")
    assert "private-marker" not in str(raised.value)


def test_explicit_null() -> None:
    """Return None only for a valid explicit null root."""
    assert SmartPvSystemDetails.from_response({"data": {_ROOT: None}, "errors": []}, device_id="pv-private-a") is None


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("id", "other-private-id"),
        ("id", 42),
        ("createdAt", None),
        ("updatedAt", "private-marker"),
        ("installationDate", "private-marker"),
        ("installationDate", 42),
        ("canEditPanelGroups", "false"),
        ("canEditPanelGroups", 1),
        ("inverterSerialNumbers", [42]),
        ("SmartPvSystemPanelGroups", [_panel(), _panel()]),
        ("SmartPvSystemPanelGroups", [{**_panel(), "capacityKwp": float("inf")}]),
        ("SmartPvSystemPanelGroups", [{**_panel(), "installationDate": "private-marker"}]),
        ("SmartPvSystemPanelGroups", [None]),
    ],
)
def test_invalid_records(key: str, value: object) -> None:
    """Reject incorrect identity, malformed selected fields and incomplete nested records."""
    response = {"data": {_ROOT: {**_record(), key: value}}}
    with pytest.raises(RequestException) as raised:
        SmartPvSystemDetails.from_response(response, device_id="pv-private-a")
    assert "private-marker" not in str(raised.value)
    assert "other-private-id" not in str(raised.value)


@pytest.mark.parametrize("key", ["id", "canEditPanelGroups", "installationDate", "SmartPvSystemPanelGroups"])
def test_missing_fields(key: str) -> None:
    """Distinguish missing selected fields from valid explicit null."""
    record = _record()
    del record[key]
    with pytest.raises(RequestException):
        SmartPvSystemDetails.from_response({"data": {_ROOT: record}}, device_id="pv-private-a")


@pytest.mark.parametrize("identifier", ["", " ", " pv-a", "pv-a ", None, 1])
async def test_invalid_input(identifier: object) -> None:
    """Reject invalid IDs without making a provider request."""
    client = FrankEnergie(auth_token="synthetic-token")
    with patch.object(client, "_query", new_callable=AsyncMock) as send, pytest.raises(ValueError):
        await client.smart_pv_system_details(cast("str", identifier))
    send.assert_not_awaited()


async def test_authentication_and_cancellation() -> None:
    """Authentication and cancellation remain distinct from missing PV data."""
    client = FrankEnergie()
    with patch.object(client, "_query", new_callable=AsyncMock) as send, pytest.raises(AuthRequiredException):
        await client.smart_pv_system_details("pv-a")
    send.assert_not_awaited()
    authenticated = FrankEnergie(auth_token="synthetic-token")
    with (
        patch.object(authenticated, "_query", side_effect=asyncio.CancelledError),
        pytest.raises(asyncio.CancelledError),
    ):
        await authenticated.smart_pv_system_details("pv-a")


@pytest.mark.parametrize(
    ("message", "error"),
    [
        ("private-marker failure", RequestException),
        ("user-error:smart-feed-in-not-enabled", SmartFeedInNotEnabledException),
        ("user-error:auth-required", AuthRequiredException),
        ("Too Many Requests", RateLimitException),
    ],
)
async def test_real_transport_errors(
    message: str, error: type[Exception], aresponses: ResponsesMockServer, caplog: pytest.LogCaptureFixture
) -> None:
    """The real shared transport retains typed, redacted failure behavior."""
    aresponses.add(
        urlsplit(FrankEnergie.DATA_URL).netloc,
        "/",
        "POST",
        aresponses.Response(
            text=json.dumps({"data": None, "errors": [{"message": message, "path": [_ROOT]}]}),
            headers={"Content-Type": "application/json", "Retry-After": "30"},
        ),
    )
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        with caplog.at_level(logging.DEBUG, logger="python_frank_energie"), pytest.raises(error) as raised:
            await client.smart_pv_system_details("pv-private-a")
        assert client._last_query is None
        assert client._last_variables is None
    assert "private-marker" not in caplog.text
    assert "pv-private-a" not in caplog.text
    assert "private-marker" not in str(raised.value)
    if isinstance(raised.value, RateLimitException):
        assert raised.value.retry_after == 30
    aresponses.assert_plan_strictly_followed()


@pytest.mark.parametrize("error", [NetworkError("synthetic timeout"), RateLimitException("synthetic throttle")])
async def test_typed_failure_propagates(error: Exception) -> None:
    """Failures must propagate rather than triggering fallback or extra requests."""
    client = FrankEnergie(auth_token="synthetic-token")
    with patch.object(client, "_query", side_effect=error) as send, pytest.raises(type(error)):
        await client.smart_pv_system_details("pv-a")
    send.assert_awaited_once()


async def test_real_transport_success(aresponses: ResponsesMockServer, caplog: pytest.LogCaptureFixture) -> None:
    """Return the matching device over real mocked HTTP without retaining request identifiers."""

    async def handler(request: Request) -> Response:
        payload = await request.json()
        assert payload["operationName"] == "SmartPvSystem2"
        assert payload["variables"] == {"deviceId": "pv-private-a"}
        assert " ".join(payload["query"].split()) == " ".join(_DOCUMENT.split())
        return aresponses.Response(
            text=json.dumps({"data": {_ROOT: _record()}}), headers={"Content-Type": "application/json"}
        )

    aresponses.add(urlsplit(FrankEnergie.DATA_URL).netloc, "/", "POST", handler)
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        with caplog.at_level(logging.DEBUG, logger="python_frank_energie"):
            detail = await client.smart_pv_system_details("pv-private-a")
        assert client._last_query is None
        assert client._last_variables is None
    assert detail is not None
    assert detail.id == "pv-private-a"
    assert "private-marker" not in caplog.text
    assert "pv-private-a" not in caplog.text
    aresponses.assert_plan_strictly_followed()


@pytest.mark.parametrize("body", ["private-marker invalid JSON", "[1]", "null"])
async def test_real_transport_invalid_response(
    body: str, aresponses: ResponsesMockServer, caplog: pytest.LogCaptureFixture
) -> None:
    """Reject non-object and non-JSON responses without exposing raw payloads."""
    aresponses.add(
        urlsplit(FrankEnergie.DATA_URL).netloc,
        "/",
        "POST",
        aresponses.Response(text=body, headers={"Content-Type": "application/json"}),
    )
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        with caplog.at_level(logging.DEBUG, logger="python_frank_energie"), pytest.raises(RequestException) as raised:
            await client.smart_pv_system_details("pv-private-a")
        assert client._last_query is None
        assert client._last_variables is None
    assert "private-marker" not in str(raised.value)
    assert "pv-private-a" not in caplog.text
    assert "private-marker" not in caplog.text
    aresponses.assert_plan_strictly_followed()


def test_shared_parser_failure_is_redacted() -> None:
    """Never expose an exception containing private data from the reused parser."""
    response = {"data": {_ROOT: _record()}}
    with (
        patch.object(SmartPvSystem, "from_dict", side_effect=ValueError("private-marker")),
        pytest.raises(RequestException) as raised,
    ):
        SmartPvSystemDetails.from_response(response, device_id="pv-private-a")
    assert "private-marker" not in str(raised.value)


@pytest.mark.parametrize("status", [307, 308])
async def test_selected_request_stays_at_configured_endpoint(
    status: int, aresponses: ResponsesMockServer, caplog: pytest.LogCaptureFixture
) -> None:
    """Never transfer the selected-device read to another endpoint."""
    unexpected = AsyncMock(
        return_value=aresponses.Response(
            text=json.dumps({"data": {_ROOT: _record()}}), headers={"Content-Type": "application/json"}
        )
    )

    async def alternate(request: Request) -> Response:
        return await unexpected(request)

    aresponses.add(
        urlsplit(FrankEnergie.DATA_URL).netloc,
        "/",
        "POST",
        aresponses.Response(status=status, headers={"Location": "https://example.invalid/"}),
    )
    aresponses.add("example.invalid", "/", "POST", alternate)
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        with (
            caplog.at_level(logging.DEBUG, logger="python_frank_energie"),
            pytest.raises(RequestException, match="Unexpected HTTP redirect"),
        ):
            await client.smart_pv_system_details("pv-private-a")
        assert client._last_query is None
        assert client._last_variables is None
    unexpected.assert_not_awaited()
    assert "pv-private-a" not in caplog.text


@pytest.mark.parametrize("field", ["position", "azimuth", "tilt", "annualKwh", "panelCount"])
@pytest.mark.parametrize("value", [1.5, "1.5"])
def test_fractional_integer_panel_fields_are_rejected(field: str, value: float | str) -> None:
    """Never truncate a fraction into valid integral panel metadata."""
    response = {"data": {_ROOT: {**_record(), "SmartPvSystemPanelGroups": [{**_panel(), field: value}]}}}
    with pytest.raises(RequestException, match=field):
        SmartPvSystemDetails.from_response(response, device_id="pv-private-a")
