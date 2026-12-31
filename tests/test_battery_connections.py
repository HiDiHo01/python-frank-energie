"""Exercise the APK-observed connection documents and no-replay transport offline."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import urlsplit

import aiohttp
import pytest

from python_frank_energie import (
    FrankEnergie,
    RateLimitException,
    RequestException,
    SmartBatteryConnectionUrls,
    SmartBatteryConnectRequest,
    SmartBatteryConnectRequestDevice,
)
from python_frank_energie.exceptions import AuthException, AuthRequiredException, FrankEnergieException, NetworkError

if TYPE_CHECKING:
    from aresponses import ResponsesMockServer

START = "smartBatteryStartConnectingBattery"
REQUESTS = "smartBatteryConnectRequests"
DEVICES = "smartBatteryConnectRequestDevices"
URLS = {
    "loginUrl": "https://example.invalid/login?marker=private-marker%2F",
    "redirectUrl": "https://example.invalid/callback",
}
REQUEST = {"id": "request-private-marker", "brand": "example-brand", "error": None, "status": "future-status"}
DEVICE = {"deviceId": "device-private-marker", "title": "Example battery", "subtitle": None}
CASES = [
    (
        "smart_battery_start_connecting_battery",
        ("example-provider",),
        START,
        URLS,
        "query SmartBatteryStartConnectingBattery($provider: String!) { smartBatteryStartConnectingBattery(provider: $provider) { loginUrl redirectUrl } }",
        {"provider": "example-provider"},
    ),
    (
        "smart_battery_get_connect_requests",
        (),
        REQUESTS,
        [REQUEST, {**REQUEST, "id": "other-request", "error": "private-marker", "status": None}],
        "query SmartBatteryGetConnectRequests { smartBatteryConnectRequests { brand error id status } }",
        {},
    ),
    (
        "smart_battery_get_connect_request_devices",
        ("session-private-marker",),
        DEVICES,
        [DEVICE, {**DEVICE, "deviceId": "other-device", "title": None}],
        "query SmartBatteryGetConnectRequestDevices($sessionId: String!) { smartBatteryConnectRequestDevices(sessionId: $sessionId) { deviceId subtitle title } }",
        {"sessionId": "session-private-marker"},
    ),
]


@pytest.mark.parametrize(("method", "args", "root", "record", "document", "variables"), CASES)
async def test_exact_documents(method, args, root, record, document, variables):
    """Use exactly the observed variable names and selections, without extra requests."""
    client = FrankEnergie(auth_token="synthetic-token")
    with patch.object(client, "_query", return_value={"data": {root: record}}) as send:
        result = await getattr(client, method)(*args)
    send.assert_awaited_once()
    query = send.await_args.args[0]
    assert query.operation_name == document.split("(")[0].split(" {")[0].split()[1]
    assert " ".join(query.query.split()) == document
    assert query.variables == variables
    assert "private-marker" not in repr(result)
    if root == START:
        assert result == SmartBatteryConnectionUrls(URLS["loginUrl"], URLS["redirectUrl"])
    elif root == REQUESTS:
        assert result == [
            SmartBatteryConnectRequest(REQUEST["id"], REQUEST["brand"], None, "future-status"),
            SmartBatteryConnectRequest("other-request", REQUEST["brand"], "private-marker", None),
        ]
    else:
        assert result == [
            SmartBatteryConnectRequestDevice(DEVICE["deviceId"], DEVICE["title"], None),
            SmartBatteryConnectRequestDevice("other-device", None, None),
        ]


@pytest.mark.parametrize(("method", "args", "root", "record"), [case[:4] for case in CASES])
@pytest.mark.parametrize(
    "kind", ["null", "missing", "errors", "bad-root", "missing-key", "wrong-field", "null-data", "bad-error"]
)
async def test_envelopes(method, args, root, record, kind):
    """Keep valid nulls distinct from malformed or partially failed responses."""
    item = record if root == START else record[0]
    invalid_item = {**item}
    invalid_item.pop(next(iter(item)))
    bad_field = {**item, next(iter(item)): 42}
    responses = {
        "null": {"data": {root: None}},
        "missing": {"data": {}},
        "errors": {"data": {root: record}, "errors": [{"message": "private-marker"}]},
        "bad-root": {"data": {root: 42}},
        "missing-key": {"data": {root: invalid_item if root == START else [invalid_item]}},
        "wrong-field": {"data": {root: bad_field if root == START else [bad_field]}},
        "null-data": {"data": None},
        "bad-error": {"data": {root: record}, "errors": None},
    }
    client = FrankEnergie(auth_token="synthetic-token")
    invoke = getattr(client, method)
    with patch.object(client, "_query", return_value=responses[kind]):
        if kind == "null":
            assert await invoke(*args) is None
        else:
            with pytest.raises(RequestException) as raised:
                await invoke(*args)
            assert "private-marker" not in str(raised.value)


@pytest.mark.parametrize(
    ("method", "args", "root"), [(CASES[1][0], (), REQUESTS), (CASES[2][0], ("session",), DEVICES)]
)
async def test_empty_lists(method, args, root):
    """An explicit empty list does not mean an unavailable response."""
    client = FrankEnergie(auth_token="synthetic-token")
    with patch.object(client, "_query", return_value={"data": {root: []}}):
        assert await getattr(client, method)(*args) == []


@pytest.mark.parametrize(
    "url",
    [
        "http://example.invalid",
        "javascript:alert(1)",
        "https://",
        "https://name:password@example.invalid",
        "https://example.invalid:bad",
        "https://example.invalid:0",
        "https://example.invalid/%zz",
        "https://example.invalid/%",
        "https://example.invalid/%a",
        "https://example.invalid/white space",
        "https://example.invalid\\evil.invalid",
        "https://example.invalid/\x01",
        "https://[",
        None,
        "",
    ],
)
def test_unsafe_urls(url):
    """Reject non-HTTPS/invalid URLs without exposing the original value."""
    with pytest.raises(RequestException) as raised:
        SmartBatteryConnectionUrls.from_response({"data": {START: {**URLS, "loginUrl": url}}})
    assert "password" not in str(raised.value)


@pytest.mark.parametrize(("method", "args"), [case[:2] for case in CASES])
async def test_authentication_and_cancellation(method, args):
    """Missing credentials stop requests; cancellation is never caught or replayed."""
    client = FrankEnergie()
    invoke = getattr(client, method)
    with patch.object(client, "_query", new_callable=AsyncMock) as send, pytest.raises(AuthRequiredException):
        await invoke(*args)
    send.assert_not_awaited()
    authenticated = FrankEnergie(auth_token="synthetic-token")
    invoke = getattr(authenticated, method)
    with (
        patch.object(authenticated, "_query", side_effect=asyncio.CancelledError) as send,
        pytest.raises(asyncio.CancelledError),
    ):
        await invoke(*args)
    send.assert_awaited_once()


@pytest.mark.parametrize("method", [CASES[0][0], CASES[2][0]])
@pytest.mark.parametrize("value", [None, "", "  ", " leading", 42, False])
async def test_invalid_input(method, value):
    """Reject missing and malformed inputs before any network request."""
    client = FrankEnergie(auth_token="synthetic-token")
    invoke = getattr(client, method)
    with patch.object(client, "_query", new_callable=AsyncMock) as send, pytest.raises(ValueError):
        await invoke(value)
    send.assert_not_awaited()


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (401, AuthRequiredException),
        (403, AuthException),
        (429, RateLimitException),
        (500, FrankEnergieException),
        (503, FrankEnergieException),
        (307, RequestException),
    ],
)
async def test_initiation_http_failure_at_most_once(status, error, aresponses: ResponsesMockServer, caplog):
    """The real transport must not follow redirects or replay failed initiation."""
    aresponses.add(
        urlsplit(FrankEnergie.DATA_URL).netloc,
        "/",
        "POST",
        aresponses.Response(
            status=status,
            text="private-marker",
            headers={"Location": "https://example.invalid/private-marker", "Retry-After": "5"},
        ),
    )
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        with caplog.at_level(logging.DEBUG, logger="python_frank_energie"), pytest.raises(error) as raised:
            await client.smart_battery_start_connecting_battery("private-marker")
        assert client._last_query is None
        assert client._last_variables is None
    assert "private-marker" not in str(raised.value)
    assert "private-marker" not in caplog.text
    aresponses.assert_plan_strictly_followed()


@pytest.mark.parametrize(
    ("message", "error"),
    [
        ("user-error:auth-required", AuthRequiredException),
        ("Too Many Requests", RateLimitException),
        ("private-marker", RequestException),
        ("timeout of 60000ms exceeded", NetworkError),
    ],
)
async def test_initiation_graphql_failure_at_most_once(message, error, aresponses: ResponsesMockServer, caplog):
    """Do not return URLs from an errored partial response or retry its action."""
    response = {"data": {START: URLS}, "errors": [{"message": message}]}
    aresponses.add(
        urlsplit(FrankEnergie.DATA_URL).netloc,
        "/",
        "POST",
        aresponses.Response(text=json.dumps(response), headers={"Content-Type": "application/json"}),
    )
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        with caplog.at_level(logging.DEBUG, logger="python_frank_energie"), pytest.raises(error) as raised:
            await client.smart_battery_start_connecting_battery("synthetic-provider")
    assert "private-marker" not in str(raised.value)
    assert "private-marker" not in caplog.text
    aresponses.assert_plan_strictly_followed()


async def test_session_isolation(aresponses: ResponsesMockServer, caplog):
    """Bind every candidate lookup to its exact session and never retain its ID."""

    async def reply(request):
        payload = await request.json()
        session_id = payload["variables"]["sessionId"]
        return aresponses.Response(
            text=json.dumps({"data": {DEVICES: [{**DEVICE, "deviceId": session_id}]}}),
            headers={"Content-Type": "application/json"},
        )

    for _ in range(2):
        aresponses.add(urlsplit(FrankEnergie.DATA_URL).netloc, "/", "POST", reply)
    async with aiohttp.ClientSession() as session:
        client = FrankEnergie(session, auth_token="synthetic-token")
        with caplog.at_level(logging.DEBUG, logger="python_frank_energie"):
            first = await client.smart_battery_get_connect_request_devices("private-marker-one")
            second = await client.smart_battery_get_connect_request_devices("private-marker-two")
        assert first[0].device_id == "private-marker-one"
        assert second[0].device_id == "private-marker-two"
        assert client._last_query is None
        assert client._last_variables is None
    assert "private-marker" not in caplog.text
    aresponses.assert_plan_strictly_followed()


@pytest.mark.parametrize("error", [TimeoutError, aiohttp.ClientError, asyncio.CancelledError])
async def test_ambiguous_transport_failure_no_replay(error):
    """A failure after submission releases the response without replaying the POST."""
    session = MagicMock(spec=aiohttp.ClientSession)
    response = MagicMock(spec=aiohttp.ClientResponse)
    session.post.return_value.__aenter__.return_value = response
    response.status = 200
    response.json = AsyncMock(side_effect=error("private-marker"))
    client = FrankEnergie(session, auth_token="synthetic-token")
    expected = asyncio.CancelledError if error is asyncio.CancelledError else NetworkError
    with pytest.raises(expected):
        await client.smart_battery_start_connecting_battery("private-marker")
    session.post.assert_called_once()
    session.post.return_value.__aexit__.assert_awaited_once()
    assert session.post.call_args.kwargs["allow_redirects"] is False
    await client.close()
    session.close.assert_not_called()
