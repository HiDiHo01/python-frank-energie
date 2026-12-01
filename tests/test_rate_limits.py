"""Test rate-limit classification, metadata, and request behavior."""

import asyncio
import copy
import logging
import pickle
from datetime import UTC, date, datetime, timedelta
from http import HTTPStatus
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
from multidict import CIMultiDict, CIMultiDictProxy

from python_frank_energie import FrankEnergie, RateLimitException, RequestException
from python_frank_energie._graphql_transport import parse_retry_after
from python_frank_energie.exceptions import (
    AuthException,
    AuthRequiredException,
    FrankEnergieException,
    NetworkError,
    RefreshTokenInvalidException,
    SmartBatteryNotFoundException,
)
from python_frank_energie.frank_energie import FrankEnergieQuery


@pytest.fixture
def rate_limit_payload() -> dict[str, object]:
    """Return the sanitized error object reported in issue 205."""
    return {
        "errors": [
            {
                "message": "Too Many Requests",
                "locations": [{"line": 2, "column": 3}],
                "path": ["invoices"],
            }
        ]
    }


def _create_client(payload: dict[str, object]) -> tuple[FrankEnergie, MagicMock, MagicMock]:
    """Create a client with a mocked session and synchronous status checking."""
    response = MagicMock()
    response.raise_for_status.return_value = None
    response.json = AsyncMock(return_value=payload)
    response.headers = {}
    session = MagicMock(spec=aiohttp.ClientSession)
    session.post.return_value.__aenter__.return_value = response
    client = FrankEnergie(session, auth_token="synthetic-token")  # noqa: S106
    return client, session, response


@pytest.mark.parametrize("clone_method", ["pickle", "copy", "deepcopy"])
@pytest.mark.parametrize("retry_after", [None, 12.0])
def test_rate_limit_exception_round_trip(clone_method: str, retry_after: float | None) -> None:
    """Preserve the exception message, metadata, and notes when cloning it."""
    original = RateLimitException("Invoices", retry_after=retry_after)
    original.add_note("synthetic note")

    if clone_method == "pickle":
        cloned = pickle.loads(pickle.dumps(original))  # noqa: S301
    elif clone_method == "copy":
        cloned = copy.copy(original)
    else:
        cloned = copy.deepcopy(original)

    assert cloned is not original
    assert type(cloned) is RateLimitException
    assert cloned.operation_name == original.operation_name
    assert cloned.retry_after == retry_after
    assert cloned.args == original.args
    assert str(cloned) == str(original)
    assert cloned.__notes__ == ["synthetic note"]


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (None, None),
        ("", None),
        ("  ", None),
        ("120", 120.0),
        (" 120 ", 120.0),
        ("0", 0.0),
        ("-1", None),
        ("1.5", None),
        ("NaN", None),
        ("inf", None),
        ("1e3", None),
        ("not-a-date", None),
        ("١٢٠", None),
        ("9" * 400, None),
        ("Wed, 28 Oct 2026 12:02:00 GMT", 120.0),
        ("Wednesday, 28-Oct-26 12:02:00 GMT", 120.0),
        (
            "Sunday, 28-Oct-68 12:02:00 GMT",
            (datetime(2068, 10, 28, 12, 2, tzinfo=UTC) - datetime(2026, 10, 28, 12, tzinfo=UTC)).total_seconds(),
        ),
        (
            "Monday, 28-Oct-69 12:02:00 GMT",
            (datetime(2069, 10, 28, 12, 2, tzinfo=UTC) - datetime(2026, 10, 28, 12, tzinfo=UTC)).total_seconds(),
        ),
        (
            "Wednesday, 28-Oct-76 11:59:59 GMT",
            (datetime(2076, 10, 28, 11, 59, 59, tzinfo=UTC) - datetime(2026, 10, 28, 12, tzinfo=UTC)).total_seconds(),
        ),
        (
            "Wednesday, 28-Oct-76 12:00:00 GMT",
            (datetime(2076, 10, 28, 12, tzinfo=UTC) - datetime(2026, 10, 28, 12, tzinfo=UTC)).total_seconds(),
        ),
        ("Thursday, 28-Oct-76 12:00:01 GMT", 0.0),
        ("Friday, 28-Oct-77 12:00:00 GMT", 0.0),
        (
            "Wed, 28 Oct 2076 12:00:01 GMT",
            (datetime(2076, 10, 28, 12, 0, 1, tzinfo=UTC) - datetime(2026, 10, 28, 12, tzinfo=UTC)).total_seconds(),
        ),
        ("Wed Oct 28 14:00:00 2026", 7200.0),
        ("Wed Oct 28 11:59:00 2026", 0.0),
        ("Fri Nov  6 12:02:00 2026", 777720.0),
        ("Wed Oct ٢٨ 14:00:00 2026", None),
        ("Wed Oct 28 ١٤:00:00 2026", None),
        ("Wed Oct 28 14:00:00 ２０２６", None),
        ("Wed, 28 Oct 2026 11:59:00 GMT", 0.0),
        ("Wed, 28 Oct 2026 12:02:00", None),
        ("Wed, 28 Oct 2026 12:02:00 -0000", None),
    ],
)
def test_parse_retry_after(header: str | None, expected: float | None) -> None:
    """Parse valid HTTP delays and leave absent or unusable hints unknown."""
    with patch("python_frank_energie._graphql_transport.datetime") as clock:
        clock.now.return_value = datetime(2026, 10, 28, 12, tzinfo=UTC)
        assert parse_retry_after(header) == expected


@pytest.mark.parametrize(
    ("now", "header", "expected_date"),
    [
        (
            datetime(2090, 10, 28, 12, tzinfo=UTC),
            "Tuesday, 28-Oct-10 12:02:00 GMT",
            datetime(2110, 10, 28, 12, 2, tzinfo=UTC),
        ),
        (datetime(2050, 3, 1, 12, tzinfo=UTC), "Monday, 28-Feb-00 12:00:00 GMT", datetime(2100, 2, 28, 12, tzinfo=UTC)),
        (datetime(2050, 3, 1, 12, tzinfo=UTC), "Monday, 29-Feb-00 12:00:00 GMT", None),
        (
            datetime(2050, 2, 28, 12, tzinfo=UTC),
            "Tuesday, 29-Feb-00 12:00:00 GMT",
            datetime(2000, 2, 29, 12, tzinfo=UTC),
        ),
        (
            datetime(2024, 2, 29, 12, tzinfo=UTC),
            "Wednesday, 28-Feb-74 12:00:00 GMT",
            datetime(2074, 2, 28, 12, tzinfo=UTC),
        ),
        (datetime(2024, 2, 29, 12, tzinfo=UTC), "Friday, 01-Mar-74 12:00:00 GMT", datetime(1974, 3, 1, 12, tzinfo=UTC)),
    ],
    ids=[
        "next_century",
        "non_leap_century",
        "invalid_leap_day",
        "past_leap_day",
        "leap_clock_before_boundary",
        "leap_clock_after_boundary",
    ],
)
def test_parse_retry_after_rfc850_calendar_boundaries(
    now: datetime, header: str, expected_date: datetime | None
) -> None:
    """Apply the rolling year rule across centuries and leap-day boundaries."""
    expected = None if expected_date is None else max(0.0, (expected_date - now).total_seconds())

    with patch("python_frank_energie._graphql_transport.datetime") as clock:
        clock.now.return_value = now
        assert parse_retry_after(header) == expected


@pytest.mark.parametrize("header", [None, "120", "not-a-date"])
@pytest.mark.asyncio
async def test_invoices_propagates_graphql_rate_limit(
    rate_limit_payload: dict[str, object], header: str | None
) -> None:
    """Fail before model parsing without retrying or mutating authentication."""
    client, session, response = _create_client(rate_limit_payload)
    if header is not None:
        response.headers["Retry-After"] = header
    original_auth = client._auth

    with (
        patch("python_frank_energie.frank_energie.Invoices.from_dict") as parser,
        pytest.raises(RateLimitException) as raised,
    ):
        await client.invoices("synthetic-site")

    assert isinstance(raised.value, RequestException)
    assert raised.value.operation_name == "Invoices"
    assert raised.value.retry_after == (120.0 if header == "120" else None)
    assert "Invoices" in str(raised.value)
    assert client._auth is original_auth
    parser.assert_not_called()
    session.post.assert_called_once()


@pytest.mark.parametrize(
    ("headers", "expected_retry_after"),
    [
        (None, None),
        (CIMultiDictProxy(CIMultiDict({"Retry-After": "120"})), 120.0),
        (CIMultiDictProxy(CIMultiDict({"Retry-After": "not-a-date"})), None),
        (CIMultiDictProxy(CIMultiDict({"retry-after": "30"})), 30.0),
    ],
    ids=["no_header", "seconds", "malformed", "case_insensitive"],
)
@pytest.mark.asyncio
async def test_http_429_does_not_require_json(
    headers: CIMultiDictProxy[str] | None, expected_retry_after: float | None
) -> None:
    """Expose retry metadata from HTTP 429 even when its body is plain text."""
    client, session, response = _create_client({})
    response.json.side_effect = AssertionError("HTTP 429 body must not be parsed as JSON")
    http_error = aiohttp.ClientResponseError(request_info=MagicMock(), history=(), status=429, headers=headers)
    response.raise_for_status.side_effect = http_error

    with pytest.raises(RateLimitException) as raised:
        await client.invoices("synthetic-site")

    assert raised.value.operation_name == "Invoices"
    assert raised.value.retry_after == expected_retry_after
    assert raised.value.__cause__ is http_error
    response.json.assert_not_awaited()
    session.post.assert_called_once()


@pytest.mark.parametrize("status", [HTTPStatus.OK, HTTPStatus.TOO_MANY_REQUESTS])
@pytest.mark.asyncio
async def test_rate_limit_logs_operation_and_delay(
    rate_limit_payload: dict[str, object], status: HTTPStatus, caplog: pytest.LogCaptureFixture
) -> None:
    """Log the same safe rate-limit outcome for HTTP and GraphQL responses."""
    client, _, response = _create_client(rate_limit_payload)
    response.headers = CIMultiDictProxy(CIMultiDict({"Retry-After": "30"}))
    if status == HTTPStatus.TOO_MANY_REQUESTS:
        response.raise_for_status.side_effect = aiohttp.ClientResponseError(
            request_info=MagicMock(), history=(), status=status, headers=response.headers
        )

    with (
        caplog.at_level(logging.DEBUG, logger="python_frank_energie.frank_energie"),
        pytest.raises(RateLimitException),
    ):
        await client.invoices("synthetic-site")

    outcome_records = [record for record in caplog.records if "rate limited operation" in record.getMessage()]
    assert len(outcome_records) == 1
    assert outcome_records[0].levelno == logging.DEBUG
    assert outcome_records[0].getMessage() == ("Frank Energie API rate limited operation [Invoices]; retry_after=30.0")
    assert "synthetic-token" not in caplog.text


@pytest.mark.parametrize("status", [HTTPStatus.OK, HTTPStatus.TOO_MANY_REQUESTS])
@pytest.mark.parametrize(
    ("header", "expected_retry_after"),
    [
        ("Wed Oct 28 14:00:00 2026", 7200.0),
        (
            "Monday, 28-Oct-69 12:02:00 GMT",
            (datetime(2069, 10, 28, 12, 2, tzinfo=UTC) - datetime(2026, 10, 28, 12, tzinfo=UTC)).total_seconds(),
        ),
    ],
    ids=["asctime", "rfc850"],
)
@pytest.mark.asyncio
async def test_invoices_preserves_legacy_retry_after(
    rate_limit_payload: dict[str, object], status: HTTPStatus, header: str, expected_retry_after: float
) -> None:
    """Expose the UTC delay from a legacy HTTP date through both error paths."""
    client, session, response = _create_client(rate_limit_payload)
    response.headers = {"Retry-After": header}
    if status == HTTPStatus.TOO_MANY_REQUESTS:
        response.raise_for_status.side_effect = aiohttp.ClientResponseError(
            request_info=MagicMock(), history=(), status=status, headers=response.headers
        )

    with patch("python_frank_energie._graphql_transport.datetime") as clock:
        clock.now.return_value = datetime(2026, 10, 28, 12, tzinfo=UTC)
        with pytest.raises(RateLimitException) as raised:
            await client.invoices("synthetic-site")

    assert raised.value.operation_name == "Invoices"
    assert raised.value.retry_after == expected_retry_after
    session.post.assert_called_once()
    if status == HTTPStatus.TOO_MANY_REQUESTS:
        response.json.assert_not_awaited()
    else:
        response.json.assert_awaited_once()


@pytest.mark.parametrize(
    ("status", "exception_type"),
    [
        (HTTPStatus.UNAUTHORIZED, AuthRequiredException),
        (HTTPStatus.FORBIDDEN, AuthException),
        (HTTPStatus.BAD_REQUEST, RequestException),
        (HTTPStatus.INTERNAL_SERVER_ERROR, FrankEnergieException),
        (HTTPStatus.SERVICE_UNAVAILABLE, FrankEnergieException),
    ],
)
@pytest.mark.asyncio
async def test_other_http_errors_keep_existing_mapping(
    status: HTTPStatus, exception_type: type[FrankEnergieException]
) -> None:
    """Preserve established exception types for non-rate-limit HTTP errors."""
    client, session, response = _create_client({})
    response.raise_for_status.side_effect = aiohttp.ClientResponseError(
        request_info=MagicMock(), history=(), status=status
    )

    with pytest.raises(exception_type) as raised:
        await client.invoices("synthetic-site")

    assert type(raised.value) is exception_type
    session.post.assert_called_once()


@pytest.mark.asyncio
async def test_partial_invoice_data_does_not_override_rate_limit(
    rate_limit_payload: dict[str, object],
) -> None:
    """Do not reinterpret a failed invoice response as successful partial data."""
    rate_limit_payload["data"] = {"invoices": {"allInvoices": []}}
    client, session, _ = _create_client(rate_limit_payload)

    with pytest.raises(RateLimitException):
        await client.invoices("synthetic-site")

    session.post.assert_called_once()


@pytest.mark.asyncio
async def test_valid_empty_invoices_remain_valid() -> None:
    """Keep genuine empty invoice results distinct from rate-limited responses."""
    client, session, _ = _create_client({"data": {"invoices": {"allInvoices": []}}})
    result = await client.invoices("synthetic-site")

    assert result.all_periods_invoices == []
    assert result.total_costs_this_year == 0.0
    session.post.assert_called_once()


@pytest.mark.asyncio
async def test_cancellation_is_not_retried() -> None:
    """Propagate cancellation without a retry or a domain-error conversion."""
    client, session, response = _create_client({})
    response.json.side_effect = asyncio.CancelledError()

    with pytest.raises(asyncio.CancelledError):
        await client.invoices("synthetic-site")

    session.post.assert_called_once()


@pytest.mark.asyncio
async def test_login_does_not_convert_rate_limit_to_auth_error(
    rate_limit_payload: dict[str, object],
) -> None:
    """Keep throttling distinguishable from incorrect login credentials."""
    client, session, _ = _create_client(rate_limit_payload)

    with pytest.raises(RateLimitException) as raised:
        await client.login("synthetic-user", "synthetic-password")  # noqa: S106

    assert raised.value.operation_name == "Login"
    session.post.assert_called_once()


@pytest.mark.asyncio
async def test_month_summary_preserves_rate_limit_type(
    rate_limit_payload: dict[str, object],
) -> None:
    """Keep retry information when month-summary error handling rethrows."""
    client, session, _ = _create_client(rate_limit_payload)

    with pytest.raises(RateLimitException) as raised:
        await client.month_summary("synthetic-site")

    assert raised.value.operation_name == "MonthSummary"
    session.post.assert_called_once()


@pytest.mark.asyncio
async def test_renewal_preserves_authentication_on_rate_limit(
    rate_limit_payload: dict[str, object],
) -> None:
    """Leave tokens intact when renewal encounters a transient rate limit."""
    client, session, _ = _create_client(rate_limit_payload)
    original_auth = client._auth

    with pytest.raises(RateLimitException) as raised:
        await client.renew_token()

    assert raised.value.operation_name == "RenewToken"
    assert client._auth is original_auth
    session.post.assert_called_once()


@pytest.mark.asyncio
async def test_automatic_renewal_rate_limit_prevents_invoice_request(
    rate_limit_payload: dict[str, object],
) -> None:
    """Preserve expired authentication and send only the rate-limited renewal."""
    client, session, _ = _create_client(rate_limit_payload)
    original_auth = client._auth
    assert original_auth is not None
    original_auth.token_expires_at = datetime.now(UTC) - timedelta(minutes=10)

    with pytest.raises(RateLimitException) as raised:
        await client.invoices("synthetic-site")

    assert raised.value.operation_name == "RenewToken"
    assert client._auth is original_auth
    session.post.assert_called_once()
    assert session.post.call_args.kwargs["json"]["operationName"] == "RenewToken"


@pytest.mark.parametrize("status", [HTTPStatus.OK, HTTPStatus.TOO_MANY_REQUESTS])
@pytest.mark.asyncio
async def test_validate_authentication_propagates_renewal_rate_limit(
    rate_limit_payload: dict[str, object], status: HTTPStatus
) -> None:
    """Preserve expired authentication and retry metadata during validation."""
    client, session, response = _create_client(rate_limit_payload)
    original_auth = client._auth
    assert original_auth is not None
    original_auth.token_expires_at = datetime.now(UTC) - timedelta(minutes=10)
    response.headers = CIMultiDictProxy(CIMultiDict({"Retry-After": "120"}))
    if status == HTTPStatus.TOO_MANY_REQUESTS:
        response.raise_for_status.side_effect = aiohttp.ClientResponseError(
            request_info=MagicMock(), history=(), status=status, headers=response.headers
        )

    with pytest.raises(RateLimitException) as raised:
        await client.validate_authentication()

    assert raised.value.operation_name == "RenewToken"
    assert raised.value.retry_after == 120.0
    assert client._auth is original_auth
    assert not client._renew_lock.locked()
    session.post.assert_called_once()
    assert session.post.call_args.kwargs["json"]["operationName"] == "RenewToken"


@pytest.mark.parametrize(
    ("first_message", "second_message", "exception_type"),
    [
        ("user-error:password-invalid", "Too Many Requests", AuthException),
        ("Too Many Requests", "user-error:password-invalid", RateLimitException),
        ("Graphql validation error", "Too Many Requests", FrankEnergieException),
        ("Too Many Requests", "Graphql validation error", RateLimitException),
        ("No reading dates found for user synthetic-user", "Too Many Requests", RateLimitException),
        ("Some unknown error message", "Too Many Requests", RateLimitException),
    ],
)
def test_graphql_errors_keep_response_order(
    first_message: str,
    second_message: str,
    exception_type: type[FrankEnergieException],
) -> None:
    """Keep the existing first recognized failure, without masking auth errors."""
    client = FrankEnergie()
    response = {"errors": [{"message": first_message}, {"message": second_message}]}

    with pytest.raises(exception_type) as raised:
        client._handle_errors(response, operation_name="Invoices", retry_after_header="120")

    assert type(raised.value) is exception_type
    if isinstance(raised.value, RateLimitException):
        assert raised.value.operation_name == "Invoices"
        assert raised.value.retry_after == 120.0


@pytest.mark.parametrize(
    ("message", "exception_type", "expected_message"),
    [
        (
            "user-error:refresh-token-invalid",
            RefreshTokenInvalidException,
            "Refresh token is invalid; reauthentication is required.",
        ),
        (
            "smart-battery-error:battery-not-found",
            SmartBatteryNotFoundException,
            "Smart battery not found for this user.",
        ),
    ],
)
def test_graphql_errors_preserve_specific_exception_types(
    message: str,
    exception_type: type[FrankEnergieException],
    expected_message: str,
) -> None:
    """Keep token and feature exceptions distinct after dispatch is refactored."""
    client = FrankEnergie()

    with pytest.raises(exception_type) as raised:
        client._handle_errors({"errors": [{"message": message}]})

    assert type(raised.value) is exception_type
    assert str(raised.value) == expected_message


def test_graphql_rate_limit_without_operation_name(
    rate_limit_payload: dict[str, object],
) -> None:
    """Recognize the reported message even when operation metadata is absent."""
    client = FrankEnergie()

    with pytest.raises(RateLimitException) as raised:
        client._handle_errors(rate_limit_payload)

    assert raised.value.operation_name == "<unknown>"
    assert raised.value.retry_after is None


@pytest.mark.parametrize("retry_header", [None, "not-a-date", "Wed, 28 Oct 2026 12:02:00 GMT"])
@pytest.mark.asyncio
async def test_successful_request_remains_unchanged(retry_header: str | None) -> None:
    """Return successful responses without parsing unused retry hints."""
    payload = {"data": {"example": "value"}}
    client, session, response = _create_client(payload)
    if retry_header is not None:
        response.headers["Retry-After"] = retry_header
    with patch("python_frank_energie._graphql_transport.parse_retry_after") as retry_parser:
        result = await client._query(FrankEnergieQuery("query Example { example }", "Example"))

    assert result == payload
    retry_parser.assert_not_called()
    session.post.assert_called_once()


@pytest.mark.parametrize("error_source", ["graphql", "http"])
@pytest.mark.asyncio
async def test_smart_battery_sessions_propagates_api_rate_limit(
    error_source: str,
    rate_limit_payload: dict[str, object],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Surface request throttling and retry hints without exposing device identifiers."""
    client, session, response = _create_client(rate_limit_payload)
    response.headers = CIMultiDictProxy(CIMultiDict({"Retry-After": "120"}))
    if error_source == "http":
        response.raise_for_status.side_effect = aiohttp.ClientResponseError(
            request_info=MagicMock(),
            history=(),
            status=HTTPStatus.TOO_MANY_REQUESTS,
            headers=response.headers,
        )

    caplog.set_level(logging.DEBUG, logger="python_frank_energie.frank_energie")
    with (
        patch("python_frank_energie.frank_energie.SmartBatterySessions.from_dict") as parser,
        pytest.raises(RateLimitException) as raised,
    ):
        await client.smart_battery_sessions("synthetic-battery-private-id", date(2026, 11, 1), date(2026, 11, 9))

    assert raised.value.operation_name == "SmartBatterySessions"
    assert raised.value.retry_after == 120.0
    assert "synthetic-battery-private-id" not in caplog.text
    parser.assert_not_called()
    session.post.assert_called_once()
    if error_source == "http":
        response.json.assert_not_awaited()
    else:
        response.json.assert_awaited_once()


@pytest.mark.asyncio
async def test_smart_battery_sessions_preserves_rate_limit_instance() -> None:
    """Do not replace an upstream throttle or discard its retry metadata."""
    client = FrankEnergie(auth_token="synthetic-token")  # noqa: S106
    expected = RateLimitException("SmartBatterySessions", retry_after=45.0)
    query = AsyncMock(side_effect=expected)

    with patch.object(client, "_query", query), pytest.raises(RateLimitException) as raised:
        await client.smart_battery_sessions("synthetic-battery", date(2026, 11, 1), date(2026, 11, 9))

    assert raised.value is expected
    assert raised.value.retry_after == 45.0
    query.assert_awaited_once()


@pytest.mark.asyncio
async def test_smart_battery_sessions_propagates_automatic_renewal_throttle(
    rate_limit_payload: dict[str, object],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Expose RenewToken cooldown and retain authentication without a session request."""
    client, session, response = _create_client(rate_limit_payload)
    original_auth = client._auth
    assert original_auth is not None
    original_auth.token_expires_at = datetime.now(UTC) - timedelta(minutes=10)
    response.headers = CIMultiDictProxy(CIMultiDict({"Retry-After": "120"}))
    caplog.set_level(logging.DEBUG, logger="python_frank_energie.frank_energie")

    with pytest.raises(RateLimitException) as raised:
        await client.smart_battery_sessions("synthetic-battery-private-id", date(2026, 11, 1), date(2026, 11, 9))

    assert raised.value.operation_name == "RenewToken"
    assert raised.value.retry_after == 120.0
    assert client._auth is original_auth
    assert "synthetic-battery-private-id" not in caplog.text
    session.post.assert_called_once()
    assert session.post.call_args.kwargs["json"]["operationName"] == "RenewToken"


@pytest.mark.asyncio
async def test_smart_battery_sessions_not_found_still_returns_none(caplog: pytest.LogCaptureFixture) -> None:
    """Keep a confirmed missing battery distinct from provider throttling."""
    client = FrankEnergie(auth_token="synthetic-token")  # noqa: S106
    query = AsyncMock(side_effect=SmartBatteryNotFoundException("missing synthetic battery"))
    caplog.set_level(logging.DEBUG, logger="python_frank_energie.frank_energie")

    with patch.object(client, "_query", query):
        result = await client.smart_battery_sessions(
            "synthetic-battery-private-id", date(2026, 11, 1), date(2026, 11, 9)
        )

    assert result is None
    assert "synthetic-battery-private-id" not in caplog.text
    query.assert_awaited_once()


@pytest.mark.asyncio
async def test_smart_battery_sessions_does_not_swallow_cancellation() -> None:
    """Propagate task cancellation instead of returning a missing session result."""
    client = FrankEnergie(auth_token="synthetic-token")  # noqa: S106
    query = AsyncMock(side_effect=asyncio.CancelledError())

    with patch.object(client, "_query", query), pytest.raises(asyncio.CancelledError):
        await client.smart_battery_sessions("synthetic-battery", date(2026, 11, 1), date(2026, 11, 9))

    query.assert_awaited_once()


@pytest.mark.asyncio
async def test_smart_battery_sessions_success_uses_original_model_parser() -> None:
    """Keep successful session parsing unchanged after separating throttles."""
    client = FrankEnergie(auth_token="synthetic-token")  # noqa: S106
    payload = {"data": {"smartBatterySessions": {"deviceId": "synthetic-battery", "sessions": []}}}
    expected = MagicMock()
    query = AsyncMock(return_value=payload)

    with (
        patch.object(client, "_query", query),
        patch("python_frank_energie.frank_energie.SmartBatterySessions.from_dict", return_value=expected) as parser,
    ):
        result = await client.smart_battery_sessions("synthetic-battery", date(2026, 11, 1), date(2026, 11, 9))

    assert result is expected
    parser.assert_called_once_with(payload)
    query.assert_awaited_once()


@pytest.mark.parametrize(
    ("error", "category"),
    [
        (TimeoutError("synthetic-private-timeout"), "timeout"),
        (NetworkError("synthetic-private-network"), "network"),
        (AuthException("synthetic-private-auth"), "authentication"),
        (AuthRequiredException("synthetic-private-authorization"), "authentication"),
        (RequestException("synthetic-private-other"), "other"),
    ],
)
@pytest.mark.asyncio
async def test_smart_battery_sessions_logs_safe_failure_category(
    error: Exception,
    category: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Keep established missing-session fallback and log only known safe categories."""
    client = FrankEnergie(auth_token="synthetic-token")  # noqa: S106
    query = AsyncMock(side_effect=error)
    caplog.set_level(logging.ERROR, logger="python_frank_energie.frank_energie")

    with patch.object(client, "_query", query):
        result = await client.smart_battery_sessions(
            "synthetic-battery-private-id", date(2026, 11, 1), date(2026, 11, 9)
        )

    assert result is None
    assert f"Failed to query smart battery sessions: {category}" in caplog.text
    assert "synthetic-private" not in caplog.text
    assert "synthetic-battery-private-id" not in caplog.text
    query.assert_awaited_once()
