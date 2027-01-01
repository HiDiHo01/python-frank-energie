"""HTTP exchange and shared error policy for Frank Energie GraphQL requests."""

import logging
import math
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from http import HTTPStatus
from json import JSONDecodeError
from typing import Never, TypedDict

from aiohttp import ClientError, ClientResponseError, ClientSession, ClientTimeout, ContentTypeError

from .exceptions import (
    AuthException,
    AuthRequiredException,
    FrankEnergieException,
    NetworkError,
    RateLimitException,
    RefreshTokenInvalidException,
    RequestException,
    SmartBatteryNotFoundException,
    SmartChargingNotEnabledException,
    SmartTradingNotEnabledException,
)

# Preserve the logger category used by callers to filter request diagnostics.
_LOGGER = logging.getLogger(f"{__package__}.frank_energie")

SMART_HVAC_QUERY_OPERATIONS = frozenset(
    {"UserSmartHvac", "SmartHvacs", "SmartHvac", "SmartHvacSummary", "SmartHvacGetConnectRequests"}
)
EXTRA_READ_QUERY_OPERATIONS = frozenset(
    {
        "UserSmartCharging",
        "AppVersion",
        "UserRewardsData",
        "TreeCertificates",
        "AppNotice",
        "SmartBatterySupportedBrands",
        "SmartPvSystem2",
    }
)
SITE_READ_OPERATIONS = frozenset(
    {"PeriodUsageAndCosts", "SmartBatteries", "SmartPvSystems", "EnodeChargers", "UserSmartFeedIn", "UserSmartTrading"}
)
BATTERY_CONNECTION_QUERY_OPERATIONS = frozenset(
    {"SmartBatteryStartConnectingBattery", "SmartBatteryGetConnectRequests", "SmartBatteryGetConnectRequestDevices"}
)
BATTERY_SESSION_QUERY_OPERATIONS = frozenset({"SmartBatterySessions", "SmartBatterySession"})
FEED_IN_SESSION_QUERY_OPERATIONS = frozenset({"SmartFeedInSessions", "SmartFeedInSession"})

REDACTED_QUERY_OPERATIONS = (
    SMART_HVAC_QUERY_OPERATIONS
    | BATTERY_SESSION_QUERY_OPERATIONS
    | BATTERY_CONNECTION_QUERY_OPERATIONS
    | EXTRA_READ_QUERY_OPERATIONS
    | SITE_READ_OPERATIONS
    | FEED_IN_SESSION_QUERY_OPERATIONS
    | {"WeightedAveragePrices", "RenewToken", "MonthInsights"}
)


_GRAPHQL_ERROR_EXCEPTIONS: Mapping[str, tuple[type[FrankEnergieException], str]] = {
    "user-error:password-invalid": (AuthException, "Invalid password"),
    "user-error:auth-not-authorised": (AuthException, "Not authorized"),
    "user-error:auth-required": (AuthRequiredException, "Authentication required"),
    "user-error:refresh-token-invalid": (
        RefreshTokenInvalidException,
        "Refresh token is invalid; reauthentication is required.",
    ),
    "user-error:smart-trading-not-enabled": (
        SmartTradingNotEnabledException,
        "Smart trading is not enabled for this user.",
    ),
    "user-error:smart-charging-not-enabled": (
        SmartChargingNotEnabledException,
        "Smart charging is not enabled for this user.",
    ),
    "smart-battery-error:battery-not-found": (
        SmartBatteryNotFoundException,
        "Smart battery not found for this user.",
    ),
}


_ASCTIME_HTTP_DATE_PATTERN = re.compile(
    r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) [A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \d{4}",
    flags=re.ASCII,
)
_RFC850_HTTP_DATE_PATTERN = re.compile(
    r"(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), \d{2}-[A-Z][a-z]{2}-\d{2} \d{2}:\d{2}:\d{2} GMT",
    flags=re.ASCII,
)


def _resolve_rfc850_year(retry_at: datetime, now: datetime) -> datetime | None:
    """Interpret a two-digit HTTP year using RFC 9110's rolling 50-year rule."""
    latest_year = now.year + 50
    year = latest_year - (latest_year - retry_at.year) % 100
    # Compare calendar fields without constructing a possibly invalid leap day.
    if year == latest_year and retry_at.timetuple()[1:6] > now.timetuple()[1:6]:
        year -= 100
    try:
        return retry_at.replace(year=year)
    except ValueError:
        # A different century can make the original leap day invalid.
        return None


def parse_retry_after(value: str | None) -> float | None:
    """Return Retry-After seconds, or None when no usable delay was supplied.

    Accept HTTP delay-seconds and all three HTTP-date formats. The legacy
    asctime form uses UTC even though it contains no explicit timezone. RFC 850
    two-digit years follow RFC 9110's rolling 50-year rule.
    Never invent a cooldown when the header is absent or malformed.
    """
    if not isinstance(value, str) or not value.strip():
        return None

    header = value.strip()
    if header.isascii() and header.isdecimal():
        delay_seconds = float(header)
        return delay_seconds if math.isfinite(delay_seconds) else None

    try:
        retry_at = parsedate_to_datetime(header)
    except (TypeError, ValueError, OverflowError):
        return None

    if retry_at.utcoffset() is None:
        # Calendar fields have already been validated by the email parser.
        if _ASCTIME_HTTP_DATE_PATTERN.fullmatch(header) is None:
            return None
        retry_at = retry_at.replace(tzinfo=UTC)

    now = datetime.now(UTC)
    if _RFC850_HTTP_DATE_PATTERN.fullmatch(header) is not None:
        resolved_retry_at = _resolve_rfc850_year(retry_at, now)
        if resolved_retry_at is None:
            return None
        retry_at = resolved_retry_at

    return max(0.0, (retry_at - now).total_seconds())


def build_headers(authorization: str | None, extra_headers: dict[str, str] | None) -> dict[str, str]:
    """Build protocol headers with caller overrides applied last."""
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "x-graphql-client-version": "4.35.0",
        "x-graphql-client-name": "frank-app",
        "x-graphql-client-os": "ios/26.0.1",
        "skip-graphcdn": "1",
    }
    if authorization is not None:
        headers["Authorization"] = authorization
    if extra_headers:
        headers.update(extra_headers)
    return headers


class _LinkRequestOptions(TypedDict, total=False):
    """Optional transport settings for battery linking requests."""

    allow_redirects: bool


async def post_graphql(
    session: ClientSession,
    url: str,
    payload: dict[str, object],
    headers: dict[str, str],
    *,
    operation_name: str,
) -> tuple[dict[str, object] | None, str | None]:
    """Post a prepared request using the borrowed session and release its response."""
    # These requests may carry linking credentials or initiate provider state.
    # Never follow an HTTP redirect or replay a POST to a different endpoint.
    options: _LinkRequestOptions = (
        {"allow_redirects": False} if operation_name in BATTERY_CONNECTION_QUERY_OPERATIONS else {}
    )
    async with session.post(url, json=payload, headers=headers, timeout=ClientTimeout(total=30), **options) as response:
        if operation_name in BATTERY_CONNECTION_QUERY_OPERATIONS and 300 <= response.status < 400:
            raise RequestException(f"Unexpected HTTP redirect for {operation_name}")
        response.raise_for_status()
        try:
            body: dict[str, object] | None = await response.json()
        except (ContentTypeError, JSONDecodeError, UnicodeDecodeError):
            if operation_name in REDACTED_QUERY_OPERATIONS:
                raise RequestException(f"Invalid {operation_name} JSON response") from None
            raise
        retry_after = response.headers.get("Retry-After")
    return body, retry_after


def raise_query_timeout(error: TimeoutError, operation_name: str) -> Never:
    """Report a client-side timeout with the operation's redaction policy."""
    _LOGGER.error("Frank Energie API timeout during operation [%s]", operation_name)
    cause = None if operation_name in REDACTED_QUERY_OPERATIONS else error
    raise NetworkError("Frank Energie API timeout") from cause


def raise_http_response_error(error: ClientResponseError, operation_name: str) -> Never:
    """Map HTTP failures while redacting Smart HVAC upstream reason text."""
    is_smart_hvac = operation_name in SMART_HVAC_QUERY_OPERATIONS
    is_redacted = operation_name in REDACTED_QUERY_OPERATIONS
    cause = None if is_redacted else error
    if error.status == HTTPStatus.TOO_MANY_REQUESTS:
        retry_after_header = error.headers.get("Retry-After") if error.headers else None
        retry_after = parse_retry_after(retry_after_header)
        _LOGGER.debug(
            "Frank Energie API rate limited operation [%s]; retry_after=%s",
            operation_name,
            retry_after,
        )
        raise RateLimitException(operation_name, retry_after=retry_after) from cause

    if is_smart_hvac:
        _LOGGER.error(
            "Frank Energie Smart HVAC HTTP error during [%s]: status=%s",
            operation_name,
            error.status,
        )
    elif is_redacted:
        _LOGGER.error("Frank Energie API error during operation [%s]: status=%s", operation_name, error.status)
    else:
        _LOGGER.error("Frank Energie API error during operation [%s]: %s", operation_name, error)
    if error.status == HTTPStatus.UNAUTHORIZED:
        raise AuthRequiredException("Authentication required.") from cause
    if error.status == HTTPStatus.FORBIDDEN:
        raise AuthException("Forbidden: Invalid credentials.") from cause
    if error.status == HTTPStatus.BAD_REQUEST:
        raise RequestException("Bad request: Invalid query.") from cause
    if error.status == HTTPStatus.INTERNAL_SERVER_ERROR:
        raise FrankEnergieException("Internal server error.") from cause
    if is_smart_hvac:
        raise FrankEnergieException(f"Smart HVAC HTTP request failed (status {error.status})") from None
    if is_redacted:
        raise FrankEnergieException(f"HTTP request failed (status {error.status})") from None
    raise FrankEnergieException(f"Unexpected response: {error}") from error


def raise_query_client_error(error: ClientError, operation_name: str) -> Never:
    """Preserve legacy HTTP errors while redacting sensitive diagnostics."""
    if operation_name in SMART_HVAC_QUERY_OPERATIONS:
        _LOGGER.error("Frank Energie Smart HVAC HTTP client error during [%s]", operation_name)
        raise NetworkError("Frank Energie Smart HVAC HTTP client error") from None
    if operation_name in REDACTED_QUERY_OPERATIONS:
        _LOGGER.error("Frank Energie HTTP client error during [%s]", operation_name)
        raise NetworkError("Frank Energie HTTP client error") from None
    _LOGGER.error(
        "Frank Energie HTTP client error during [%s]: %s",
        operation_name,
        error,
    )
    raise NetworkError(f"Frank Energie HTTP error: {error}") from error


def raise_query_key_error(error: KeyError, operation_name: str) -> Never:
    """Preserve legacy missing-key errors while redacting Smart HVAC diagnostics."""
    if operation_name in SMART_HVAC_QUERY_OPERATIONS:
        _LOGGER.error("Invalid Smart HVAC API response during [%s]", operation_name)
        raise NetworkError("Invalid Smart HVAC API response") from None
    if operation_name in (
        {"WeightedAveragePrices", "RenewToken", "MonthInsights", "UserSmartTrading", "SmartBatterySupportedBrands"}
        | BATTERY_SESSION_QUERY_OPERATIONS
        | BATTERY_CONNECTION_QUERY_OPERATIONS
        | FEED_IN_SESSION_QUERY_OPERATIONS
    ):
        _LOGGER.error("Invalid API response during [%s]", operation_name)
        raise NetworkError(f"Invalid {operation_name} API response") from None
    _LOGGER.error(
        "Unexpected API response structure during [%s]: missing key %s",
        operation_name,
        error,
    )
    raise NetworkError(f"Invalid API response: missing {error}") from error


def raise_common_graphql_error(message: str, operation_name: str, retry_after_header: str | None) -> None:
    """Raise the shared typed exception for an observed GraphQL error message."""
    # Exact match on the only observed payload (issue #205). Don't widen to
    # substrings or extension codes without a captured real response.
    if message == "Too Many Requests":
        retry_after = parse_retry_after(retry_after_header)
        _LOGGER.debug(
            "Frank Energie API rate limited operation [%s]; retry_after=%s",
            operation_name,
            retry_after,
        )
        raise RateLimitException(operation_name, retry_after=retry_after)

    # The backend can report its own timeout as a GraphQL error (issue #208).
    # Keep this distinct from an aiohttp client-side TimeoutError.
    if message == "timeout of 60000ms exceeded":
        _LOGGER.debug(
            "Frank Energie GraphQL timeout during operation [%s]",
            operation_name,
        )
        raise NetworkError(f"Frank Energie GraphQL timeout during operation [{operation_name}]")

    exception_spec = _GRAPHQL_ERROR_EXCEPTIONS.get(message)
    if exception_spec is not None:
        exception_type, exception_message = exception_spec
        raise exception_type(exception_message)
